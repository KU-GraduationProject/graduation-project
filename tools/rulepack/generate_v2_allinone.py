"""Generate rules and observation bindings for the default all-in-one Compose stack.

Inputs are repository files only (compose container names, zeek observer config,
Prometheus scrape job, shared allowlist). No network, daemon or reload.
  python tools/rulepack/generate_v2_allinone.py          # write the generated files
  python tools/rulepack/generate_v2_allinone.py --check  # exit 1 if they are stale
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scenario_v2 as v2

ROOT = Path(__file__).resolve().parents[2]
# The all-in-one Loki ruler mounts monitoring/loki/rules-allinone (docker-compose.yml).
# Legacy files under monitoring/loki/rules stay byte-identical: they are frozen
# inputs of the M2-M5 generators and of Pipeline rulegen. Only their copies here
# drop the alerts that the all-in-one rules replace, so one event alerts once.
OUTPUTS = {"loki": ROOT / "monitoring/loki/rules-allinone/fake/v2-allinone.rules.yml",
           "legacy": ROOT / "monitoring/loki/rules-allinone/fake/legacy.rules.yml",
           "prometheus": ROOT / "monitoring/prometheus/rules/v2-allinone.rules.yml",
           "prometheus_legacy": ROOT / "monitoring/prometheus/rules-allinone/alert.rules.yml",
           "bindings": ROOT / "aiops/policy/observation-bindings.allinone.env",
           "telemetry": ROOT / "monitoring/telemetry/allinone.config.json"}
LEGACY = ("monitoring/loki/rules/fake/security-rules.yml", "monitoring/loki/rules/fake/network-allowlist.yml")
PROMETHEUS_SOURCE = "monitoring/prometheus/rules/alert.rules.yml"
PROMETHEUS_TARGETS = {"HighCpuUsage": None, "HighMemoryUsage": None, "ContainerRestarted": None,
                      "HighNetworkReceive": None, "HighNginxRequestRate": "frontend", "HighPostgresConnections": "db"}
# replaced alert -> replacement (same event, one alert)
REPLACED = {"VulnerabilityScanningDetected": "V2ReconScan (same 4xx >50/1m, scoped to leafy-frontend)",
            "PathTraversalAttempt": "PathTraversalAttempt (all-in-one: real traversal only; /.git /.env probes -> V2ReconScan)",
            "UnauthorizedDBAccess": "UnauthorizedDBAccess (all-in-one: scoped to leafy-db)"}
# Container metrics evidence (#127): the compose leafy-telemetry service runs the split
# collector (deploy/leafy-pc/telemetry/exporter.py) against the compose cAdvisor. It only
# supports frontend/backend/minio; leafy-db keeps no metrics scope.
TELEMETRY_SERVICES = ("frontend", "backend", "minio")
# Existing all-in-one producers. The collector exports the same metric names (cAdvisor
# families, container_name_info, aiops_docker_*), so every all-in-one alert input is
# pinned to the producer it was written for; otherwise on(id) joins go many-to-many.
PRODUCERS = {"cadvisor": ("container_cpu_usage_seconds_total", "container_memory_working_set_bytes",
                          "container_spec_memory_limit_bytes", "container_network_receive_bytes_total"),
             "pipeline-metadata": ("container_name_info", "aiops_docker_container_restarts_total",
                                   "aiops_docker_container_started_at_seconds", "aiops_docker_status_scrape_success")}
HEADER = ("# ⚠ 자동 생성 파일 — 손으로 고치지 말 것. 2차 V2 룰팩 올인원 모드 (#85)\n"
          "# 재생성: python tools/rulepack/generate_v2_allinone.py  (검사: --check)\n")


def profile_from_repo(root=ROOT):
    """Read identities the compose stack actually fixes; validate_allinone rejects anything else."""
    compose = yaml.safe_load((root / "docker-compose.yml").read_text())["services"]
    targets = {s: compose[s]["container_name"] for s in ("frontend", "backend", "minio", "db") if s in compose}
    network = None
    zeek = compose.get("network-observer-zeek")
    if zeek and zeek.get("network_mode") == "service:backend":
        observer = yaml.safe_load((root / "aiops/network-observer/config/observer.yml").read_text())["observer"]
        instance = observer.get("instance")
        if not isinstance(instance, str) or not instance.strip():
            # Rules and the Pipeline binding both key on this value; never drop network rules silently.
            raise ValueError("aiops/network-observer/config/observer.yml observer.instance must be a nonempty string")
        network = {"observer": observer["name"], "observer_instance": instance}
    exporter = None
    prom = yaml.safe_load((root / "monitoring/prometheus/prometheus.yml").read_text())
    for job in prom["scrape_configs"]:
        if job["job_name"] == "postgres-exporter" and "postgres-exporter" in compose:
            dsn = compose["postgres-exporter"]["environment"]["DATA_SOURCE_NAME"]
            exporter = {"job": job["job_name"], "instance": job["static_configs"][0]["targets"][0],
                        "database": dsn.rsplit("/", 1)[1].split("?", 1)[0]}
    return {"version": 1, "mode": "allinone", "thresholds": dict(v2.DEFAULTS),
            "targets": targets, "network": network, "postgres_exporter": exporter}


def telemetry_from_repo(root=ROOT):
    """Collector config and scrape identity, from compose and prometheus.yml only."""
    document = yaml.safe_load((root / "docker-compose.yml").read_text())
    compose = document["services"]
    jobs = {job["job_name"]: job for job in yaml.safe_load((root / "monitoring/prometheus/prometheus.yml").read_text())["scrape_configs"]}
    missing = [job for job in (*PRODUCERS, "leafy-telemetry") if job not in jobs]
    if missing:
        raise ValueError("prometheus.yml lacks all-in-one producer jobs: " + ", ".join(missing))
    targets = jobs["leafy-telemetry"]["static_configs"][0]["targets"]
    if len(targets) != 1:
        raise ValueError("leafy-telemetry must scrape exactly one collector")
    return {"job": "leafy-telemetry", "instance": targets[0],
            "config": {"site": v2.ALLINONE["site"], "source": v2.ALLINONE["source"], "project": document["name"],
                       "targets": {s: compose[s]["container_name"] for s in TELEMETRY_SERVICES if s in compose}}}


def pin_producers(expr):
    """Add job="<producer>" to every selector of the metrics PRODUCERS lists."""
    for job, metrics in PRODUCERS.items():
        for metric in metrics:
            pattern = re.compile(r"\b" + metric + r"\b(\{([^}]*)\})?")
            def add(m, job=job, metric=metric):
                if m.group(2) is not None and re.search(r"\bjob\s*=", m.group(2)):
                    raise ValueError("producer already pinned: " + m.group(0))
                inner = m.group(2)
                return metric + "{job=" + json.dumps(job) + ("," + inner if inner else "") + "}"
            expr = pattern.sub(add, expr)
    return expr


def legacy_copy(root=ROOT):
    groups, dropped = [], []
    for path in LEGACY:
        for group in yaml.safe_load((root / path).read_text())["groups"]:
            keep = [r for r in group["rules"] if r["alert"] not in REPLACED]
            dropped += [r["alert"] for r in group["rules"] if r["alert"] in REPLACED]
            groups.append({**group, "rules": keep})
    if sorted(dropped) != sorted(REPLACED):
        raise ValueError("legacy rules to replace not found exactly once: " + ", ".join(sorted(dropped)))
    note = "".join("# 원본: " + p + "\n" for p in LEGACY)
    note += "".join("# 대체되어 뺌: " + k + " -> " + v + "\n" for k, v in REPLACED.items())
    return HEADER + note + yaml.safe_dump({"groups": groups}, allow_unicode=True, sort_keys=False)


def prometheus_legacy_copy(targets, root=ROOT):
    document = yaml.safe_load((root / PROMETHEUS_SOURCE).read_text())
    rules = [rule for group in document["groups"] for rule in group["rules"]]
    if sorted(rule["alert"] for rule in rules) != sorted(PROMETHEUS_TARGETS):
        raise ValueError("review the all-in-one identity labels for the current Prometheus alerts")
    for rule in rules:
        alert = rule["alert"]
        service = PROMETHEUS_TARGETS[alert]
        if service is None:
            service, target = '{{ reReplaceAll "^leafy-" "" $labels.name }}', "{{ $labels.name }}"
        else:
            target = targets[service]
        runtime = "container"
        if alert == "HighNetworkReceive":
            # The original macOS fallback measures the Docker VM's root cgroup.
            host = '{{ if eq $labels.id "/" }}'
            service = host + "docker-vm{{ else }}" + service + "{{ end }}"
            target = host + "docker-vm{{ else }}" + target + "{{ end }}"
            runtime = host + "host{{ else }}container{{ end }}"
        rule["expr"] = pin_producers(rule["expr"])
        # Exporter scrape identities and transient cgroup IDs are not observation identities.
        rule["labels"].update(site=v2.ALLINONE["site"], source=v2.ALLINONE["source"],
                              service=service, runtime=runtime, target=target, id="", job="", instance="")
    return HEADER + "# 원본: " + PROMETHEUS_SOURCE + "\n" + yaml.safe_dump(
        document, allow_unicode=True, sort_keys=False)


def observation_bindings_env(targets, network=None, telemetry=None):
    rows = []
    for service, target in targets.items():
        identity = {"site": v2.ALLINONE["site"], "source": v2.ALLINONE["source"],
                    "service": service, "runtime": "container", "target": target}
        row = {"identity": identity, "match": {"site": identity["site"], "target": target},
               "logs": {"site": identity["site"], "service": service,
                        "runtime": identity["runtime"], "container_name": target}}
        # Zeek shares backend's network namespace, so backend is the only verified network mapping.
        if network is not None and service == "backend":
            row["network"] = {"observer": network["observer"], "observer_instance": network["observer_instance"]}
        # No container id: it changes on every recreate. gc-telemetry-v1 selects by the collector's
        # scrape identity plus all five identity labels, which it attaches only after an exact
        # cAdvisor id == Docker full id match on each scrape.
        if telemetry is not None and service in telemetry["config"]["targets"]:
            if telemetry["config"]["targets"][service] != target:
                raise ValueError("telemetry target differs from the binding target: " + service)
            row["metrics"] = {"job": telemetry["job"], "instance": telemetry["instance"], **identity}
            row["metrics_profile"] = "gc-telemetry-v1"
        rows.append(row)
    # Compose resolves the second assignment from the project environment first,
    # then falls back to the literal JSON parsed by the first assignment.
    return (HEADER + "# 값 우선순위: 셸, 프로젝트 .env, 아래 기본값\n"
            + "OBSERVATION_BINDINGS='" + json.dumps(rows, separators=(",", ":")) + "'\n"
            + "OBSERVATION_BINDINGS=${OBSERVATION_BINDINGS}\n")


def render(config, allowlist, telemetry):
    logs, prom, excluded = v2.build_allinone(config, allowlist)
    prom = [{**r, "expr": pin_producers(r["expr"])} for r in prom]
    note = "".join("# 제외: " + e + "\n" for e in excluded)
    return {
        "legacy": legacy_copy(),
        "loki": HEADER + note + yaml.safe_dump({"groups": [{"name": "scenario-v2-allinone-logs", "interval": "5s", "rules": logs}]},
                                              allow_unicode=True, sort_keys=False),
        "prometheus": HEADER + note + yaml.safe_dump({"groups": [{"name": "scenario-v2-allinone-metrics", "interval": "5s", "rules": prom}]},
                                                    allow_unicode=True, sort_keys=False),
        "prometheus_legacy": prometheus_legacy_copy(config["targets"]),
        "bindings": observation_bindings_env(config["targets"], config["network"], telemetry),
        "telemetry": json.dumps(telemetry["config"], indent=2) + "\n",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="compare with committed files; write nothing")
    args = parser.parse_args(argv)
    allowlist = yaml.safe_load((ROOT / "aiops/policy/allowlist.yml").read_text())
    rendered = render(profile_from_repo(), allowlist, telemetry_from_repo())
    stale = [k for k, text in rendered.items() if not OUTPUTS[k].exists() or OUTPUTS[k].read_text() != text]
    if args.check:
        for k in stale:
            print("STALE: " + str(OUTPUTS[k].relative_to(ROOT)))
        return 1 if stale else 0
    for k, text in rendered.items():
        OUTPUTS[k].parent.mkdir(parents=True, exist_ok=True)
        OUTPUTS[k].write_text(text)
    print("written: " + ", ".join(str(p.relative_to(ROOT)) for p in OUTPUTS.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
