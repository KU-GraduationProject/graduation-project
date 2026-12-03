"""Generate rules for the split deployment (measurement PC runs Leafy, AIOps PC runs Loki/Prometheus).

Inputs: the aiops-bundle.json that tools/split_setup/split_setup.py made on the Leafy PC
(only site/source/container names and the observer name/instance are read; addresses and
container IDs never reach the profile or the rules) and the shared allowlist.
The observer instance is the measurement PC observer.yml value (#128): the same value goes into
the backend network binding (split_setup.py aiops), so alerts and Pipeline evidence match.
  python tools/rulepack/generate_v2_split.py --bundle aiops-bundle.json   # write profile + rules
  python tools/rulepack/generate_v2_split.py [--bundle ...] --check       # exit 1 if stale, write nothing
Host PostgreSQL identity: LEAFY_HOST_PG_SOURCE / LEAFY_HOST_PG_TARGET (defaults in split_setup.HOST_PG_DEFAULTS).
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "split_setup"))
import scenario_v2 as v2
import split_setup

ROOT = Path(__file__).resolve().parents[2]
PROFILE_DIR = ROOT / "tools/rulepack/profiles"
# The AIOps compose (docker-compose.aiops.yml) mounts these. The frozen originals under
# monitoring/{loki,prometheus}/rules stay untouched; the copies here drop the alerts the
# split rules replace, so one event alerts once.
OUTPUTS = {"loki": ROOT / "monitoring/loki/rules-split/fake/v2-split.rules.yml",
           "legacy": ROOT / "monitoring/loki/rules-split/fake/legacy.rules.yml",
           "prometheus": ROOT / "monitoring/prometheus/rules-split/v2-split.rules.yml",
           "prometheus_legacy": ROOT / "monitoring/prometheus/rules-split/alert.rules.yml"}
LEGACY = ("monitoring/loki/rules/fake/security-rules.yml", "monitoring/loki/rules/fake/network-allowlist.yml")
PROMETHEUS_SOURCE = "monitoring/prometheus/rules/alert.rules.yml"
PROMETHEUS_TARGETS = {"HighCpuUsage": None, "HighMemoryUsage": None, "ContainerRestarted": None,
                      "HighNetworkReceive": None, "HighNginxRequestRate": "frontend", "HighPostgresConnections": "db"}
HEADER = ("# ⚠ 자동 생성 파일 — 손으로 고치지 말 것. 2차 V2 룰팩 분리 구성 모드 (#93)\n"
          "# 재생성: python tools/rulepack/generate_v2_split.py --bundle <aiops-bundle.json>  (검사: --check)\n")


def replaced(config):
    """alert -> replacement for the Loki legacy copy (same event, one alert)."""
    out = {"VulnerabilityScanningDetected": "V2ReconScan (same 4xx >50/1m, scoped to the site's frontend)",
           "PathTraversalAttempt": "PathTraversalAttempt (split: real traversal only; /.git /.env probes -> V2ReconScan)",
           "SQLInjectionAttempt": "SQLInjectionAttempt (split: URL-encoded forms added, scoped to the site's frontend)"}
    if config["host_postgres"]:
        out["UnauthorizedDBAccess"] = "UnauthorizedDBAccess (split: scoped to the host PostgreSQL)"
    return out


def profile_from_bundle(bundle, environ=None):
    """Only site/source/container names and the observer come from the bundle; the rest is fixed by the split contract."""
    site, source = bundle["site"], bundle["source"]
    targets = {t["service"]: t["name"] for t in bundle["targets"]}
    targets = {s: targets[s] for s in v2.SPLIT_SERVICES if s in targets}
    if len(targets) != len(bundle["targets"]):
        raise ValueError("bundle targets must be unique frontend/backend/minio containers")
    return {"version": 1, "mode": "split", "site": site, "source": source, "thresholds": dict(v2.DEFAULTS),
            "targets": targets,
            # Fails (SetupError) on a missing/null instance: never drop the network rules silently.
            "network": split_setup.bundle_network(bundle) if "backend" in targets else None,
            "host_postgres": split_setup.host_pg_identity(site, source, list(targets.values()), environ),
            "exporters": {k: dict(v) for k, v in v2.SPLIT_EXPORTERS.items()}}


def profile_text(config):
    return json.dumps(config, ensure_ascii=False, indent=2) + "\n"


def legacy_copy(config, root=ROOT):
    drop, groups, dropped = replaced(config), [], []
    for path in LEGACY:
        for group in yaml.safe_load((root / path).read_text())["groups"]:
            keep = [r for r in group["rules"] if r["alert"] not in drop]
            dropped += [r["alert"] for r in group["rules"] if r["alert"] in drop]
            groups.append({**group, "rules": keep})
    if sorted(dropped) != sorted(drop):
        raise ValueError("legacy rules to replace not found exactly once: " + ", ".join(sorted(dropped)))
    note = "".join("# 원본: " + p + "\n" for p in LEGACY)
    note += "".join("# 대체되어 뺌: " + k + " -> " + v + "\n" for k, v in drop.items())
    return HEADER + note + yaml.safe_dump({"groups": groups}, allow_unicode=True, sort_keys=False)


def prometheus_legacy_copy(config, root=ROOT):
    site, source, targets = config["site"], config["source"], config["targets"]
    pg, exporters = config["host_postgres"], config["exporters"]
    document = yaml.safe_load((root / PROMETHEUS_SOURCE).read_text())
    rules = [rule for group in document["groups"] for rule in group["rules"]]
    if sorted(rule["alert"] for rule in rules) != sorted(PROMETHEUS_TARGETS):
        raise ValueError("review the split identity labels for the current Prometheus alerts")
    keep, notes = [], []
    for rule in rules:
        alert = rule["alert"]
        runtime, rule_source = "container", source
        service = PROMETHEUS_TARGETS[alert]
        if alert == "HighNginxRequestRate":
            if "nginx" not in exporters:
                notes.append("# 제외: HighNginxRequestRate: nginx-exporter missing")
                continue
            rule["expr"] = f'rate(nginx_http_requests_total{v2.selector({"job": exporters["nginx"]["job"], "site": site})}[1m]) > 100'
            target = targets[service]
        elif alert == "HighPostgresConnections":
            if not pg or "postgres" not in exporters:
                notes.append("# 제외: HighPostgresConnections: host PostgreSQL identity or postgres-exporter missing")
                continue
            e = exporters["postgres"]
            rule["expr"] = f'pg_stat_activity_count{v2.selector({"job": e["job"], "site": site, "datname": e["database"]})} > 40'
            service, target, runtime, rule_source = "db", pg["target"], "host", pg["source"]
            # The original annotation names the compose DB container; split has none.
            rule["annotations"]["container"] = pg["target"]
        elif service is None:
            service, target = '{{ reReplaceAll "^leafy-" "" $labels.name }}', "{{ $labels.name }}"
        if alert == "HighNetworkReceive":
            # The original macOS fallback measures the Docker VM's root cgroup.
            host = '{{ if eq $labels.id "/" }}'
            service = host + "docker-vm{{ else }}" + service + "{{ end }}"
            target = host + "docker-vm{{ else }}" + target + "{{ end }}"
            runtime = host + "host{{ else }}container{{ end }}"
        # Exporter scrape identities and transient cgroup IDs are not observation identities.
        rule["labels"].update(site=site, source=rule_source, service=service, runtime=runtime,
                              target=target, id="", job="", instance="")
        keep.append(rule)
    for group in document["groups"]:
        group["rules"] = [r for r in group["rules"] if any(r is k for k in keep)]
    return (HEADER + "# 원본: " + PROMETHEUS_SOURCE + "\n" + "".join(n + "\n" for n in notes)
            + yaml.safe_dump(document, allow_unicode=True, sort_keys=False))


def render(config, allowlist):
    logs, prom, excluded = v2.build_split(config, allowlist)
    note = "".join("# 제외: " + e + "\n" for e in excluded)
    def group(name, rules):
        return HEADER + note + yaml.safe_dump({"groups": [{"name": name, "interval": "5s", "rules": rules}]},
                                              allow_unicode=True, sort_keys=False)
    return {"legacy": legacy_copy(config),
            "loki": group("scenario-v2-split-logs", logs),
            "prometheus": group("scenario-v2-split-metrics", prom),
            "prometheus_legacy": prometheus_legacy_copy(config)}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--bundle", help="aiops-bundle.json (site/source/targets only are read)")
    parser.add_argument("--site", default="gc-pc", help="committed profile to use without --bundle")
    parser.add_argument("--check", action="store_true", help="compare with committed files; write nothing")
    args = parser.parse_args(argv)
    try:
        if args.bundle:
            config = profile_from_bundle(json.loads(Path(args.bundle).read_text(encoding="utf-8")), os.environ)
        else:
            config = json.loads((PROFILE_DIR / f"split-{args.site}.json").read_text(encoding="utf-8"))
        rendered = render(config, yaml.safe_load((ROOT / "aiops/policy/allowlist.yml").read_text()))
    except (OSError, KeyError, TypeError, ValueError, split_setup.SetupError) as e:
        print("오류: " + str(e), file=sys.stderr)
        return 1
    files = {k: (OUTPUTS[k], text) for k, text in rendered.items()}
    files["profile"] = (PROFILE_DIR / f"split-{config['site']}.json", profile_text(config))
    stale = [path for path, text in files.values() if not path.exists() or path.read_text() != text]
    if args.check:
        for path in stale:
            print("STALE: " + str(path.relative_to(ROOT)))
        return 1 if stale else 0
    for path, text in files.values():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    print("written: " + ", ".join(str(p.relative_to(ROOT)) for p, _ in files.values()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
