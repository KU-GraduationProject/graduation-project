"""All-in-one scenario-v2 mode: fail-closed identity, reproducible committed rules, native signal regressions."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).parents[1]))
import generate_v2_allinone as gen
import prepare_release as release
import scenario_v2 as v2
from test_release_identity import profile
from test_scenario_v2 import config as split_config, event, native_matches

LOGCLI = os.getenv("M5_LOGCLI")
PROMTOOL = os.getenv("M5_PROMTOOL")
ROOT = gen.ROOT
sys.path.insert(0, str(ROOT / "aiops/pipeline"))
from identity import parse_bindings, resolve_identity


def observer_config():
    return yaml.safe_load((ROOT / "aiops/network-observer/config/observer.yml").read_text())["observer"]


def policy():
    return yaml.safe_load((ROOT / "aiops/policy/allowlist.yml").read_text())


def rules(kind):
    logs, prom, _ = v2.build_allinone(gen.profile_from_repo(), policy())
    return {"loki": logs, "prometheus": prom}[kind]


def by_name(kind, name):
    return next(r for r in rules(kind) if r["alert"] == name)


def inner(expr, window):
    return expr.split("count_over_time(", 1)[1].rsplit(" [" + window + "]", 1)[0]


def bindings():
    line = next(line for line in gen.OUTPUTS["bindings"].read_text().splitlines()
                if line.startswith("OBSERVATION_BINDINGS='"))
    return parse_bindings(line.removeprefix("OBSERVATION_BINDINGS='").removesuffix("'"))


def legacy_prometheus_rules():
    document = yaml.safe_load(gen.OUTPUTS["prometheus_legacy"].read_text())
    return {rule["alert"]: rule for group in document["groups"] for rule in group["rules"]}


class AllInOneContractTests(unittest.TestCase):
    def test_repo_profile_is_the_compose_fixed_identity(self):
        c = gen.profile_from_repo()
        self.assertEqual(c["targets"], v2.ALLINONE["targets"])
        observer = observer_config()
        self.assertEqual(c["network"], {"observer": observer["name"], "observer_instance": observer["instance"]})
        self.assertIsInstance(observer["instance"], str)
        self.assertTrue(observer["instance"].strip())
        self.assertEqual(c["postgres_exporter"], v2.ALLINONE["postgres_exporter"])
        self.assertEqual(c["thresholds"], v2.DEFAULTS)

    def test_fail_closed_on_other_names_placeholders_and_tuned_thresholds(self):
        changes = [lambda c: c["targets"].update(backend="other-backend"),
                   lambda c: c["targets"].update(backend="REPLACE_ME"),
                   lambda c: c["targets"].update(cache="leafy-cache"),
                   lambda c: c["targets"].update(db=None),
                   lambda c: c.update(targets={}),
                   lambda c: c.update(mode="split"),
                   lambda c: c.update(version=True),
                   lambda c: c["thresholds"].update(login_failures=3),
                   lambda c: c["network"].update(observer_instance=None),
                   lambda c: c["network"].update(observer_instance=""),
                   lambda c: c["network"].update(observer_instance="  "),
                   lambda c: c["network"].update(extra="x"),
                   lambda c: c["network"].update(observer="other-observer"),
                   lambda c: c["postgres_exporter"].update(database="other"),
                   lambda c: c["postgres_exporter"].update(instance="10.0.0.5:9187")]
        for change in changes:
            c = gen.profile_from_repo(); change(c)
            with self.subTest(config=c), self.assertRaises(ValueError):
                v2.build_allinone(c, policy())
        c = gen.profile_from_repo(); c["targets"].pop("backend")
        with self.assertRaises(ValueError):  # network requires backend
            v2.build_allinone(c, policy())

    def test_committed_rules_are_reproducible(self):
        self.assertEqual(gen.main(["--check"]), 0)
        rendered = gen.render(gen.profile_from_repo(), policy(), gen.telemetry_from_repo())
        self.assertEqual(rendered, gen.render(gen.profile_from_repo(), policy(), gen.telemetry_from_repo()))
        for k, text in rendered.items():
            self.assertEqual(gen.OUTPUTS[k].read_text(), text, k)

    def test_check_detects_stale_file_without_writing(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            stale = Path(directory) / "bindings.env"
            stale.write_text("# drift\n")
            with patch.dict(gen.OUTPUTS, bindings=stale):
                self.assertEqual(gen.main(["--check"]), 1)
            self.assertEqual(stale.read_text(), "# drift\n")

    def test_rules_bind_only_existing_labels_and_no_machine_specific_values(self):
        text = "".join(p.read_text() for p in gen.OUTPUTS.values())
        for forbidden in ("ts.net", "/docker/" + "0" * 4, "expected_action", "incident_class", "<nil>"):
            self.assertNotIn(forbidden, text)
        for r in rules("loki"):
            if 'log_type="network"' not in r["expr"]:
                self.assertIn('runtime="container"', r["expr"])
                self.assertIn('container_name="' + r["labels"]["target"] + '"', r["expr"])
                self.assertNotIn("source=", r["expr"].split("}", 1)[0])  # Loki `source` is stdout/stderr
            self.assertEqual({k: r["labels"][k] for k in ("site", "source", "runtime")},
                             {"site": "allinone", "source": "allinone-compose", "runtime": "container"})

    def test_no_double_alert_for_one_event(self):
        loaded = []
        for path in (gen.OUTPUTS["loki"], gen.OUTPUTS["legacy"]):
            loaded += [r["alert"] for g in yaml.safe_load(path.read_text())["groups"] for r in g["rules"]]
        self.assertEqual(len(loaded), len(set(loaded)), loaded)
        self.assertNotIn("VulnerabilityScanningDetected", loaded)
        self.assertNotIn("V2UnauthorizedDataTransfer", loaded)
        self.assertIn("UnauthorizedDataTransfer", loaded)
        prom = [r["alert"] for p in (gen.OUTPUTS["prometheus"], gen.OUTPUTS["prometheus_legacy"])
                for g in yaml.safe_load(p.read_text())["groups"] for r in g["rules"]]
        self.assertTrue(set(legacy_prometheus_rules()).isdisjoint(
            rule["alert"] for rule in rules("prometheus")))
        self.assertEqual({name: prom.count(name) for name in legacy_prometheus_rules()},
                         dict.fromkeys(legacy_prometheus_rules(), 1))

    def test_compose_mounts_generated_rules(self):
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
        self.assertIn("./monitoring/loki/rules-allinone:/loki/rules", compose["loki"]["volumes"])
        mounts = compose["prometheus"]["volumes"]
        for kind in ("prometheus", "prometheus_legacy"):
            rule_file = gen.OUTPUTS[kind]
            self.assertIn(f"./{rule_file.relative_to(ROOT)}:/etc/prometheus/rules/{rule_file.name}:ro", mounts)
        self.assertFalse(any(":/etc/prometheus/rules:" in m or m.endswith(":/etc/prometheus/rules")
                             for m in mounts))
        pipeline = compose["pipeline"]
        self.assertIn("./" + str(gen.OUTPUTS["bindings"].relative_to(ROOT)), pipeline["env_file"])
        self.assertNotIn("OBSERVATION_BINDINGS", pipeline["environment"])
        for service in gen.profile_from_repo()["targets"]:
            self.assertEqual(compose[service]["labels"]["aiops.site"], "allinone")
            self.assertIn("aiops.site", compose[service]["logging"]["options"]["labels"].split(","))
        prom = yaml.safe_load((ROOT / "monitoring/prometheus/prometheus.yml").read_text())
        self.assertIn("/etc/prometheus/rules/*.yml", prom["rule_files"])
        self.assertFalse(any(c.get("action") == "keep" for j in prom["scrape_configs"] for c in j.get("metric_relabel_configs", [])))

    def test_legacy_prometheus_copy_changes_only_labels(self):
        source = yaml.safe_load((ROOT / "monitoring/prometheus/rules/alert.rules.yml").read_text())
        expected = deepcopy(source)
        copies = legacy_prometheus_rules()
        self.assertEqual(len(copies), 6)
        for group in expected["groups"]:
            for rule in group["rules"]:
                original_labels = rule["labels"]
                rule["labels"] = copies[rule["alert"]]["labels"]
                rule["expr"] = gen.pin_producers(rule["expr"])
                self.assertEqual({k: rule["labels"][k] for k in original_labels}, original_labels)
                self.assertEqual({k: rule["labels"][k] for k in ("site", "source", "id", "job", "instance")},
                                 {"site": "allinone", "source": "allinone-compose", "id": "", "job": "", "instance": ""})
        self.assertEqual(yaml.safe_load(gen.OUTPUTS["prometheus_legacy"].read_text()), expected)

    def test_default_bindings_and_v2_alert_identities(self):
        rows = bindings()
        targets = gen.profile_from_repo()["targets"]
        self.assertEqual(len(rows), len(targets))
        for row in rows:
            service = row.identity.service
            self.assertEqual(row.identity.target, targets[service])
            self.assertEqual(row.match, {"site": "allinone", "target": targets[service]})
            self.assertEqual(row.logs, {"site": "allinone", "service": service, "runtime": "container",
                                        "container_name": targets[service]})
            if service in gen.TELEMETRY_SERVICES:
                identity = {k: getattr(row.identity, k) for k in ("site", "source", "service", "runtime", "target")}
                self.assertEqual(row.metrics, {"job": "leafy-telemetry", "instance": "leafy-telemetry:9108", **identity})
                self.assertEqual(row.metrics_profile, "gc-telemetry-v1")
            else:  # the collector rejects db; no metrics scope rather than a guessed one
                self.assertEqual((row.metrics, row.metrics_profile), ({}, "cadvisor"))
            network = gen.profile_from_repo()["network"]
            self.assertEqual(row.network, network if service == "backend" else {})
        for rule in rules("loki") + rules("prometheus"):
            labels, annotations = rule["labels"], rule["annotations"]
            with self.subTest(alert=rule["alert"], labels=labels):
                identity, _, status = resolve_identity(labels, annotations, rows)
                self.assertEqual((identity.target, status), (labels["target"], "resolved"))
                for extras in ({"id": "/docker/" + "a" * 64}, {"target": "leafy-unmapped"}):
                    self.assertNotEqual(resolve_identity({**labels, **extras}, annotations, rows)[2], "resolved")

    def test_observer_instance_flows_from_observer_yml_to_rules_and_backend_binding(self):
        instance = observer_config()["instance"]
        network_rules = [r for r in rules("loki") if 'log_type="network"' in r["expr"]]
        self.assertLessEqual({"V2RepeatedExternalConnections", "V2InternalPortScan"}, {r["alert"] for r in network_rules})
        for r in network_rules:
            self.assertIn("| v2_observer_instance=" + json.dumps(instance) + " ", r["expr"])
            self.assertNotIn("<nil>", r["expr"])
        backend = next(row for row in bindings() if row.identity.service == "backend")
        self.assertEqual(backend.network["observer_instance"], instance)

    def test_generated_bindings_env_parses(self):
        rows = bindings()  # parse_bindings raises on any contract violation
        self.assertEqual([row.identity.service for row in rows if row.network], ["backend"])

    def test_metrics_scope_never_pins_a_container_id(self):
        text = gen.OUTPUTS["bindings"].read_text()
        self.assertNotIn("/docker/", text)
        self.assertNotIn('"id"', text)

    def test_collector_config_is_generated_from_compose_and_accepted(self):
        telemetry = gen.telemetry_from_repo()
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
        self.assertEqual(json.loads(gen.OUTPUTS["telemetry"].read_text()), telemetry["config"])
        self.assertEqual(telemetry["config"], {
            "site": "allinone", "source": "allinone-compose", "project": compose["name"],
            "targets": {s: compose["services"][s]["container_name"] for s in gen.TELEMETRY_SERVICES}})
        sys.path.insert(0, str(ROOT / "deploy/leafy-pc/telemetry"))
        import exporter
        self.assertEqual(exporter.Config.load(gen.OUTPUTS["telemetry"]).targets, telemetry["config"]["targets"])
        service = compose["services"]["leafy-telemetry"]
        self.assertIn("./" + str(gen.OUTPUTS["telemetry"].relative_to(ROOT)) + ":/config/config.json:ro", service["volumes"])
        self.assertIn("/var/run/docker.sock:/var/run/docker.sock:ro", service["volumes"])
        self.assertNotIn("ports", service)
        self.assertIn("http://cadvisor:8080/metrics", service["command"])

    def test_every_allinone_producer_input_is_pinned(self):
        self.assertEqual(gen.pin_producers('container_name_info'), 'container_name_info{job="pipeline-metadata"}')
        self.assertEqual(gen.pin_producers('container_cpu_usage_seconds_total{cpu="total"}'),
                         'container_cpu_usage_seconds_total{job="cadvisor",cpu="total"}')
        with self.assertRaises(ValueError):
            gen.pin_producers('container_name_info{job="leafy-telemetry"}')
        import re
        for kind in ("prometheus", "prometheus_legacy"):
            for group in yaml.safe_load(gen.OUTPUTS[kind].read_text())["groups"]:
                for rule in group["rules"]:
                    for job, metrics in gen.PRODUCERS.items():
                        for metric in metrics:
                            for m in re.finditer(r"\b" + metric + r"\b(\{[^}]*\})?", rule["expr"]):
                                self.assertIn('job="' + job + '"', m.group(1) or "", (kind, rule["alert"], m.group(0)))

    def test_generator_fails_on_null_or_empty_instance(self):
        source = (ROOT / "aiops/network-observer/config/observer.yml").read_text()
        for value in (None, "", "  "):
            with self.subTest(instance=value), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                for rel in ("docker-compose.yml", "monitoring/prometheus/prometheus.yml"):
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_text((ROOT / rel).read_text())
                cfg = yaml.safe_load(source)
                cfg["observer"]["instance"] = value
                path = root / "aiops/network-observer/config/observer.yml"
                path.parent.mkdir(parents=True)
                path.write_text(yaml.safe_dump(cfg))
                with self.assertRaises(ValueError):
                    gen.profile_from_repo(root)

    def test_split_mode_output_unchanged_and_guard_kept(self):
        b = release.render(profile(), split_config())
        logs = yaml.safe_load(b["loki/fake/release.rules.yml"])["groups"][0]["rules"]
        net = next(r for r in logs if r["alert"] == "V2InternalPortScan")
        self.assertIn('v2_observer_instance="fixture-capture"', net["expr"])
        self.assertNotIn("<nil>", "".join(b.values()))
        self.assertNotIn("PathTraversalAttempt", {r["alert"] for r in logs if r["labels"].get("rulepack") == "scenario-v2"})
        r = subprocess.run([sys.executable, str(ROOT / "tools/rulepack/prepare_release.py"), "--profile", "/dev/null",
                            "--output", str(ROOT / "monitoring/x")], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((ROOT / "monitoring/x").exists())


@unittest.skipUnless(LOGCLI, "M5_LOGCLI not set")
class AllInOneNativeLogTests(unittest.TestCase):
    def test_native_all_expressions_parse(self):
        for r in rules("loki"):
            result = subprocess.run([LOGCLI, "fmt"], input=r["expr"], text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, r["alert"] + ": " + result.stderr)

    def test_native_path_traversal_real_only_c_l_and_s1_b_do_not_match(self):
        sys.path.insert(0, str(ROOT / "scenarios"))
        from v2 import c_l_broken_link as cl, s1b_recon_scan as s1b
        p = inner(by_name("loki", "PathTraversalAttempt")["expr"], "2m")
        def row(i, uri):
            return {"fixture_id": i, "status": "404", "request_uri": uri}
        normal = [row("cl%d" % n, u.replace("http://127.0.0.1:80", "")) for n, u in enumerate(cl.build_urls(20))]
        scan = [row("s1b%d" % n, u.replace("http://127.0.0.1:80", "")) for n, u in enumerate(s1b.build_urls(60))]
        scan += [row("env", "/.env"), row("git", "/.git/config")]
        attack = [row("raw", "/files/../../etc/passwd"), row("enc", "/files/%2e%2e%2f%2e%2e%2fsecret"),
                  row("dbl", "/a/%252e%252e%252fx"), row("win", "/a/..\\\\b"), row("passwd", "/x?f=%2Fetc%2Fpasswd")]
        bad = ['{"fixture_id":"textline","message":"GET /../etc/passwd"}', {"fixture_id": "array-uri", "request_uri": ["/../x"]}]
        self.assertEqual(native_matches(p, normal + scan + attack + bad), {"raw", "enc", "dbl", "win", "passwd"})

    def test_native_configured_observer_instance_backend_only(self):
        observer = observer_config()
        base = {"observer": observer["name"], "observer_instance": observer["instance"], "src_container": "leafy-backend"}
        p = v2.allinone_network_pipeline(gen.profile_from_repo())
        rows = [event(fixture_id="ok", **base), event(fixture_id="other-observer", **{**base, "observer": "x"}),
                event(fixture_id="null-instance", **{**base, "observer_instance": None}),
                event(fixture_id="other-instance", **{**base, "observer_instance": observer["instance"] + "-other"}),
                event(fixture_id="other-container", **{**base, "src_container": "leafy-frontend"}),
                event(fixture_id="other-service", **{**base, "src_service": "frontend"})]
        self.assertEqual(native_matches(p, rows), {"ok"})

    def test_native_container_db_log_patterns(self):
        for name, lines, expected in [
            ("UnauthorizedDBAccess", ['2026-11-29 10:00:00 KST [42] user=leafy,db=leafy,client=10.210.0.5 FATAL:  password authentication failed for user "leafy"', "connection authorized"], {"0"}),
            ("DBConnectionLimit", ["2026-11-29 10:00:00 KST [43] user=leafy,db=leafy,client=10.210.0.5 FATAL:  sorry, too many clients already",
                                   "FATAL:  remaining connection slots are reserved for roles with the SUPERUSER attribute",
                                   "LOG:  connection received: host=10.210.0.5"], {"0", "1"})]:
            p = inner(by_name("loki", name)["expr"], "2m")
            self.assertEqual(native_matches(p, [{"fixture_id": str(n), "message": s} for n, s in enumerate(lines)]), expected)


@unittest.skipUnless(PROMTOOL, "M5_PROMTOOL not set")
class AllInOneNativeMetricTests(unittest.TestCase):
    def promtool(self, rule, tests):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "rules.yml").write_text(yaml.safe_dump({"groups": [{"name": "fixture", "interval": "5s", "rules": [rule]}]}))
            (p / "tests.yml").write_text(yaml.safe_dump({"rule_files": [str(p / "rules.yml")], "evaluation_interval": "5s", "tests": tests}))
            r = subprocess.run([PROMTOOL, "test", "rules", str(p / "tests.yml")], text=True, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_native_db_read_surge_container_exporter(self):
        r = by_name("prometheus", "V2DBReadSurge")
        m = 'pg_stat_database_tup_returned{job="postgres-exporter",instance="postgres-exporter:9187",datname="%s",datid="16384"}'
        self.promtool(r, [
            {"interval": "5s", "input_series": [{"series": m % "leafy", "values": "0+100000x72"}, {"series": m % "postgres", "values": "0+10000000x72"}],
             "alert_rule_test": [{"eval_time": "2m", "alertname": r["alert"], "exp_alerts": [{"exp_labels": r["labels"], "exp_annotations": r["annotations"]}]}]},
            {"interval": "5s", "input_series": [{"series": m % "leafy", "values": "0+40000x72"}],
             "alert_rule_test": [{"eval_time": "2m", "alertname": r["alert"], "exp_alerts": []}]}])

    def test_native_legacy_alert_labels_and_binding_resolution(self):
        rows = bindings()
        copies = legacy_prometheus_rules()
        info = ('container_name_info{id="/docker/example",name="leafy-backend"}', "1x90")
        cases = [
            ("HighCpuUsage", "backend", {"name": "leafy-backend"}, [
                ('container_cpu_usage_seconds_total{id="/docker/example",cpu="total"}', "0+5x90"), info]),
            ("HighMemoryUsage", "backend", {"name": "leafy-backend"}, [
                ('container_memory_working_set_bytes{id="/docker/example"}', "95x90"),
                ('container_spec_memory_limit_bytes{id="/docker/example"}', "100x90"), info]),
            ("ContainerRestarted", "backend", {"name": "leafy-backend"}, [
                ('aiops_docker_container_restarts_total{name="leafy-backend"}', "0+1x90")]),
            ("HighNetworkReceive", "minio", {"name": "leafy-minio"}, [
                ('container_network_receive_bytes_total{id="/docker/example",interface="eth0",name="leafy-minio"}', "0+60000000x90")]),
            ("HighNetworkReceive", "docker-vm", {}, [
                ('container_network_receive_bytes_total{id="/",interface="eth0",job="cadvisor",instance="cadvisor:8080"}', "0+60000000x90")]),
            ("HighNginxRequestRate", "frontend", {}, [
                ('nginx_http_requests_total{job="nginx-exporter",instance="nginx-exporter:9113"}', "0+200x90")]),
            ("HighPostgresConnections", "db", {"datname": "leafy"}, [
                ('pg_stat_activity_count{job="postgres-exporter",instance="postgres-exporter:9187",datname="leafy"}', "41x90")]),
        ]
        def producer(name):
            metric = name.split("{", 1)[0]
            job = next((j for j, ms in gen.PRODUCERS.items() if metric in ms), None)
            return name if job is None or "job=" in name else name.replace("{", '{job="' + job + '",', 1)
        def collector_copy(name):
            # The leafy-telemetry collector exports the same names with its own job and identity labels.
            metric = name.split("{", 1)[0]
            if not any(metric in ms for ms in gen.PRODUCERS.values()) or 'id="/"' in name:
                return []
            labels = name.split("{", 1)[1].rstrip("}")
            labels = ",".join(l for l in labels.split(",") if not l.startswith(("job=", "instance=")))
            return [metric + '{job="leafy-telemetry",instance="leafy-telemetry:9108",site="allinone",' + labels + "}"]
        for alert, service, carried_labels, series in cases:
            series = [(producer(n), v) for n, v in series] + [(c, v) for n, v in series for c in collector_copy(n)]
            with self.subTest(alert=alert, service=service):
                rule = copies[alert]
                host = service == "docker-vm"
                target = service if host else "leafy-" + service
                labels = {**carried_labels, **{k: rule["labels"][k] for k in ("severity", "category")},
                          "site": "allinone", "source": "allinone-compose", "service": service,
                          "runtime": "host" if host else "container", "target": target}
                annotations = {**rule["annotations"], "container": "unknown (host-level)" if host else target}
                self.promtool(rule, [{
                    "interval": "5s",
                    "input_series": [{"series": name, "values": values} for name, values in series],
                    "alert_rule_test": [{"eval_time": "6m", "alertname": alert,
                                         "exp_alerts": [{"exp_labels": labels, "exp_annotations": annotations}]}],
                }])
                identity, _, status = resolve_identity(labels, annotations, rows)
                self.assertEqual((identity.target, status), (target, "source_unmapped" if host else "resolved"))
                for extras in ({"id": "/docker/" + "a" * 64}, {"target": "leafy-unmapped"}):
                    self.assertNotEqual(resolve_identity({**labels, **extras}, annotations, rows)[2], "resolved")

    def test_native_cpu_without_traffic_fires_only_when_requests_flat(self):
        generated = yaml.safe_load(gen.OUTPUTS["prometheus"].read_text())["groups"][0]["rules"]  # producer-pinned
        r = next(x for x in generated if x["alert"] == "CpuSaturationWithoutTraffic" and x["labels"]["target"] == "leafy-backend")
        cpu = 'container_cpu_usage_seconds_total{job="cadvisor",id="/docker/abc",cpu="total"}'
        info = 'container_name_info{job="pipeline-metadata",id="/docker/abc",name="leafy-backend"}'
        nginx = "nginx_http_requests_total"
        steps = 12 * 40  # 40 minutes at 5s
        # Same names from the leafy-telemetry collector must not double the join or the sum.
        collector = [{"series": 'container_cpu_usage_seconds_total{job="leafy-telemetry",site="allinone",id="/docker/abc",cpu="total"}',
                      "values": "0+5x%d" % steps},
                     {"series": 'container_name_info{job="leafy-telemetry",site="allinone",id="/docker/abc",name="leafy-backend"}',
                      "values": "1x%d" % steps}]
        busy = {"series": cpu, "values": "0+5x%d" % steps}           # 1 core sustained
        def short(spike_steps):  # C-b: CPU high only for spike_steps samples at the end
            return {"series": cpu, "values": "0+0.25x%d 0+5x%d" % (steps - spike_steps, spike_steps)}
        flat = {"series": nginx, "values": "0+10x%d" % steps}        # 2 rps steady
        def surge(n):  # request surge in the last n samples
            return {"series": nginx, "values": "0+10x%d %d+200x%d" % (steps - n, 10 * (steps - n), n)}
        info_s = {"series": info, "values": "1x%d" % steps}
        busy_with_collector = [busy, *collector]
        expected = [{"exp_labels": r["labels"], "exp_annotations": r["annotations"]}]
        self.promtool(r, [
            {"interval": "5s", "input_series": [*busy_with_collector, flat, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": expected}]},
            # F1-a / C-b shape: CPU rises together with nginx requests -> no alert
            {"interval": "5s", "input_series": [short(60), surge(60), info_s], "alert_rule_test": [{"eval_time": "39m55s", "alertname": r["alert"], "exp_alerts": []}]},
            # C-b duration (<=60s high CPU) even without request data change -> below the 2m hold
            {"interval": "5s", "input_series": [short(12), flat, info_s], "alert_rule_test": [{"eval_time": "39m55s", "alertname": r["alert"], "exp_alerts": []}]},
            # No nginx data: cannot claim traffic stayed flat -> no alert
            {"interval": "5s", "input_series": [busy, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": []}]}])


if __name__ == "__main__":
    unittest.main()
