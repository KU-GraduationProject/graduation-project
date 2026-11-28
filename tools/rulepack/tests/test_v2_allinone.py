"""All-in-one scenario-v2 mode: fail-closed identity, reproducible committed rules, native signal regressions."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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


def policy():
    return yaml.safe_load((ROOT / "aiops/policy/allowlist.yml").read_text())


def rules(kind):
    logs, prom, _ = v2.build_allinone(gen.profile_from_repo(), policy())
    return {"loki": logs, "prometheus": prom}[kind]


def by_name(kind, name):
    return next(r for r in rules(kind) if r["alert"] == name)


def inner(expr, window):
    return expr.split("count_over_time(", 1)[1].rsplit(" [" + window + "]", 1)[0]


class AllInOneContractTests(unittest.TestCase):
    def test_repo_profile_is_the_compose_fixed_identity(self):
        c = gen.profile_from_repo()
        self.assertEqual(c["targets"], v2.ALLINONE["targets"])
        self.assertEqual(c["network"], {"observer": "network-observer", "observer_instance": None})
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
                   lambda c: c["network"].update(observer_instance="capture-1"),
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
        rendered = gen.render(gen.profile_from_repo(), policy())
        self.assertEqual(rendered, gen.render(gen.profile_from_repo(), policy()))
        for k, text in rendered.items():
            self.assertEqual(gen.OUTPUTS[k].read_text(), text, k)

    def test_check_detects_stale_file_without_writing(self):
        path = gen.OUTPUTS["prometheus"]
        original = path.read_text()
        try:
            path.write_text(original + "# drift\n")
            self.assertEqual(gen.main(["--check"]), 1)
            self.assertEqual(path.read_text(), original + "# drift\n")
        finally:
            path.write_text(original)

    def test_rules_bind_only_existing_labels_and_no_machine_specific_values(self):
        text = "".join(p.read_text() for p in gen.OUTPUTS.values())
        for forbidden in ("ts.net", "/docker/" + "0" * 4, "expected_action", "incident_class", "observer_instance=\""):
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
        prom = [r["alert"] for p in (gen.OUTPUTS["prometheus"], ROOT / "monitoring/prometheus/rules/alert.rules.yml")
                for g in yaml.safe_load(p.read_text())["groups"] for r in g["rules"]]
        self.assertIn("HighCpuUsage", prom)  # existing rule kept

    def test_compose_mounts_generated_rules(self):
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
        self.assertIn("./monitoring/loki/rules-allinone:/loki/rules", compose["loki"]["volumes"])
        self.assertIn("./monitoring/prometheus/rules:/etc/prometheus/rules", compose["prometheus"]["volumes"])
        prom = yaml.safe_load((ROOT / "monitoring/prometheus/prometheus.yml").read_text())
        self.assertIn("/etc/prometheus/rules/*.yml", prom["rule_files"])
        self.assertFalse(any(c.get("action") == "keep" for j in prom["scrape_configs"] for c in j.get("metric_relabel_configs", [])))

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

    def test_native_null_observer_instance_backend_only(self):
        base = {"observer": "network-observer", "observer_instance": None, "src_container": "leafy-backend"}
        p = v2.allinone_network_pipeline(gen.profile_from_repo())
        rows = [event(fixture_id="ok", **base), event(fixture_id="other-observer", **{**base, "observer": "x"}),
                event(fixture_id="has-instance", **{**base, "observer_instance": "capture-1"}),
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

    def test_native_cpu_without_traffic_fires_only_when_requests_flat(self):
        r = next(x for x in rules("prometheus") if x["alert"] == "CpuSaturationWithoutTraffic" and x["labels"]["target"] == "leafy-backend")
        cpu = 'container_cpu_usage_seconds_total{id="/docker/abc",cpu="total"}'
        info = 'container_name_info{id="/docker/abc",name="leafy-backend"}'
        nginx = "nginx_http_requests_total"
        steps = 12 * 40  # 40 minutes at 5s
        busy = {"series": cpu, "values": "0+5x%d" % steps}           # 1 core sustained
        def short(spike_steps):  # C-b: CPU high only for spike_steps samples at the end
            return {"series": cpu, "values": "0+0.25x%d 0+5x%d" % (steps - spike_steps, spike_steps)}
        flat = {"series": nginx, "values": "0+10x%d" % steps}        # 2 rps steady
        def surge(n):  # request surge in the last n samples
            return {"series": nginx, "values": "0+10x%d %d+200x%d" % (steps - n, 10 * (steps - n), n)}
        info_s = {"series": info, "values": "1x%d" % steps}
        expected = [{"exp_labels": r["labels"], "exp_annotations": r["annotations"]}]
        self.promtool(r, [
            {"interval": "5s", "input_series": [busy, flat, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": expected}]},
            # F1-a / C-b shape: CPU rises together with nginx requests -> no alert
            {"interval": "5s", "input_series": [short(60), surge(60), info_s], "alert_rule_test": [{"eval_time": "39m55s", "alertname": r["alert"], "exp_alerts": []}]},
            # C-b duration (<=60s high CPU) even without request data change -> below the 2m hold
            {"interval": "5s", "input_series": [short(12), flat, info_s], "alert_rule_test": [{"eval_time": "39m55s", "alertname": r["alert"], "exp_alerts": []}]},
            # No nginx data: cannot claim traffic stayed flat -> no alert
            {"interval": "5s", "input_series": [busy, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": []}]}])


if __name__ == "__main__":
    unittest.main()
