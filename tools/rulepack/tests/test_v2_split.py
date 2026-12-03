"""Split-mode scenario-v2 rules: fail-closed identity, reproducible committed rules, native signal regressions."""
from copy import deepcopy
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).parents[1]))
import generate_v2_allinone as allinone
import generate_v2_split as gen
import scenario_v2 as v2
from test_scenario_v2 import event, native_matches

LOGCLI = os.getenv("M5_LOGCLI")
PROMTOOL = os.getenv("M5_PROMTOOL")
ROOT = gen.ROOT
sys.path.insert(0, str(ROOT / "aiops/pipeline"))
sys.path.insert(0, str(ROOT / "tools/split_setup"))
from identity import parse_bindings, resolve_identity
import split_setup

SITE = "gc-pc"


def policy():
    return yaml.safe_load((ROOT / "aiops/policy/allowlist.yml").read_text())


def profile():
    return json.loads((gen.PROFILE_DIR / f"split-{SITE}.json").read_text())


def build(config=None):
    return v2.build_split(config or profile(), policy())


def rules(kind):
    logs, prom, _ = build()
    return {"loki": logs, "prometheus": prom}[kind]


def by_name(kind, name):
    return next(r for r in rules(kind) if r["alert"] == name)


def inner(expr, window):
    return expr.split("count_over_time(", 1)[1].rsplit(" [" + window + "]", 1)[0]


def load_rules(path):
    return [r for g in yaml.safe_load(path.read_text())["groups"] for r in g["rules"]]


def legacy_prometheus_rules():
    return {r["alert"]: r for r in load_rules(gen.OUTPUTS["prometheus_legacy"])}


def fake_bundle():
    """Synthetic bundle: documentation addresses and made-up container ids."""
    targets = [{"service": s, "name": n, "container_id": c * 64} for s, n, c in
               (("backend", "leafy-backend", "a"), ("frontend", "leafy-frontend", "b"), ("minio", "leafy-minio", "c"))]
    return {"version": 1, "site": SITE, "source": "gc-pc-docker", "project": "p", "leafy_ip": "192.0.2.2",
            "aiops_ip": "192.0.2.1", "targets": targets, "network": split_setup.observer_network()}


def bridge_network():
    """S3 bridge observation point on the same measurement PC (observer-bridge.yml)."""
    return split_setup.observer_network(split_setup.OBSERVER_CONFIG.with_name("observer-bridge.yml"))


def bindings(config=None):
    config = config or profile()
    bundle = fake_bundle()
    env = {"LEAFY_HOST_PG_SOURCE": config["host_postgres"]["source"], "LEAFY_HOST_PG_TARGET": config["host_postgres"]["target"]}
    rows = split_setup.observation_bindings(bundle) + [split_setup.host_pg_binding(bundle, env)]
    return parse_bindings(json.dumps(rows))


class SplitContractTests(unittest.TestCase):
    def test_committed_profile_matches_bundle_derived_profile_and_defaults_live_in_split_setup(self):
        c = profile()
        self.assertEqual(c, gen.profile_from_bundle(fake_bundle(), {}))
        text = "".join(Path(ROOT / "tools/rulepack" / f).read_text() for f in ("scenario_v2.py", "generate_v2_split.py"))
        self.assertEqual(c["host_postgres"], {"site": SITE, **split_setup.HOST_PG_DEFAULTS})
        # The measurement PC observer.yml is the only source of the instance (#128).
        self.assertEqual((c["network"], c["thresholds"]), (split_setup.observer_network(), v2.DEFAULTS))
        self.assertEqual(c["network"]["observer"], v2.SPLIT_NETWORK["observer"])
        self.assertNotIn(c["network"]["observer_instance"], text)
        for default in split_setup.HOST_PG_DEFAULTS.values():
            self.assertNotIn(default, text)
        env = {"LEAFY_HOST_PG_SOURCE": "fixture-src", "LEAFY_HOST_PG_TARGET": "fixture-pg"}
        self.assertEqual(gen.profile_from_bundle(fake_bundle(), env)["host_postgres"],
                         {"site": SITE, "source": "fixture-src", "target": "fixture-pg"})

    def test_fail_closed_on_other_identities_placeholders_and_tuned_thresholds(self):
        changes = [lambda c: c["targets"].update(backend="leafy-frontend"),      # duplicate name
                   lambda c: c["targets"].update(backend="REPLACE_ME"),
                   lambda c: c["targets"].update(backend="bad name"),
                   lambda c: c["targets"].update(db="leafy-db"),                 # not a split service
                   lambda c: c["targets"].update(backend=None),
                   lambda c: c.update(targets={}),
                   lambda c: c.update(mode="allinone"),
                   lambda c: c.update(version=True),
                   lambda c: c.update(site="REPLACE_site"),
                   lambda c: c.update(source="stdout"),
                   lambda c: c.update(extra=1),
                   lambda c: c["thresholds"].update(login_failures=3),
                   lambda c: c["network"].update(observer_instance=None),
                   lambda c: c["network"].update(observer_instance=""),
                   lambda c: c["network"].update(observer_instance="REPLACE_ME"),
                   lambda c: c["network"].update(observer_instance="bad name"),
                   lambda c: c["network"].update(extra="x"),
                   lambda c: c["network"].pop("observer_instance"),
                   lambda c: c["network"].update(observer="other-observer"),
                   lambda c: c["host_postgres"].update(source=c["source"]),
                   lambda c: c["host_postgres"].update(site="other-site"),
                   lambda c: c["host_postgres"].update(target=c["targets"]["backend"]),
                   lambda c: c["host_postgres"].update(target="REPLACE"),
                   lambda c: c["host_postgres"].pop("target"),
                   lambda c: c["exporters"].update(redis={"job": "redis-exporter"}),
                   lambda c: c["exporters"]["postgres"].update(database="other"),
                   lambda c: c["exporters"]["nginx"].update(job="other"),
                   lambda c: c["exporters"]["nginx"].update(instance="10.0.0.5:9113")]
        for change in changes:
            c = profile(); change(c)
            with self.subTest(config=c), self.assertRaises(ValueError):
                build(c)
        for mutate in (lambda c: c["targets"].pop("backend"), lambda c: c["targets"].pop("frontend")):
            c = profile(); mutate(c)
            with self.assertRaises(ValueError):  # network needs backend, nginx exporter needs frontend
                build(c)

    def test_observer_instance_flows_from_bundle_to_rules_and_backend_binding_only(self):
        net = profile()["network"]
        network_rules = [r for r in rules("loki") if 'log_type="network"' in r["expr"]]
        self.assertEqual({r["alert"] for r in network_rules}, {"V2RepeatedExternalConnections", "V2InternalPortScan"})
        for r in network_rules:
            self.assertIn("| v2_observer_instance=" + json.dumps(net["observer_instance"]) + " ", r["expr"])
            self.assertNotIn("<nil>", r["expr"])
        rows = bindings()
        self.assertEqual([(b.identity.service, b.network) for b in rows if b.network], [("backend", net)])
        # The bridge observer is another observation point: never the backend binding's evidence.
        self.assertNotEqual(bridge_network()["observer_instance"], net["observer_instance"])
        self.assertEqual(bridge_network()["observer"], net["observer"])

    def test_bundle_without_observer_instance_fails(self):
        for change in (lambda b: b.pop("network"), lambda b: b["network"].update(observer_instance=None),
                       lambda b: b["network"].update(observer_instance="")):
            b = fake_bundle(); change(b)
            with self.subTest(bundle=b.get("network")), self.assertRaises(ValueError):
                gen.profile_from_bundle(b, {})
        b = fake_bundle(); b["targets"] = [t for t in b["targets"] if t["service"] != "backend"]; b.pop("network")
        self.assertIsNone(gen.profile_from_bundle(b, {})["network"])  # no backend -> no network rules, by reason

    def test_optional_producers_are_excluded_with_a_reason(self):
        c = profile(); c.update(network=None, host_postgres=None, exporters={})
        logs, prom, excluded = build(c)
        names = {r["alert"] for r in logs + prom}
        for gone in ("V2InternalPortScan", "V2RepeatedExternalConnections", "UnauthorizedDBAccess", "V2DBReadSurge",
                     "CpuSaturationWithoutTraffic"):
            self.assertNotIn(gone, names)
        self.assertIn("V2LoginBruteForce", names)
        self.assertEqual(len(excluded), 4)
        legacy = gen.legacy_copy(c)
        self.assertIn("UnauthorizedDBAccess", legacy.replace("# ", "").split("groups:")[1])  # not replaced -> stays
        copy = yaml.safe_load(gen.prometheus_legacy_copy(c))
        alerts = {r["alert"] for g in copy["groups"] for r in g["rules"]}
        self.assertTrue({"HighNginxRequestRate", "HighPostgresConnections"}.isdisjoint(alerts))

    def test_generated_alert_names_and_exclusions(self):
        logs, prom, excluded = build()
        self.assertEqual([r["alert"] for r in logs],
                         ["V2ReconScan", "PathTraversalAttempt", "SQLInjectionAttempt", "V2LoginBruteForce",
                          "V2DependencyErrors", "V2RepeatedExternalConnections", "V2InternalPortScan", "UnauthorizedDBAccess"])
        self.assertEqual([r["alert"] for r in prom], ["V2DBReadSurge"] + ["CpuSaturationWithoutTraffic"] * 3)
        self.assertTrue(any("UnauthorizedDataTransfer" in e for e in excluded))
        self.assertTrue(any("DBConnectionLimit" in e and "F2-c" in e for e in excluded))


class SplitGeneratorTests(unittest.TestCase):
    def test_committed_rules_are_reproducible(self):
        self.assertEqual(gen.main(["--check"]), 0)
        rendered = gen.render(profile(), policy())
        self.assertEqual(rendered, gen.render(profile(), policy()))
        for k, text in rendered.items():
            self.assertEqual(gen.OUTPUTS[k].read_text(), text, k)
        self.assertEqual((gen.PROFILE_DIR / f"split-{SITE}.json").read_text(), gen.profile_text(profile()))

    def test_check_with_bundle_compares_derived_profile_and_never_writes(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as d:
            bundle = Path(d) / "bundle.json"
            bundle.write_text(json.dumps(fake_bundle()))
            with patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("LEAFY_HOST_PG_")}):
                self.assertEqual(gen.main(["--bundle", str(bundle), "--check"]), 0)
            with patch.dict(os.environ, {"LEAFY_HOST_PG_TARGET": "other-pg"}):
                self.assertEqual(gen.main(["--bundle", str(bundle), "--check"]), 1)
            self.assertEqual(gen.main(["--bundle", str(Path(d) / "missing.json"), "--check"]), 1)

    def test_check_detects_stale_file_without_writing(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            stale = Path(directory) / "v2-split.rules.yml"
            stale.write_text("# drift\n")
            with patch.dict(gen.OUTPUTS, loki=stale):
                self.assertEqual(gen.main(["--check"]), 1)
            self.assertEqual(stale.read_text(), "# drift\n")

    def test_bundle_secrets_never_reach_profile_or_outputs(self):
        bundle = {**fake_bundle(), "agent_url": "https://example.ts.net", "aiops_ip": "100.64.0.1", "leafy_ip": "100.64.0.2"}
        bundle["targets"][0]["image_id"] = "sha256:" + "d" * 64
        c = gen.profile_from_bundle(bundle, {})
        text = gen.profile_text(c) + "".join(gen.render(c, policy()).values())
        text += "".join(p.read_text() for p in [*gen.OUTPUTS.values(), gen.PROFILE_DIR / f"split-{SITE}.json"])
        for forbidden in ("100.", "ts.net", "/docker/" + "a" * 4, "sha256:", "a" * 64, "expected_action", "incident_class"):
            self.assertNotIn(forbidden, text)
        self.assertFalse(re.search(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+\b", text), "no Tailscale addresses")

    def test_allinone_outputs_and_originals_untouched(self):
        self.assertEqual(allinone.main(["--check"]), 0)
        diff = subprocess.run(["git", "diff", "--quiet", "HEAD", "--", "monitoring/loki/rules", "monitoring/prometheus/rules",
                               "docker-compose.yml", "monitoring/loki/rules-allinone", "monitoring/prometheus/rules-allinone"],
                              cwd=ROOT).returncode
        self.assertEqual(diff, 0)

    def test_rules_bind_site_and_existing_labels_only(self):
        for r in rules("loki"):
            expr, labels = r["expr"], r["labels"]
            with self.subTest(alert=r["alert"]):
                self.assertEqual(labels["site"], SITE)
                self.assertEqual(labels["rulepack"], "scenario-v2")
                self.assertEqual(r["annotations"]["container"], labels["target"])
                if 'log_type="network"' in expr:
                    self.assertEqual(labels["source"], "gc-pc-docker")
                    continue
                head = expr.split("}", 1)[0]
                self.assertIn(f'site="{SITE}"', head)
                if labels["runtime"] == "container":
                    self.assertIn('runtime="container"', head)
                    self.assertIn(f'container_name="{labels["target"]}"', head)
                    self.assertEqual(labels["source"], "gc-pc-docker")
                    self.assertNotIn("source=", head)  # Loki `source` is stdout/stderr
                else:
                    self.assertEqual(labels["service"], "db")
                    self.assertEqual(labels["severity"], "critical")
                    for part in ('service="db"', 'runtime="host"', f'target="{labels["target"]}"'):
                        self.assertIn(part, head)
                    self.assertNotIn("container_name", head)

    def test_prometheus_rules_use_site_and_no_instance(self):
        for r in rules("prometheus"):
            with self.subTest(alert=r["alert"]):
                self.assertIn(f'site="{SITE}"', r["expr"])
                self.assertNotIn("instance", r["expr"])
                self.assertEqual(r["labels"]["site"], SITE)
        surge = by_name("prometheus", "V2DBReadSurge")
        self.assertIn('datname="leafy"', surge["expr"])
        self.assertEqual({k: surge["labels"][k] for k in ("service", "runtime", "target", "source")},
                         {"service": "db", "runtime": "host", **{k: profile()["host_postgres"][k] for k in ("target", "source")}})

    def test_no_double_alert_for_one_event(self):
        loki = [r["alert"] for p in (gen.OUTPUTS["loki"], gen.OUTPUTS["legacy"]) for r in load_rules(p)]
        self.assertEqual(len(loki), len(set(loki)), loki)
        for gone in ("VulnerabilityScanningDetected", "V2UnauthorizedDataTransfer", "V2UnauthorizedTransferEarly"):
            self.assertNotIn(gone, loki)
        self.assertIn("UnauthorizedDataTransfer", loki)
        prom = [r["alert"] for p in (gen.OUTPUTS["prometheus"], gen.OUTPUTS["prometheus_legacy"]) for r in load_rules(p)]
        legacy = legacy_prometheus_rules()
        self.assertEqual({name: prom.count(name) for name in legacy}, dict.fromkeys(legacy, 1))
        self.assertTrue(set(legacy).isdisjoint(r["alert"] for r in rules("prometheus")))

    def test_legacy_loki_copy_only_drops_replaced_alerts(self):
        original = [r["alert"] for p in gen.LEGACY for r in load_rules(ROOT / p)]
        kept = [r["alert"] for r in load_rules(gen.OUTPUTS["legacy"])]
        self.assertEqual(set(original) - set(kept), set(gen.replaced(profile())))
        self.assertEqual(kept, [a for a in original if a in kept])

    def test_compose_mounts_split_rules_and_labels(self):
        compose = yaml.safe_load((ROOT / "docker-compose.aiops.yml").read_text())["services"]
        self.assertIn("./monitoring/loki/rules-split:/loki/rules", compose["loki"]["volumes"])
        mounts = compose["prometheus"]["volumes"]
        for kind in ("prometheus", "prometheus_legacy"):
            f = gen.OUTPUTS[kind]
            self.assertIn(f"./{f.relative_to(ROOT)}:/etc/prometheus/rules/{f.name}:ro", mounts)
        self.assertFalse(any(m.startswith("./monitoring/prometheus/rules:") for m in mounts))
        self.assertFalse(any(":/etc/prometheus/rules:" in m or m.endswith(":/etc/prometheus/rules") for m in mounts))
        env = compose["fluentd"]["environment"]
        for k in ("SITE", "SOURCE", "TARGET"):
            self.assertEqual(env["LEAFY_HOST_PG_" + k], "${LEAFY_HOST_PG_%s:-}" % k)
        conf = (ROOT / "leafy/fluentd/fluent.conf").read_text().split("<label @POSTGRES>")[1].split("</label>")[0]
        for part in ("site \"#{ENV['LEAFY_HOST_PG_SITE']}\"", "observation_source \"#{ENV['LEAFY_HOST_PG_SOURCE']}\"",
                     "target \"#{ENV['LEAFY_HOST_PG_TARGET']}\"", "$._lbl_site", "$._lbl_observation_source", "$._lbl_target"):
            self.assertIn(part, conf)

    def test_all_in_one_compose_mounts_unchanged(self):
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())["services"]
        self.assertIn("./monitoring/loki/rules-allinone:/loki/rules", compose["loki"]["volumes"])
        for kind in ("prometheus", "prometheus_legacy"):
            f = allinone.OUTPUTS[kind]
            self.assertIn(f"./{f.relative_to(ROOT)}:/etc/prometheus/rules/{f.name}:ro", compose["prometheus"]["volumes"])

    def test_legacy_prometheus_copy_changes_only_labels_and_two_expressions(self):
        source = yaml.safe_load((ROOT / "monitoring/prometheus/rules/alert.rules.yml").read_text())
        expected = deepcopy(source)
        copies = legacy_prometheus_rules()
        self.assertEqual(len(copies), 6)
        exprs = {"HighNginxRequestRate": f'rate(nginx_http_requests_total{{job="nginx-exporter", site="{SITE}"}}[1m]) > 100',
                 "HighPostgresConnections": f'pg_stat_activity_count{{datname="leafy", job="postgres-exporter", site="{SITE}"}} > 40'}
        for group in expected["groups"]:
            for rule in group["rules"]:
                original_labels = rule["labels"]
                rule["labels"] = copies[rule["alert"]]["labels"]
                self.assertEqual({k: rule["labels"][k] for k in original_labels}, original_labels)
                self.assertEqual({k: rule["labels"][k] for k in ("site", "id", "job", "instance")},
                                 {"site": SITE, "id": "", "job": "", "instance": ""})
                if rule["alert"] in exprs:
                    rule["expr"] = exprs[rule["alert"]]
                if rule["alert"] == "HighPostgresConnections":
                    # The only annotation change: name the host PG target, not the compose leafy-db.
                    rule["annotations"]["container"] = rule["labels"]["target"]
        self.assertEqual(yaml.safe_load(gen.OUTPUTS["prometheus_legacy"].read_text()), expected)
        pg = copies["HighPostgresConnections"]["labels"]
        self.assertEqual((pg["service"], pg["runtime"], pg["target"], pg["source"]),
                         ("db", "host", profile()["host_postgres"]["target"], profile()["host_postgres"]["source"]))
        fe = copies["HighNginxRequestRate"]["labels"]
        self.assertEqual((fe["service"], fe["runtime"], fe["target"], fe["source"]),
                         ("frontend", "container", "leafy-frontend", "gc-pc-docker"))

    def test_split_setup_bindings_resolve_every_static_alert_identity(self):
        rows = bindings()
        self.assertEqual(len(rows), 4)
        static = rules("loki") + rules("prometheus") + [r for r in legacy_prometheus_rules().values()
                                                       if "{{" not in json.dumps(r["labels"])]
        self.assertEqual(len(static), 8 + 4 + 2)
        for rule in static:
            labels, annotations = {k: v for k, v in rule["labels"].items() if v != ""}, rule["annotations"]
            with self.subTest(alert=rule["alert"], target=labels["target"]):
                identity, _, status = resolve_identity(labels, annotations, rows)
                self.assertEqual((identity.target, status), (labels["target"], "resolved"))
                extras = [{"target": "leafy-unmapped"}]
                if labels["runtime"] == "container":  # another container's cAdvisor id must not resolve
                    extras.append({"id": "/docker/" + "f" * 64})
                for extra in extras:
                    self.assertNotEqual(resolve_identity({**labels, **extra}, annotations, rows)[2], "resolved")


@unittest.skipUnless(LOGCLI, "M5_LOGCLI not set")
class SplitNativeLogTests(unittest.TestCase):
    def test_native_all_expressions_parse(self):
        for r in rules("loki"):
            result = subprocess.run([LOGCLI, "fmt"], input=r["expr"], text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, r["alert"] + ": " + result.stderr)

    def test_native_sql_injection_matches_encoded_and_literal_not_normal(self):
        p = inner(by_name("loki", "SQLInjectionAttempt")["expr"], "2m")
        original = yaml.safe_load((ROOT / gen.LEGACY[0]).read_text())["groups"][0]["rules"]
        self.assertIn(v2.SQLI_ORIGINAL.replace("\\", "\\\\"), next(r for r in original if r["alert"] == "SQLInjectionAttempt")["expr"])
        row = lambda i, uri: {"fixture_id": i, "request_uri": uri, "status": "200"}
        attacks = [row("enc-or", "/api?id=1%20or%201%3D1"), row("enc-quote", "/login?user=admin%27--"),
                   row("enc-sleep", "/api?q=1%20and%20sleep%285%29"), row("lit-or", "/api?id=1 or 1=1"),
                   row("lit-union", "/api?id=1 union select 1"), row("lit-quote", "/login?user=admin'--"),
                   row("lit-sleep", "/api?q=sleep(5)"), row("lit-info", "/api?t=information_schema"),
                   row("lit-and", "/api?a=1 and 1=1"), row("lower-enc", "/api?id=1%20or%201%3d1")]
        normal = [row("n1", "/index.html?q=hello"), row("n2", "/api/products?page=2&sort=name"),
                  row("n3", "/static/js/main.js"), row("n4", "/api?color=1%20red%202"), row("n5", "/api?user=o'brien")]
        self.assertEqual(native_matches(p, attacks + normal), {r["fixture_id"] for r in attacks})

    def test_native_recon_scan_ignores_401_and_non_4xx(self):
        p = inner(by_name("loki", "V2ReconScan")["expr"], "1m")
        rows = [{"fixture_id": str(s), "status": str(s)} for s in (200, 301, 399, 400, 401, 403, 404, 499, 500)]
        rows += [{"fixture_id": "num", "status": 404}, "not json"]
        self.assertEqual(native_matches(p, rows), {"400", "403", "404", "499"})

    def test_native_path_traversal_matches_encoded_only_real_traversal(self):
        p = inner(by_name("loki", "PathTraversalAttempt")["expr"], "2m")
        rows = [{"fixture_id": i, "request_uri": u} for i, u in
                (("raw", "/files/../../etc/passwd"), ("enc", "/files/%2e%2e%2fsecret"), ("env", "/.env"), ("git", "/.git/config"),
                 ("ok", "/index.html"))]
        self.assertEqual(native_matches(p, rows), {"raw", "enc"})

    def test_native_configured_observer_instance_backend_only(self):
        net = profile()["network"]
        base = {"observer": net["observer"], "observer_instance": net["observer_instance"], "src_container": "leafy-backend"}
        p = v2.allinone_network_pipeline(profile())
        rows = [event(fixture_id="ok", **base), event(fixture_id="other-observer", **{**base, "observer": "x"}),
                event(fixture_id="null-instance", **{**base, "observer_instance": None}),
                event(fixture_id="bridge", **{**base, **bridge_network()}),
                event(fixture_id="other-container", **{**base, "src_container": "leafy-frontend"})]
        self.assertEqual(native_matches(p, rows), {"ok"})

    def test_native_host_postgres_jsonlog_authentication_failure(self):
        p = inner(by_name("loki", "UnauthorizedDBAccess")["expr"], "2m")
        rows = [{"fixture_id": "fail", "error_severity": "FATAL", "message": 'password authentication failed for user "leafy"'},
                {"fixture_id": "ok", "error_severity": "LOG", "message": "connection authorized: user=leafy"}]
        self.assertEqual(native_matches(p, rows), {"fail"})


@unittest.skipUnless(PROMTOOL, "M5_PROMTOOL not set")
class SplitNativeMetricTests(unittest.TestCase):
    def promtool(self, rule_or_rules, tests):
        rule_list = rule_or_rules if isinstance(rule_or_rules, list) else [rule_or_rules]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "rules.yml").write_text(yaml.safe_dump({"groups": [{"name": "fixture", "interval": "5s", "rules": rule_list}]}))
            (p / "tests.yml").write_text(yaml.safe_dump({"rule_files": [str(p / "rules.yml")], "evaluation_interval": "5s", "tests": tests}))
            r = subprocess.run([PROMTOOL, "test", "rules", str(p / "tests.yml")], text=True, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_native_generated_files_pass_check_rules(self):
        for kind in ("prometheus", "prometheus_legacy"):
            r = subprocess.run([PROMTOOL, "check", "rules", str(gen.OUTPUTS[kind])], text=True, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_native_db_read_surge_scoped_to_site_and_database(self):
        r = by_name("prometheus", "V2DBReadSurge")
        m = 'pg_stat_database_tup_returned{job="postgres-exporter",instance="pg.invalid:9187",site="%s",datname="%s",datid="1"}'
        self.promtool(r, [
            {"interval": "5s", "input_series": [{"series": m % (SITE, "leafy"), "values": "0+100000x72"},
                                                {"series": m % (SITE, "postgres"), "values": "0+10000000x72"},
                                                {"series": m % ("other-site", "leafy"), "values": "0+10000000x72"}],
             "alert_rule_test": [{"eval_time": "2m", "alertname": r["alert"], "exp_alerts": [{"exp_labels": r["labels"], "exp_annotations": r["annotations"]}]}]},
            {"interval": "5s", "input_series": [{"series": m % (SITE, "leafy"), "values": "0+40000x72"},
                                                {"series": m % ("other-site", "leafy"), "values": "0+10000000x72"}],
             "alert_rule_test": [{"eval_time": "2m", "alertname": r["alert"], "exp_alerts": []}]}])

    def test_native_legacy_alert_labels_and_binding_resolution(self):
        rows, copies = bindings(), legacy_prometheus_rules()
        info = ('container_name_info{id="/docker/example",name="leafy-backend"}', "1x90")
        pg = profile()["host_postgres"]
        cases = [
            ("HighCpuUsage", "backend", "container", {"name": "leafy-backend"}, [
                ('container_cpu_usage_seconds_total{id="/docker/example",cpu="total"}', "0+5x90"), info]),
            ("HighMemoryUsage", "backend", "container", {"name": "leafy-backend"}, [
                ('container_memory_working_set_bytes{id="/docker/example"}', "95x90"),
                ('container_spec_memory_limit_bytes{id="/docker/example"}', "100x90"), info]),
            ("ContainerRestarted", "backend", "container", {"name": "leafy-backend"}, [
                ('aiops_docker_container_restarts_total{name="leafy-backend"}', "0+1x90")]),
            ("HighNetworkReceive", "minio", "container", {"name": "leafy-minio"}, [
                ('container_network_receive_bytes_total{id="/docker/example",interface="eth0",name="leafy-minio"}', "0+60000000x90")]),
            ("HighNetworkReceive", "docker-vm", "host", {}, [
                ('container_network_receive_bytes_total{id="/",interface="eth0",job="cadvisor",instance="cadvisor:8080"}', "0+60000000x90")]),
            ("HighNginxRequestRate", "frontend", "container", {}, [
                (f'nginx_http_requests_total{{job="nginx-exporter",instance="x.invalid:9113",site="{SITE}"}}', "0+1000x90")]),
            ("HighPostgresConnections", "db", "host", {"datname": "leafy"}, [
                (f'pg_stat_activity_count{{job="postgres-exporter",instance="x.invalid:9187",site="{SITE}",datname="leafy"}}', "41x90")]),
        ]
        for alert, service, runtime, carried, series in cases:
            with self.subTest(alert=alert, service=service):
                rule = copies[alert]
                host_vm = service == "docker-vm"
                target = {"db": pg["target"], "docker-vm": "docker-vm"}.get(service, "leafy-" + service)
                source = pg["source"] if service == "db" else "gc-pc-docker"
                labels = {**carried, **{k: rule["labels"][k] for k in ("severity", "category")},
                          "site": SITE, "source": source, "service": service, "runtime": runtime, "target": target}
                annotations = {**rule["annotations"]}
                annotations["container"] = "unknown (host-level)" if host_vm else annotations["container"]
                if service in ("backend", "minio"):
                    annotations["container"] = target
                self.promtool(rule, [{
                    "interval": "5s", "input_series": [{"series": n, "values": v} for n, v in series],
                    "alert_rule_test": [{"eval_time": "6m", "alertname": alert,
                                         "exp_alerts": [{"exp_labels": labels, "exp_annotations": annotations}]}]}])
                # Prometheus fills the container annotation from its own labels; only target resolution is checked here.
                identity, _, status = resolve_identity(labels, {**annotations, "container": target if not host_vm else annotations["container"]}, rows)
                self.assertEqual((identity.target, status), (target, "source_unmapped" if host_vm else "resolved"))

    def test_native_nginx_rate_threshold_is_site_scoped(self):
        r = legacy_prometheus_rules()["HighNginxRequestRate"]
        series = lambda site, step: {"series": f'nginx_http_requests_total{{job="nginx-exporter",instance="x:9113",site="{site}"}}', "values": f"0+{step}x90"}
        self.promtool(r, [{"interval": "5s", "input_series": [series("other-site", 1000), series(SITE, 100)],
                           "alert_rule_test": [{"eval_time": "6m", "alertname": "HighNginxRequestRate", "exp_alerts": []}]}])

    def test_native_cpu_without_traffic_fires_only_when_requests_flat_for_the_site(self):
        r = next(x for x in rules("prometheus") if x["alert"] == "CpuSaturationWithoutTraffic" and x["labels"]["target"] == "leafy-backend")
        cpu = f'container_cpu_usage_seconds_total{{id="/docker/abc",cpu="total",site="{SITE}"}}'
        info = f'container_name_info{{id="/docker/abc",name="leafy-backend",site="{SITE}"}}'
        steps = 12 * 40
        busy = {"series": cpu, "values": "0+5x%d" % steps}
        def nginx(values, site=SITE):
            return {"series": f'nginx_http_requests_total{{job="nginx-exporter",instance="x:9113",site="{site}"}}', "values": values}
        flat = nginx("0+10x%d" % steps)
        surge = nginx("0+10x%d %d+200x%d" % (steps - 60, 10 * (steps - 60), 60))
        short = {"series": cpu, "values": "0+0.25x%d 0+5x%d" % (steps - 60, 60)}
        info_s = {"series": info, "values": "1x%d" % steps}
        expected = [{"exp_labels": r["labels"], "exp_annotations": r["annotations"]}]
        self.promtool(r, [
            {"interval": "5s", "input_series": [busy, flat, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": expected}]},
            {"interval": "5s", "input_series": [short, surge, info_s], "alert_rule_test": [{"eval_time": "39m55s", "alertname": r["alert"], "exp_alerts": []}]},
            {"interval": "5s", "input_series": [busy, info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": []}]},
            # another site's nginx data or CPU is not this site's evidence
            {"interval": "5s", "input_series": [busy, nginx("0+10x%d" % steps, "other-site"), info_s], "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": []}]},
            {"interval": "5s", "input_series": [{"series": cpu.replace(SITE, "other-site"), "values": "0+5x%d" % steps}, flat, info_s],
             "alert_rule_test": [{"eval_time": "39m", "alertname": r["alert"], "exp_alerts": []}]}])


if __name__ == "__main__":
    unittest.main()
