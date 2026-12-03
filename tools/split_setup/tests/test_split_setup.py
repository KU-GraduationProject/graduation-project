"""split_setup.py: 가짜 docker inspect로 두 역할을 돌리고, 실제 로더(Agent·Remediation·Pipeline)로 검증한다."""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/split_setup"))
sys.path.insert(0, str(ROOT / "aiops/remediation"))
sys.path.insert(0, str(ROOT / "aiops/pipeline"))
import split_setup as setup  # noqa: E402
from agent.contract import AgentConfig  # noqa: E402
from executor.identity import configured_bindings  # noqa: E402
from identity import parse_bindings  # noqa: E402

SITE = "gc-mac"
URL = "https://gc-mac.tail0000.ts.net"


def inspect_row(service, n, nano=0, networks=("leafy-probe_leafy-net", "leafy-probe_mgmt-net"), **labels):
    name = f"leafy-{service}"
    return {"Id": f"{n:x}" * 64, "Name": "/" + name, "Image": "sha256:" + "e" * 64,
            "State": {"Running": True}, "HostConfig": {"NanoCpus": nano},
            "NetworkSettings": {"Networks": {k: {} for k in networks}},
            "Config": {"Labels": {"io.leafy.remediation": "workload", "aiops.site": SITE,
                                  "com.docker.compose.project": "leafy-probe",
                                  "com.docker.compose.service": service, **labels}}}


class SplitSetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.rows = {f"leafy-{s}": inspect_row(s, n) for n, s in enumerate(setup.SERVICES, start=1)}

    def tearDown(self):
        self.tmp.cleanup()

    def leafy(self, *extra):
        args = setup.parser().parse_args(
            ["leafy", "--site", SITE, "--aiops-ip", "100.64.0.1", "--leafy-ip", "100.64.0.2",
             "--agent-url", URL, "--agent-dir", str(self.dir / "agent"), "--out", str(self.dir / "leafy"), *extra])
        return setup.run_leafy(args, inspect=lambda name: copy.deepcopy(self.rows[name]))

    def aiops(self):
        args = setup.parser().parse_args(
            ["aiops", "--bundle", str(self.dir / "leafy/aiops-bundle.json"), "--aiops-ip", "100.64.0.1",
             "--hmac-key-file", str(self.dir / "agent/secrets/agent_hmac_key.txt"), "--out", str(self.dir / "aiops")])
        return setup.run_aiops(args)

    def env(self, path):
        return dict(line.split("=", 1) for line in Path(path).read_text().splitlines() if not line.startswith("#"))

    def test_both_roles_produce_files_the_real_loaders_accept_with_same_ids(self):
        self.leafy("--isolate-network", "leafy-net", "--preserve-network", "mgmt-net")
        self.aiops()
        agent = AgentConfig.model_validate(yaml.safe_load((self.dir / "agent/allowlist.yml").read_text()))
        with patch.dict(os.environ, {"REMEDIATION_TARGET_BINDINGS_PATH": str(self.dir / "aiops/remediation_targets.yml")}):
            targets = configured_bindings()
        env = self.env(self.dir / "aiops/aiops.env")
        observations = parse_bindings(env["OBSERVATION_BINDINGS"].strip("'"))
        ids = {t.container_id for t in agent.targets.values()}
        containers = [b for b in observations if b.identity.runtime == "container"]
        self.assertEqual(len(ids), 3)
        self.assertEqual(ids, {b.container.container_id for b in targets})
        self.assertEqual({"/docker/" + i for i in ids}, {b.metrics["id"] for b in containers})
        self.assertEqual({b.agent_url for b in targets}, {URL})
        self.assertEqual({b.identity.source for b in containers}, {agent.source})
        self.assertEqual(env["REMEDIATION_AGENT_URL"], URL)
        self.assertIn("ISOLATE", agent.targets["leafy-backend"].actions)
        self.assertEqual(agent.dependencies, {})
        self.assertEqual(yaml.safe_load((self.dir / "aiops/leafy-telemetry.yml").read_text()),
                         [{"targets": ["100.64.0.2:9108"], "labels": {"site": SITE}}])
        telemetry = json.loads((self.dir / "leafy/telemetry-config.json").read_text())
        self.assertEqual(telemetry["targets"], {"backend": "leafy-backend", "frontend": "leafy-frontend",
                                                "minio": "leafy-minio"})
        self.assertEqual(self.env(self.dir / "leafy/leafy.env")["LEAFY_SITE"], SITE)

    def test_generated_target_files_match_prometheus_file_sd_jobs(self):
        config = yaml.safe_load((ROOT / "monitoring/prometheus/prometheus.aiops.yml").read_text(encoding="utf-8"))
        jobs = {j["job_name"]: j for j in config["scrape_configs"]}
        for job in (setup.TELEMETRY_JOB, "nginx-exporter", "postgres-exporter"):
            self.assertEqual(jobs[job]["file_sd_configs"][0]["files"], [f"/etc/prometheus/targets/{job}*.yml"])
            # exporter 는 site 라벨을 직접 내지 않는다 -> 대상 파일의 site 가 시계열에 붙어야 한다
            if job != setup.TELEMETRY_JOB:
                self.assertFalse(jobs[job].get("honor_labels", False), job)

    def test_backend_actuator_target_labels_resolve_to_backend_binding(self):
        # F2-e: hikaricp_* 는 leafy-backend job 으로 들어온다. 대상 라벨 = 바인딩 identity(source 제외).
        from identity import resolve_identity
        self.leafy()
        self.aiops()
        rows = yaml.safe_load((self.dir / "aiops/leafy-backend.yml").read_text())
        self.assertEqual(rows, [{"targets": ["100.64.0.2:9090"],
                                 "labels": {"site": SITE, "service": "backend", "runtime": "container",
                                            "target": "leafy-backend"}}])
        observations = parse_bindings(self.env(self.dir / "aiops/aiops.env")["OBSERVATION_BINDINGS"].strip("'"))
        labels = {"alertname": "x", "pool": "HikariPool-1", **rows[0]["labels"]}
        ident, binding, status = resolve_identity(labels, {}, observations)
        self.assertEqual((status, ident.target, ident.source), ("resolved", "leafy-backend", binding.identity.source))
        # job/instance 를 경보에 남기면 telemetry 바인딩과 충돌한다 → 룰이 빼야 한다.
        kept = {**labels, "job": "leafy-backend", "instance": "100.64.0.2:9090"}
        self.assertNotEqual(resolve_identity(kept, {}, observations)[2], "resolved")

    def test_agent_dependency_flags_use_inspected_device_names_and_ids(self):
        capture_name, enricher_name, backend_name = "device-capture", "device-enrich", "device-app"
        self.rows[backend_name] = self.rows.pop("leafy-backend")
        self.rows[backend_name]["Name"] = "/" + backend_name
        self.rows[capture_name] = inspect_row("capture", 4)
        self.rows[capture_name]["Name"] = "/" + capture_name
        self.rows[capture_name]["HostConfig"]["NetworkMode"] = "container:" + self.rows[backend_name]["Id"]
        self.rows[enricher_name] = inspect_row("enrich", 5)
        self.rows[enricher_name]["Name"] = "/" + enricher_name
        self.rows[enricher_name]["HostConfig"]["NetworkMode"] = "observer_net"
        self.leafy("--container", "backend=" + backend_name,
                   "--agent-dependency", capture_name + "=verify,recreate",
                   "--agent-dependency", enricher_name + "=restart,restart")
        agent = AgentConfig.model_validate(yaml.safe_load((self.dir / "agent/allowlist.yml").read_text()))
        capture, enricher = agent.dependencies[backend_name]
        self.assertEqual((capture.name, capture.image_id, capture.labels["com.docker.compose.service"],
                          capture.on_restart, capture.on_recreate, capture.shares_parent_network),
                         (capture_name, self.rows[capture_name]["Image"], "capture", "verify", "recreate", True))
        self.assertEqual((enricher.name, enricher.on_restart, enricher.on_recreate, enricher.shares_parent_network),
                         (enricher_name, "restart", "restart", False))
        bundle = json.loads((self.dir / "leafy/aiops-bundle.json").read_text())
        self.assertNotIn("dependencies", bundle)
        self.aiops()
        self.assertNotIn(capture_name, (self.dir / "aiops/remediation_targets.yml").read_text())

    def test_agent_dependency_rejects_a_workload_or_the_wrong_namespace(self):
        name = "other-capture"
        self.rows[name] = inspect_row("capture", 4)
        self.rows[name]["Name"] = "/" + name
        self.rows[name]["HostConfig"]["NetworkMode"] = "container:wrong-backend"
        for value in ("leafy-backend=restart,restart", name + "=verify,recreate"):
            with self.subTest(value=value), self.assertRaises(setup.SetupError):
                self.leafy("--agent-dependency", value)
        self.assertFalse((self.dir / "agent/allowlist.yml").exists())

    def test_casefold_name_collisions_do_not_overwrite_leafy_outputs(self):
        written, _, _, _ = self.leafy()
        before = {path: path.read_bytes() for path in written}
        backend_alias = "LEAFY-Backend"
        self.rows[backend_alias] = inspect_row("frontend", 2)
        self.rows[backend_alias]["Name"] = "/" + backend_alias
        for i, name in enumerate(("leafy-enrich", "LEAFY-Enrich"), start=4):
            self.rows[name] = inspect_row("enrich", i)
            self.rows[name]["Name"] = "/" + name

        cases = [
            ("--container", "frontend=" + backend_alias),
            ("--agent-dependency", backend_alias + "=restart,restart"),
            ("--agent-dependency", "leafy-enrich=restart,restart",
             "--agent-dependency", "LEAFY-Enrich=restart,restart"),
        ]
        for options in cases:
            with self.subTest(options=options), self.assertRaisesRegex(setup.SetupError, "이름 충돌"):
                self.leafy("--force", *options)
        self.assertEqual({path: path.read_bytes() for path in written}, before)

    def test_casefold_direct_name_collision_does_not_overwrite_aiops_outputs(self):
        self.leafy()
        written, _ = self.aiops()
        before = {path: path.read_bytes() for path in written}
        bundle_path = self.dir / "leafy/aiops-bundle.json"
        bundle = json.loads(bundle_path.read_text())
        bundle["targets"][1]["name"] = bundle["targets"][0]["name"].upper()
        bundle_path.write_text(json.dumps(bundle))

        with self.assertRaisesRegex(setup.SetupError, "이름 충돌"):
            self.aiops()
        self.assertEqual({path: path.read_bytes() for path in written}, before)

    def test_observer_instance_reaches_bundle_and_only_the_backend_network_binding(self):
        # #128: 측정 PC observer.yml의 instance가 유일한 출처. 표준 라이브러리 파서는 PyYAML과 같은 값을 읽는다.
        for path in (setup.OBSERVER_CONFIG, setup.OBSERVER_CONFIG.with_name("observer-bridge.yml")):
            expected = yaml.safe_load(path.read_text(encoding="utf-8"))["observer"]
            self.assertEqual(setup.observer_network(path),
                             {"observer": expected["name"], "observer_instance": expected["instance"]})
        _, _, _, bundle = self.leafy()
        self.assertEqual(bundle["network"], setup.observer_network())
        self.aiops()
        rows = parse_bindings(self.env(self.dir / "aiops/aiops.env")["OBSERVATION_BINDINGS"].strip("'"))
        self.assertEqual([(b.identity.service, b.network) for b in rows if b.network], [("backend", bundle["network"])])
        bridge = setup.observer_network(setup.OBSERVER_CONFIG.with_name("observer-bridge.yml"))
        self.assertNotEqual(bridge["observer_instance"], bundle["network"]["observer_instance"])

    def test_observer_config_parser_scalars(self):
        cases = {"instance: capture-a": "capture-a", "instance: 'capture-b'  # note": "capture-b",
                 'instance: "capture-c"': "capture-c", "instance: capture-d # note": "capture-d",
                 "instance: null": None, "instance: ~": None, "instance:": None, "instance: # none": None}
        for line, expected in cases.items():
            path = self.dir / "observer.yml"
            path.write_text("# c\nobserver:\n  name: network-observer\n  " + line + "\ncapture:\n  instance: other\n")
            with self.subTest(line=line):
                self.assertEqual(yaml.safe_load(path.read_text())["observer"]["instance"], expected)
                if expected is None:
                    with self.assertRaises(setup.SetupError):
                        setup.observer_network(path)
                else:
                    self.assertEqual(setup.observer_network(path)["observer_instance"], expected)

    def test_null_observer_instance_or_old_bundle_fails_before_writing(self):
        for text in ("observer:\n  name: network-observer\n  instance: null\n",
                     "observer:\n  name: network-observer\n  instance: REPLACE_WITH_INSTANCE\n",
                     "observer:\n  name: network-observer\n", "capture:\n  instance: x\n"):
            path = self.dir / "bad-observer.yml"
            path.write_text(text)
            with self.subTest(text=text), self.assertRaisesRegex(setup.SetupError, "observer"):
                self.leafy("--observer-config", str(path))
            self.assertFalse((self.dir / "leafy").exists())
        with self.assertRaises(setup.SetupError):
            self.leafy("--observer-config", str(self.dir / "missing.yml"))
        self.leafy()
        bundle_path = self.dir / "leafy/aiops-bundle.json"
        bundle = json.loads(bundle_path.read_text())
        for change in (lambda b: b.pop("network"), lambda b: b["network"].update(observer_instance=None)):
            b = copy.deepcopy(bundle); change(b)
            bundle_path.write_text(json.dumps(b))
            with self.subTest(network=b.get("network")), self.assertRaisesRegex(setup.SetupError, "network"):
                self.aiops()
            self.assertFalse((self.dir / "aiops").exists())

    def test_host_postgres_binding_env_and_exporter_targets(self):
        self.leafy()
        with patch.dict(os.environ, {k: v for k, v in os.environ.items() if not k.startswith("LEAFY_HOST_PG_")}):
            self.aiops()
        env = self.env(self.dir / "aiops/aiops.env")
        defaults = setup.HOST_PG_DEFAULTS
        self.assertEqual((env["LEAFY_HOST_PG_SITE"], env["LEAFY_HOST_PG_SOURCE"], env["LEAFY_HOST_PG_TARGET"]),
                         (SITE, defaults["source"], defaults["target"]))
        rows = parse_bindings(env["OBSERVATION_BINDINGS"].strip("'"))
        self.assertEqual(len(rows), 4)
        host = next(b for b in rows if b.identity.runtime == "host")
        self.assertEqual(host.identity.to_dict(), {"site": SITE, "source": defaults["source"], "service": "db",
                                                   "runtime": "host", "target": defaults["target"],
                                                   "job": "UNKNOWN", "instance": "UNKNOWN", "observer": "UNKNOWN"})
        self.assertEqual(host.match, {"site": SITE, "target": defaults["target"]})
        self.assertEqual(host.logs, {"site": SITE, "service": "db", "runtime": "host", "target": defaults["target"]})
        self.assertEqual((host.metrics, host.network), ({}, {}))
        nginx = yaml.safe_load((self.dir / "aiops/nginx-exporter.yml").read_text())
        self.assertEqual(nginx, [{"targets": ["100.64.0.2:9113"], "labels": {
            "site": SITE, "source": f"{SITE}-docker", "service": "frontend", "runtime": "container",
            "target": "leafy-frontend"}}])
        pg = yaml.safe_load((self.dir / "aiops/postgres-exporter.yml").read_text())
        self.assertEqual(pg, [{"targets": ["100.64.0.2:9187"], "labels": {
            "site": SITE, "source": defaults["source"], "service": "db", "runtime": "host",
            "target": defaults["target"]}}])

    def test_host_postgres_identity_from_environment_and_rejects_collisions(self):
        self.leafy()
        with patch.dict(os.environ, {"LEAFY_HOST_PG_SOURCE": "fixture-pg-src", "LEAFY_HOST_PG_TARGET": "fixture-pg17"}):
            self.aiops()
        env = self.env(self.dir / "aiops/aiops.env")
        self.assertEqual((env["LEAFY_HOST_PG_SOURCE"], env["LEAFY_HOST_PG_TARGET"]), ("fixture-pg-src", "fixture-pg17"))
        for bad in ({"LEAFY_HOST_PG_SOURCE": f"{SITE}-docker"}, {"LEAFY_HOST_PG_TARGET": "leafy-backend"},
                    {"LEAFY_HOST_PG_SOURCE": "stdout"}, {"LEAFY_HOST_PG_TARGET": "bad name"}):
            with self.subTest(bad=bad), patch.dict(os.environ, bad), self.assertRaises(setup.SetupError):
                self.aiops()

    def test_hmac_key_created_once_and_never_printed_or_overwritten(self):
        self.leafy()
        key = self.dir / "agent/secrets/agent_hmac_key.txt"
        first = key.read_text()
        self.assertEqual(len(first), 64)
        _, _, created, _ = self.leafy("--force")
        self.assertFalse(created)
        self.assertEqual(key.read_text(), first)
        if os.name != "nt":
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)

    def test_existing_allowlist_needs_force(self):
        self.leafy()
        with self.assertRaises(setup.SetupError):
            self.leafy()

    def test_isolate_and_throttle_only_when_agent_would_accept(self):
        self.rows["leafy-minio"] = inspect_row("minio", 3, nano=500_000_000, networks=("leafy-probe_leafy-net",))
        _, _, _, bundle = self.leafy("--isolate-network", "leafy-net", "--preserve-network", "mgmt-net")
        minio = next(t for t in bundle["targets"] if t["service"] == "minio")
        self.assertEqual(minio["actions"], ["RESTART", "PAUSE", "UNPAUSE"])
        self.assertEqual(minio["isolate_networks"], [])
        _, _, _, plain = self.leafy("--force")
        self.assertTrue(all("ISOLATE" not in t["actions"] for t in plain["targets"]))

    def test_rejects_unlabelled_or_wrong_site_containers_and_bad_inputs(self):
        cases = [
            ("leafy-backend", inspect_row("backend", 1, **{"io.leafy.remediation": "management"}), ()),
            ("leafy-backend", inspect_row("backend", 1, **{"aiops.site": "other"}), ()),
            ("leafy-backend", inspect_row("backend", 1, **{"com.docker.compose.project": "other"}), ()),
            (None, None, ("--agent-url", "http://gc-mac.example.com")),
        ]
        for name, row, extra in cases:
            with self.subTest(name=name, extra=extra):
                saved = copy.deepcopy(self.rows)
                if name:
                    self.rows[name] = row
                with self.assertRaises(setup.SetupError):
                    self.leafy("--force", *extra)
                self.rows = saved


if __name__ == "__main__":
    unittest.main()
