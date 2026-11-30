"""F2-e 순수 로직 — 지표·훅 상태 파싱, 고갈/복구 판정, 계획, 훅 호출 명령, 레지스트리. Docker 없음."""
import contextlib
import io
import os
import json
import sys
import unittest
from unittest import mock

SCENARIOS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if SCENARIOS_DIR not in sys.path:
    sys.path.insert(0, SCENARIOS_DIR)

from v2 import f2e_app_pool_leak as f2e  # noqa: E402
from v2 import registry, variants  # noqa: E402
from v2 import run as v2run  # noqa: E402

# 샌드박스(같은 backend 이미지)에서 받은 실제 /actuator/prometheus 줄 형식.
EXHAUSTED = """# HELP hikaricp_connections_active Active connections
hikaricp_connections{pool="HikariPool-1"} 10.0
hikaricp_connections_active{pool="HikariPool-1"} 10.0
hikaricp_connections_idle{pool="HikariPool-1"} 0.0
hikaricp_connections_max{pool="HikariPool-1"} 10.0
hikaricp_connections_min{pool="HikariPool-1"} 10.0
hikaricp_connections_pending{pool="HikariPool-1"} 3.0
hikaricp_connections_timeout_total{pool="HikariPool-1"} 1.0
hikaricp_connections_acquire_seconds_count{pool="HikariPool-1"} 42
jvm_threads_live_threads 40.0
"""
NORMAL = EXHAUSTED.replace('active{pool="HikariPool-1"} 10.0', 'active{pool="HikariPool-1"} 1.0') \
    .replace('idle{pool="HikariPool-1"} 0.0', 'idle{pool="HikariPool-1"} 9.0') \
    .replace('pending{pool="HikariPool-1"} 3.0', 'pending{pool="HikariPool-1"} 0.0')


class Parsing(unittest.TestCase):
    def test_pool_metrics(self):
        m = f2e.parse_pool_metrics(EXHAUSTED)
        self.assertEqual(m, {"total": 10.0, "active": 10.0, "idle": 0.0, "max": 10.0, "pending": 3.0,
                             "timeout_total": 1.0, "pool": "HikariPool-1"})
        self.assertEqual(f2e.parse_pool_metrics("jvm_threads_live_threads 40.0\n"), {})

    def test_picks_one_pool(self):
        two = EXHAUSTED + 'hikaricp_connections_active{pool="other"} 0.0\n'
        self.assertEqual(f2e.parse_pool_metrics(two)["active"], 10.0)
        self.assertEqual(f2e.parse_pool_metrics(two, pool="other"), {"active": 0.0, "pool": "other"})

    def test_status(self):
        # 앱 레포 훅 GET /actuator/faultpool 응답(샌드박스 실측 형식)
        body = ('{"state":"full","held":10,"target":10,"max":10,"ttlRemainingMs":174784,"error":"",'
                '"pool":{"active":10,"idle":0,"total":10,"waiting":0}}')
        st = f2e.parse_status(body)
        self.assertEqual((st["state"], st["held"], st["max"], st["error"]), ("full", 10, 10, ""))
        self.assertEqual(f2e.parse_status("<html>not found</html>"), {})
        self.assertEqual(f2e.parse_status("[1]"), {})


class Judgement(unittest.TestCase):
    def test_exhausted_and_healthy(self):
        ex, ok = f2e.parse_pool_metrics(EXHAUSTED), f2e.parse_pool_metrics(NORMAL)
        self.assertTrue(f2e.exhausted(ex))
        self.assertFalse(f2e.exhausted(ok))
        self.assertFalse(f2e.exhausted({}))
        self.assertTrue(f2e.healthy_start(ok))
        self.assertFalse(f2e.healthy_start(ex))
        self.assertFalse(f2e.healthy_start({}))  # 지표를 못 읽으면 주입하지 않는다

    def test_recovered(self):
        ok = f2e.parse_pool_metrics(NORMAL)
        self.assertTrue(f2e.recovered(ok, baseline_active=0))
        self.assertFalse(f2e.recovered(f2e.parse_pool_metrics(EXHAUSTED), baseline_active=0))
        self.assertFalse(f2e.recovered({}, baseline_active=0))
        self.assertFalse(f2e.recovered({**ok, "active": 5.0}, baseline_active=1))


class Plan(unittest.TestCase):
    def test_rate_times_pool(self):
        p = f2e.plan_leak("medium", pool_max=10)
        self.assertEqual(p["ramp_budget_s"], 10 * 20 + f2e.RAMP_SLACK_S)
        self.assertEqual(p["hook_ttl_s"], p["ramp_budget_s"] + p["hold_seconds"] + f2e.RECOVERY_BUDGET_S)
        self.assertGreater(p["watchdog_s"], p["hook_ttl_s"])  # 앱 안 TTL 이 먼저, 호스트 restart 는 마지막
        self.assertEqual(f2e.plan_leak("weak", pool_max=4, hold_seconds=60)["hold_seconds"], 60)

    def test_faster_is_stronger(self):
        iv = [f2e.STRENGTH_PROFILE[s]["interval_s"] for s in ("weak", "medium", "strong")]
        self.assertEqual(iv, sorted(iv, reverse=True))

    def test_rejects(self):
        for bad in ({"strength": "x"}, {"pool_max": 0}, {"hold_seconds": 0}, {"interval_s": -1}):
            with self.assertRaises(ValueError):
                f2e.plan_leak(**{"strength": "medium", "pool_max": 10, **bad})


class HookCommand(unittest.TestCase):
    def test_start_body(self):
        b = f2e.hook_start_body(20000, 0, 600000)
        self.assertEqual(json.loads(b), {"intervalMs": 20000, "target": 0, "ttlMs": 600000})
        for bad in ((-1, 0, 1), (0, -1, 1), (0, 0, 0)):
            with self.assertRaises(ValueError):
                f2e.hook_start_body(*bad)

    def test_hook_argv_uses_management_port_inside_container(self):
        get = f2e.hook_argv("leafy-backend", None, port=9090)
        self.assertEqual(get, ["exec", "leafy-backend", "wget", "-qO-", "-T", "10",
                               "http://127.0.0.1:9090/actuator/faultpool"])
        post = f2e.hook_argv("leafy-backend", "start", port=9090, body='{"a":1}')
        self.assertEqual(post[-1], "http://127.0.0.1:9090/actuator/faultpool/start")
        self.assertIn("--post-data={\"a\":1}", post)
        self.assertIn("Content-Type: application/json", post)
        self.assertIn("--post-data={}", f2e.hook_argv("c", "stop"))
        with self.assertRaises(ValueError):
            f2e.hook_argv("c", "explode")

    def test_no_agent_left(self):
        self.assertFalse(hasattr(f2e, "attach_script") or hasattr(f2e, "AGENT_SOURCE"))
        self.assertFalse(os.path.exists(os.path.join(SCENARIOS_DIR, "v2", "f2e_agent")))

    def test_probe_url_plain(self):
        u = f2e.probe_url("http://localhost/", login_id="user0001")
        self.assertEqual(u, "http://localhost/api/v1/auth/check-login-id?loginId=user0001")
        self.assertRegex(f2e.probe_url(), r"loginId=user\d{4}$")


class Guards(unittest.TestCase):
    def test_inject_refuses_exhausted_or_unreadable_pool(self):
        for metrics in ({}, f2e.parse_pool_metrics(EXHAUSTED)):
            with mock.patch.object(f2e, "inspect", return_value="true"), \
                    mock.patch.object(f2e, "read_status", return_value={"state": "idle"}), \
                    mock.patch.object(f2e, "read_metrics", return_value=metrics), \
                    mock.patch.object(f2e.supervisor, "spawn_watchdog") as wd, \
                    mock.patch.object(f2e, "call_hook") as hook:
                with self.assertRaises(f2e.RuntimeFailure):
                    f2e.inject(container="leafy-backend")
                wd.assert_not_called()
                hook.assert_not_called()

    def test_inject_refuses_image_without_hook(self):
        # 운영 이미지(훅 없음)거나 fault-injection 프로필이 꺼져 있으면 상태 조회가 실패한다 → 아무것도 안 한다.
        with mock.patch.object(f2e, "inspect", return_value="true"), \
                mock.patch.object(f2e, "read_status", return_value={}), \
                mock.patch.object(f2e, "read_metrics") as rm, \
                mock.patch.object(f2e.supervisor, "spawn_watchdog") as wd, \
                mock.patch.object(f2e, "call_hook") as hook:
            with self.assertRaisesRegex(f2e.RuntimeFailure, "faultpool"):
                f2e.inject(container="leafy-backend")
            rm.assert_not_called()
            wd.assert_not_called()
            hook.assert_not_called()

    def test_cleanup_keeps_watchdog_when_not_recovered(self):
        meta = {"container": "c", "started_at": "t0", "started": True,
                "baseline": {"active": 0}, "watchdog": {"tag": "f2e"}, "background": None, "probes": []}
        with mock.patch.object(f2e, "inspect", return_value="t0"), \
                mock.patch.object(f2e, "call_hook") as hook, mock.patch.object(f2e, "_docker"), \
                mock.patch.object(f2e, "read_metrics", return_value=f2e.parse_pool_metrics(EXHAUSTED)), \
                mock.patch.object(f2e, "RECOVERY_BUDGET_S", 0), \
                mock.patch.object(f2e.supervisor, "cancel_watchdog") as cancel, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(f2e.cleanup(meta))
            cancel.assert_not_called()
            hook.assert_called_once_with("c", "stop")


class Registry(unittest.TestCase):
    def row(self):
        return next(r for r in registry.SCENARIO_REGISTRY_V2 if r["id"] == "f2_e_app_pool_leak")

    def test_labels(self):
        r = self.row()
        self.assertEqual((r["incident_class"], r["threat_level"], r["expected_action"], r["expected_action_ideal"],
                          r["evidence"], r["batch"], r["attack_id"]),
                         ("failure", "high", "RESTART", "RESTART", ["metric", "app_log"], 5, None))
        self.assertEqual(r["module"], "v2.f2e_app_pool_leak")

    def test_runnable_and_dry_run(self):
        self.assertIn("f2_e_app_pool_leak", v2run._MODULES)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(v2run.run("f2_e_app_pool_leak", dry_run=True), 0)
        self.assertIn("action=RESTART", out.getvalue())

    def test_variants_feed_inject(self):
        import inspect
        accepted = inspect.signature(f2e.inject).parameters
        for vid in variants.variant_ids("f2_e_app_pool_leak"):
            inst = variants.generate("f2_e_app_pool_leak", vid, 7)
            self.assertEqual(inst.params, variants.generate("f2_e_app_pool_leak", vid, 7).params)
            self.assertTrue(set(inst.params) <= set(accepted), vid)
            self.assertIn(inst.params["strength"], f2e.STRENGTH_PROFILE)


if __name__ == "__main__":
    unittest.main()
