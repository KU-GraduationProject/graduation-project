"""batch 3(S2-c·C-a·C-g·C-n·C-c·C-e) — 레지스트리 연결·run.py 디스패치·자기신고 금지·sink 생명주기.

Docker/HTTP 는 모두 가짜로 바꾼다(실행 검증은 측정 PC).
"""
import contextlib
import importlib
import inspect
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from unittest import mock

SCENARIOS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if SCENARIOS_DIR not in sys.path:
    sys.path.insert(0, SCENARIOS_DIR)

from v2 import controls, registry, variants  # noqa: E402
from v2 import run as v2run  # noqa: E402
from v2 import net_transfer as nt  # noqa: E402
from v2 import s2c_data_exfil as s2c, c_a_authorized_transfer as ca  # noqa: E402
from v2 import c_c_blocked_attack as cc, c_e_password_mistype as ce  # noqa: E402
from v2 import c_g_jvm_normal_memory as cg, c_n_aiops_self_load as cn  # noqa: E402
from v2 import preflight  # noqa: E402

BATCH3 = {"s2_c_data_exfil": s2c, "c_a_authorized_transfer": ca, "c_g_jvm_normal_memory": cg,
          "c_n_aiops_self_load": cn, "c_c_blocked_attack": cc, "c_e_password_mistype": ce}


def row(sid):
    return next(r for r in registry.SCENARIO_REGISTRY_V2 if r["id"] == sid)


class RegistryAndDispatch(unittest.TestCase):
    def test_all_six_have_modules_and_are_runnable(self):
        for sid, mod in BATCH3.items():
            r = row(sid)
            self.assertEqual(r["batch"], 3)
            self.assertEqual(importlib.import_module(r["module"]), mod, sid)
            self.assertIsNone(r["external_tool"], sid)
            self.assertIn(sid, v2run._MODULES)
            self.assertTrue(callable(mod.main) and callable(mod.dry_run), sid)

    def test_dry_run_exit_zero_without_docker_or_http(self):
        for sid in BATCH3:
            with mock.patch("subprocess.run", side_effect=AssertionError("no subprocess")), \
                    mock.patch("urllib.request.urlopen", side_effect=AssertionError("no http")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(v2run.run(sid, dry_run=True), 0, sid)

    def test_every_tuning_variant_param_reaches_main(self):
        for sid, mod in BATCH3.items():
            accepted = inspect.signature(mod.main).parameters
            for vid, spec in variants.VARIANT_SPECS[sid].items():
                self.assertTrue(set(spec) <= set(accepted), f"{sid}:{vid} {set(spec) - set(accepted)}")

    def _run(self, sid, result, variant=None):
        recs = []
        fake = mock.create_autospec(BATCH3[sid].main, return_value=result)
        with mock.patch.object(BATCH3[sid], "main", fake), \
                mock.patch("v2.fixtures.append_run_record", lambda *a: recs.append(a)), \
                contextlib.redirect_stdout(io.StringIO()):
            code = v2run.run(sid, dry_run=False, variant_id=variant, seed=1 if variant else None)
        return code, recs[0][5], fake

    def test_run_status_maps_to_exit_code_and_run_record(self):
        self.assertEqual(self._run("c_c_blocked_attack", {"run_status": "ok"})[:2], (0, "ok"))
        self.assertEqual(self._run("c_n_aiops_self_load", {"run_status": "replay"})[:2], (0, "replay"))
        self.assertEqual(self._run("c_e_password_mistype", {"run_status": "invalid"})[:2], (1, "invalid"))
        self.assertEqual(self._run("c_g_jvm_normal_memory", None)[:2], (1, "error"))

    def test_variant_background_and_seed_forwarded(self):
        _, _, fake = self._run("c_g_jvm_normal_memory", {"run_status": "ok"}, "idle")
        self.assertIs(fake.call_args.kwargs["background"], False)
        _, _, fake = self._run("c_c_blocked_attack", {"run_status": "ok"}, "single-type")
        self.assertEqual(fake.call_args.kwargs["seed"], 1)
        self.assertEqual(fake.call_args.kwargs["family"], "sqli")

    def test_replay_record_is_not_paired_with_alerts(self):
        from v2 import fixtures
        now = datetime.now(timezone.utc).isoformat()
        runs = [{"scenario_id": "c_n_aiops_self_load", "started_at": now, "ended_at": now, "status": "replay"}]
        self.assertEqual(fixtures.pair_context(runs, now), (None, "no_run"))


class NetTransfer(unittest.TestCase):
    def test_s2c_and_ca_share_transfer_and_differ_only_in_destination(self):
        for rate in (None, "low", "high"):
            self.assertEqual(nt.plan_transfer(12, rate), nt.plan_transfer(12, rate))
        self.assertNotEqual(s2c.DEST, ca.DEST)
        self.assertEqual(s2c.dry_run()["transfer"], ca.dry_run()["transfer"])
        with self.assertRaises(ValueError):
            nt.plan_transfer(10, "V2")   # held-out 값 금지

    def test_sender_env_neutral_and_password_never_in_argv(self):
        env = nt.sender_env(nt.plan_transfer(), nt.parse_dest("sink-b:8080"), "s3cret-pw", "abc123")
        self.assertEqual(env["RUN_LABEL"], "xfer")
        self.assertEqual((env["SINK_HOST"], env["SINK_PORT"]), ("sink-b", "8080"))
        self.assertFalse(controls.has_self_report_markers(json.dumps(
            {k: v for k, v in env.items() if k != "DB_PASSWORD"})))
        argv = nt.sender_argv(env, "v2net-x")
        self.assertNotIn("s3cret-pw", " ".join(argv))
        self.assertIn("DB_PASSWORD", argv)
        self.assertIn("container:" + nt.netns.BACKEND_CONTAINER, argv)

    def test_no_loki_publication_path(self):
        src = inspect.getsource(nt)
        for banned in ("publish_result_file", "run_experiment", "NetworkScenarioVerifier"):
            self.assertNotIn(banned + "(", src)
        self.assertNotIn("result_telemetry", sys.modules.get("v2.net_transfer").__dict__)

    def test_compose_argv_adds_sink_overlay_and_only_sink_services(self):
        up = nt.sink_up_argv(["a.yml", "b.yml"])
        self.assertEqual(up[:8], ["docker", "compose", "-f", "a.yml", "-f", "b.yml", "-f", nt.SINK_COMPOSE])
        self.assertEqual(up[-2:], nt.SINK_SERVICES)
        self.assertEqual(nt.sink_down_argv(["a.yml"])[-4:], ["rm", "-s", "-f", *nt.SINK_SERVICES][-4:])

    def test_authorized_dst_mismatch_aborts(self):
        nt.check_authorized_ip("10.0.0.5", "")
        nt.check_authorized_ip("10.0.0.5", "10.0.0.5:8080")
        with self.assertRaises(RuntimeError):
            nt.check_authorized_ip("10.0.0.6", "10.0.0.5:8080")

    def _fake_docker(self, running, calls, meta):
        def run(argv, **kw):
            calls.append(argv)
            out = mock.Mock(returncode=0, stdout="")
            if argv[:2] == ["docker", "inspect"]:
                out.stdout = ("true" if running else "false") if "Running" in argv[3] else "10.9.0.3 "
            elif argv[:2] == ["docker", "run"]:
                self.assertNotIn("pw", " ".join(argv))
                self.assertEqual(kw["env"]["DB_PASSWORD"], "pw")
                out.stdout = ("SENDER_META " + json.dumps(meta)).encode()
            return out
        return run

    def _transfer(self, running):
        meta = {"connections": [{"transfer_id": "t-0", "bytes_sent": 5, "sha256": "h"}], "total_bytes_sent": 5}
        stats = {"receipts": [{"transfer_id": "t-0", "bytes_received": 5, "sha256": "h"}], "total_bytes": 5}
        calls, opened = [], []
        with mock.patch.dict(os.environ, {"DB_PASSWORD": "pw"}), \
                mock.patch.object(nt.subprocess, "run", self._fake_docker(running, calls, meta)), \
                mock.patch.object(nt, "_sink_stats", lambda url, method="GET": opened.append((url, method)) or stats), \
                mock.patch.object(nt, "_healthy", lambda url: True), \
                mock.patch.object(nt, "SINK_SETTLE_SECONDS", 0), \
                mock.patch.object(nt.supervisor, "spawn_watchdog", return_value={"tag": "t"}), \
                mock.patch.object(nt.supervisor, "cancel_watchdog") as cancel, \
                mock.patch.object(nt.netns, "stop") as stop, \
                contextlib.redirect_stdout(io.StringIO()):
            res = nt.run_transfer("s2c", "sink-b:8080", "http://127.0.0.1:8092")
        cancel.assert_called_once()
        stop.assert_called_once()          # 사이드카는 항상 정리(이미 끝났으면 no-op)
        return res, calls, opened

    def test_existing_sinks_are_kept(self):
        res, calls, opened = self._transfer(running=True)
        self.assertEqual(res["run_status"], "ok")
        self.assertFalse(any(c[:2] == ["docker", "compose"] for c in calls))
        self.assertEqual(opened, [("http://127.0.0.1:8092", "DELETE"), ("http://127.0.0.1:8092", "GET")])

    def test_sinks_started_by_run_are_removed(self):
        res, calls, _ = self._transfer(running=False)
        self.assertEqual(res["run_status"], "ok")
        compose = [c for c in calls if c[:2] == ["docker", "compose"]]
        self.assertEqual([c[-len(nt.SINK_SERVICES) - 1] for c in compose], ["--build", "-f"])
        self.assertIn("rm", compose[-1])

    def test_missing_password_refuses_before_docker(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(nt.subprocess, "run", side_effect=AssertionError("docker")):
            with self.assertRaises(RuntimeError):
                nt.run_transfer("ca", "sink-a:8080", "http://127.0.0.1:8091")


class BlockedAttack(unittest.TestCase):
    def test_paths_have_no_self_report_markers_and_are_deterministic(self):
        for fams in (["sqli"], ["path"], ["scan"], ["sqli", "path", "scan"]):
            p = cc.plan_requests(families=fams, requests=20, seed=4)
            self.assertFalse(controls.has_self_report_markers(" ".join(p["paths"])))
            self.assertEqual(p, cc.plan_requests(families=fams, requests=20, seed=4))
        with self.assertRaises(ValueError):
            cc.plan_requests(family="xss")

    def test_stops_at_first_unblocked_response(self):
        seq = iter([403, 400, 200, 404])
        got = cc.send_until_unblocked(["u"] * 4, [0, 0, 0, 0], get=lambda u: next(seq))
        self.assertEqual(got, [403, 400, 200])

    def test_main_invalid_when_any_request_passes(self):
        for statuses, expect in (([401] * 5, "ok"), ([401, 200], "invalid"), ([0], "invalid")):
            it = iter(statuses)
            with mock.patch.object(cc.timing, "http_get", lambda url, **k: next(it)), \
                    mock.patch.object(cc.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cc.main(requests=len(statuses) if expect == "ok" else 5)["run_status"], expect)


class PasswordMistype(unittest.TestCase):
    def test_typo_changes_exactly_one_char(self):
        import random
        rng = random.Random(0)
        for _ in range(50):
            t = ce.typo("Abcdefgh12x", rng)
            self.assertEqual(sum(a != b for a, b in zip(t, "Abcdefgh12x")), 1)

    def test_pick_account_excludes_bruteforce_target(self):
        accs = [{"login_id": "s1c_test", "password": "p"}, {"login_id": "bl1", "password": "q"}]
        for seed in range(10):
            self.assertEqual(ce.pick_account(accs, seed, exclude="s1c_test")["login_id"], "bl1")
        with self.assertRaises(RuntimeError):
            ce.pick_account(accs[:1], 0, exclude="s1c_test")

    def test_judge_requires_401_and_successful_retry(self):
        self.assertTrue(ce.judge([401, 401], [], False))
        self.assertFalse(ce.judge([400], [], False))        # 본문 형식 오류는 인증 실패가 아님
        self.assertTrue(ce.judge([401], [200], True))
        self.assertFalse(ce.judge([401], [401], True))
        with self.assertRaises(ValueError):
            ce.plan_attempts(failures=20)                    # 대입 공격 수준은 거부

    def test_main_uses_traffic_gen_client_and_never_prints_password(self):
        with tempfile.TemporaryDirectory() as d:
            acc = os.path.join(d, "accounts.json")
            with open(acc, "w") as fh:
                json.dump([{"login_id": "bl1", "password": "SecretPw99x"}], fh)
            sent = []

            class Client:
                def __init__(self, base, log, cache=None, tag=None):
                    self.tag = tag

                def req(self, method, path, body=None, **k):
                    sent.append((self.tag, body["password"]))
                    return (401 if self.tag == "wrong_password" else 200), {}

            out = io.StringIO()
            with mock.patch.dict(os.environ, {"CE_ACCOUNTS": acc, "V2_WORK_DIR": d}), \
                    mock.patch.object(ce, "load_traffic_gen", return_value=mock.Mock(Client=Client)), \
                    mock.patch.object(ce.time, "sleep"), contextlib.redirect_stdout(out):
                res = ce.main(failures=2, then_success=True, background=False)
        self.assertEqual(res["run_status"], "ok")
        self.assertEqual([t for t, _ in sent], ["wrong_password", "retry_ok"] * 2)
        self.assertTrue(all(p != "SecretPw99x" for t, p in sent if t == "wrong_password"))
        self.assertNotIn("SecretPw99x", out.getvalue())


class JvmNormalMemory(unittest.TestCase):
    def test_plan_rejects_unsafe_keys_and_sweeps_midway(self):
        p = cg.plan(10, False, ["nongsaro_img/a.jpg"])
        self.assertEqual((p["duration_seconds"], p["cache_sweep_at"], p["background"]), (600, 300, False))
        self.assertIsNone(cg.plan(10, False, [])["cache_sweep_at"])
        for bad in ("../x", "http://h/x", "a b"):
            with self.assertRaises(ValueError):
                cg.plan(10, False, [bad])

    def test_requested_background_without_traffic_gen_is_invalid(self):
        with mock.patch.object(cg.supervisor, "spawn_background_traffic", return_value=None), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cg.main(1, True, [])["run_status"], "invalid")

    def test_idle_run_reads_cache_keys_once(self):
        got = []
        with mock.patch.object(cg.timing, "http_get", lambda url, **k: got.append(url) or 200), \
                mock.patch.object(cg.time, "sleep"), contextlib.redirect_stdout(io.StringIO()):
            res = cg.main(1, False, ["nongsaro_img/a.jpg", "nongsaro_img/b.jpg"], base_url="http://f")
        self.assertEqual(res["run_status"], "ok")
        self.assertEqual(got, ["http://f/files/nongsaro_img/a.jpg", "http://f/files/nongsaro_img/b.jpg"])


class AiopsSelfLoad(unittest.TestCase):
    ENV = {"CN_REPLAY_EXPR": "up == 0", "CN_REPLAY_FOR": "60", "CN_REPLAY_START": "2026-11-29T00:00:00Z",
           "CN_REPLAY_END": "2026-11-29T00:30:00Z", "CN_REPLAY_URL": "http://prom:9090"}

    def test_replay_config_requires_all_env(self):
        with self.assertRaises(RuntimeError):
            cn.replay_config({})
        argv = cn.replay_argv(cn.replay_config(self.ENV), "/tmp/o.json")
        self.assertEqual(argv[argv.index("--prom") + 1], "http://prom:9090")
        self.assertEqual(argv[argv.index("--for") + 1], "60.0")

    def test_replay_returns_replay_status(self):
        with tempfile.TemporaryDirectory() as d:
            def fake_run(argv, check):
                with open(argv[argv.index("--out") + 1], "w") as fh:
                    json.dump({"total": {"fired_count": 0, "firing_sec": 0}}, fh)
            with mock.patch.dict(os.environ, self.ENV), mock.patch.object(cn.subprocess, "run", fake_run), \
                    contextlib.redirect_stdout(io.StringIO()):
                res = cn.main("replay", work_dir=d)
        self.assertEqual((res["run_status"], res["fired_count"]), ("replay", 0))

    def test_model_pull_needs_explicit_container_and_model(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(cn.subprocess, "run", side_effect=AssertionError("docker")):
            with self.assertRaises(RuntimeError):
                cn.main("model_pull")
        self.assertEqual(cn.pull_argv("ollama", "m:1"), ["docker", "exec", "ollama", "ollama", "pull", "m:1"])


class Preflight(unittest.TestCase):
    def levels(self, rows, name):
        return [lvl for lvl, n, _ in rows if n == name]

    def test_git_bash_and_mangled_paths_fail(self):
        rows = preflight.check_env({"MSYSTEM": "MINGW64", "S1C_LOGIN_PATH": "C:/Program Files/Git/api/v1/auth/login",
                                    "F1A_PATHS": "/index.html,C:/x"}, ["s1_c_login_bruteforce"])
        self.assertIn("FAIL", self.levels(rows, "shell"))
        self.assertIn("FAIL", self.levels(rows, "S1C_LOGIN_PATH"))
        self.assertIn("FAIL", self.levels(rows, "F1A_PATHS"))

    def test_nightly_values_pass_and_wrong_defaults_warn(self):
        env = {"S1A_BASE_URL": "http://h", "S1A_PARAM": "loginId", "V2_WORK_DIR": tempfile.gettempdir()}
        self.assertEqual({lvl for lvl, *_ in preflight.check_env(env, ["s1_a_input_attack"],
                                                                 which=lambda n: "/bin/sh")}, {"OK"})
        self.assertIn("FAIL", self.levels(preflight.check_env(env, ["s1_a_input_attack"], which=lambda n: None), "sh"))
        env["S1A_PARAM"] = "login_id"
        self.assertIn("WARN", self.levels(preflight.check_env(env, ["s1_a_input_attack"]), "S1A_PARAM"))

    def test_user_data_keys_rejected_and_secret_not_printed(self):
        rows = preflight.check_env({"S1D_KEYS": "nongsaro_img/a.jpg,journal/u1/b.jpg", "DB_PASSWORD": "pw-123"},
                                   ["s1_d_file_scrape", "s2_c_data_exfil"])
        self.assertIn("FAIL", self.levels(rows, "S1D_KEYS"))
        self.assertNotIn("pw-123", json.dumps(rows, ensure_ascii=False))
        self.assertNotIn("journal/u1", json.dumps(rows, ensure_ascii=False))

    def test_stale_zeek_netns_detected(self):
        backend = {"Id": "b" * 64, "Name": "/leafy-backend"}
        self.assertEqual(preflight.zeek_netns_level({"HostConfig": {"NetworkMode": "container:" + "b" * 64}},
                                                    backend)[0], "OK")
        self.assertEqual(preflight.zeek_netns_level({"HostConfig": {"NetworkMode": "container:" + "a" * 64}},
                                                    backend)[0], "FAIL")

    def test_http_flags_auth_required_f1a_path_and_bad_s1a_param(self):
        env = {"F1A_BASE_URL": "http://h", "F1A_PATHS": "/index.html,/api/v1/my-plants",
               "S1A_BASE_URL": "http://h", "S1A_PARAM": "login_id"}
        codes = {"http://h/index.html": 200, "http://h/api/v1/my-plants": 401}
        rows = preflight.check_http(env, ["f1_a_cpu_overload", "s1_a_input_attack"],
                                    get=lambda u: codes.get(u, 400))
        self.assertEqual(self.levels(rows, "F1A /api/v1/my-plants"), ["FAIL"])
        self.assertEqual(self.levels(rows, "S1A 경로·파라미터"), ["FAIL"])


if __name__ == "__main__":
    unittest.main()
