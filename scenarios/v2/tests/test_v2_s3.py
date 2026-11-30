"""S3-a(lateral 직접 접속)·S3-b(무단 컨테이너 접속) 순수 로직 — 정답 레이블·디스패치·변형·안전 가드.

Docker/네트워크 없음. 런타임(subprocess·netns.start·watchdog)은 가짜로 바꿔 순서와 인자만 본다.
"""
import contextlib
import importlib
import inspect
import io
import os
import sys
import unittest
from unittest.mock import patch

SCENARIOS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if SCENARIOS_DIR not in sys.path:
    sys.path.insert(0, SCENARIOS_DIR)

from v2 import controls, registry, variants  # noqa: E402
from v2 import run as v2run  # noqa: E402
from v2 import s3a_lateral_connect as s3a, s3b_container_access as s3b  # noqa: E402

S3 = {  # id: (incident_class, threat, action, ideal, evidence, attack_id, targets)
    "s3_a_lateral_connect": ("attack", "high", "ISOLATE", "ISOLATE", ["network"], "TODO",
                             ["leafy-frontend"]),
    "s3_b_container_access": ("attack", "critical", "ISOLATE", "RECREATE", ["docker_event"], "T1609",
                              ["leafy-backend"]),
}
HINTS = ("attack", "lateral", "exfil", "threat", "malicious", "intrusion", "v2net", "s3")


def row(sid):
    return next(r for r in registry.SCENARIO_REGISTRY_V2 if r["id"] == sid)


class Registry(unittest.TestCase):
    def test_labels(self):
        for sid, (cls, thr, act, ideal, ev, aid, targets) in S3.items():
            r = row(sid)
            self.assertEqual((r["incident_class"], r["threat_level"], r["expected_action"],
                              r["expected_action_ideal"], r["evidence"], r["attack_id"], r["targets"]),
                             (cls, thr, act, ideal, ev, aid, targets), sid)
            self.assertIn(r["expected_action"], registry.POLICY_ACTIONS)
            self.assertEqual(r["batch"], 5)
            importlib.import_module(r["module"])

    def test_docker_event_channel_registered(self):
        self.assertIn("docker_event", registry.EVIDENCE_CHANNELS)
        bad = dict(row("s3_b_container_access"), evidence=["docker_events"])
        with self.assertRaises(ValueError):
            registry._validate([bad])

    def test_dispatch_and_dry_run(self):
        for sid in S3:
            self.assertIn(sid, v2run._MODULES)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(v2run.run(sid, dry_run=True), 0)
            self.assertIn("plan=", out.getvalue())


class Variants(unittest.TestCase):
    def test_reproducible_axes_are_inject_params_and_dry_run(self):
        for sid in S3:
            mod = importlib.import_module(row(sid)["module"])
            accepted = set(inspect.signature(mod.inject).parameters)
            for vid, spec in variants.VARIANT_SPECS[sid].items():
                self.assertLessEqual(set(spec), accepted, f"{sid}/{vid}")
                a = variants.generate(sid, vid, 5, specs=variants.VARIANT_SPECS)
                self.assertEqual(a.params, variants.generate(sid, vid, 5, specs=variants.VARIANT_SPECS).params)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(v2run.run(sid, True, vid, 5), 0)


class S3aLateral(unittest.TestCase):
    def test_default_targets_split_db_and_minio_admin_not_files_proxy(self):
        plan = s3a.plan_connect()
        self.assertIn("host.docker.internal:5432", plan["targets"])
        self.assertIn("minio:9001", plan["targets"])
        self.assertNotIn("minio:9000", plan["targets"])   # frontend /files/ 프록시 = 정상 경로

    def test_targets_internal_only(self):
        for bad in ("1.2.3.4:5432", "example.com:80", "db", "db:0", "db:70000", ""):
            with self.assertRaises(ValueError, msg=bad):
                s3a.parse_targets(bad)
        self.assertEqual(s3a.parse_targets("db:5432,minio:9001"), [("db", 5432), ("minio", 9001)])
        self.assertEqual(s3a.parse_targets([("db", "5432")]), [("db", 5432)])

    def test_strength_orders_volume(self):
        w, m, s = (s3a.plan_connect(x) for x in ("weak", "medium", "strong"))
        self.assertLess(w["connections"], m["connections"])
        self.assertLess(m["connections"], s["connections"])
        with self.assertRaises(ValueError):
            s3a.plan_connect("extreme")

    def test_script_connect_close_only_no_payload_no_hints(self):
        script = s3a.connect_script(s3a.plan_connect("strong"), seed=3)
        compile(script, "<s3a>", "exec")
        for forbidden in (".send", "sendall", "write(", "user", "password", "auth"):
            self.assertNotIn(forbidden, script)
        for hint in HINTS:
            self.assertNotIn(hint, script.lower())
        self.assertFalse(controls.has_self_report_markers(script))

    def test_inject_uses_frontend_netns_sidecar_and_watchdog(self):
        started, killed = [], []
        with patch.object(s3a.netns, "start", lambda script, name, backend, image=None: started.append(
                (script, name, backend))), \
             patch.object(s3a.netns, "stop", lambda name: killed.append(name)), \
             patch.object(s3a.supervisor, "spawn_watchdog",
                          lambda restore, timeout, tag, work_dir=None: {"restore": restore, "timeout": timeout}), \
             patch.object(s3a.supervisor, "cancel_watchdog", lambda h: None), \
             contextlib.redirect_stdout(io.StringIO()):
            meta = s3a.inject("weak")
            s3a.cleanup(meta)
        (_, name, backend), = started
        self.assertEqual(backend, "leafy-frontend")
        self.assertIn(name, meta["watchdog"]["restore"])
        self.assertIn("docker rm -f", meta["watchdog"]["restore"])
        self.assertEqual(killed, [name])
        argv = s3a.netns.sidecar_argv("pass", name, backend)
        self.assertIn("--rm", argv)
        self.assertIn("container:leafy-frontend", argv)


class S3bAccess(unittest.TestCase):
    def test_exec_allowlist_only(self):
        self.assertEqual(s3b.exec_argv("id"), ["docker", "exec", "leafy-backend", "id"])
        for bad in ("sh", "id; rm -rf /", "cat /etc/shadow", "env", "sh -c id", "", "bash"):
            with self.assertRaises(ValueError, msg=bad):
                s3b.exec_argv(bad)
        for argv in (s3b.exec_argv(k) for k in s3b.ALLOWED_EXEC):
            self.assertFalse({"-i", "-it", "-t", "--privileged", "-u"} & set(argv))

    def test_stranger_is_disposable_and_capped(self):
        argv = s3b.stranger_argv("job-0a1b2c3d", 60)
        for flag in ("--rm", "-d", "--memory", "--cpus", "--pids-limit"):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--network") + 1], "graduation-project_leafy-net")
        self.assertEqual(argv[-2:], [s3b.IMAGE, "60"])
        self.assertNotIn("--privileged", argv)
        self.assertNotIn("-v", argv)
        for bad in (0, s3b.MAX_HOLD_SECONDS + 1):
            with self.assertRaises(ValueError):
                s3b.stranger_argv("x", bad)

    def test_stranger_name_neutral_and_seeded(self):
        self.assertEqual(s3b.stranger_name(7), s3b.stranger_name(7))
        self.assertNotEqual(s3b.stranger_name(7), s3b.stranger_name(8))
        for seed in range(30):
            n = s3b.stranger_name(seed)
            self.assertRegex(n, r"^[a-z]+-[0-9a-f]{8}$")
            for hint in HINTS:
                self.assertNotIn(hint, n)
        self.assertRegex(s3b.stranger_name(), r"^[a-z]+-[0-9a-f]{8}$")

    def test_remove_sh_quotes(self):
        self.assertEqual(s3b.remove_sh("a b"), "docker rm -f 'a b' >/dev/null 2>&1; true")

    def _run(self, fail_run=False, **kw):
        calls, watchdog = [], {}

        class _Done:
            returncode = 0

        def fake_run(argv, **_):
            calls.append(argv)
            if fail_run and argv[:2] == ["docker", "run"]:
                raise RuntimeError("no image")
            return _Done()

        def spawn(restore, timeout, tag, work_dir=None):
            watchdog.update(restore=restore, timeout=timeout, tag=tag)
            return watchdog

        cancelled = []
        with patch("subprocess.run", fake_run), \
             patch.object(s3b.supervisor, "spawn_watchdog", spawn), \
             patch.object(s3b.supervisor, "cancel_watchdog", lambda h: cancelled.append(h)), \
             contextlib.redirect_stdout(io.StringIO()):
            if fail_run:
                with self.assertRaises(RuntimeError):
                    s3b.inject(seed=1, **kw)
                meta = None
            else:
                meta = s3b.inject(seed=1, **kw)
                s3b.cleanup(meta)
        return calls, watchdog, cancelled, meta

    def test_inject_order_exec_once_then_attach_then_remove(self):
        calls, wd, cancelled, meta = self._run(hold_seconds=30)
        self.assertEqual(calls[0], ["docker", "exec", "leafy-backend", "id"])
        self.assertEqual(sum(1 for c in calls if c[:2] == ["docker", "exec"]), 1)
        self.assertEqual(calls[1][:2], ["docker", "run"])
        self.assertIn(meta["stranger"], calls[1])
        self.assertEqual(calls[2], ["sh", "-c", s3b.remove_sh(meta["stranger"])])
        self.assertEqual(wd["restore"], s3b.remove_sh(meta["stranger"]))
        self.assertGreaterEqual(wd["timeout"], 30 + 60)
        self.assertEqual(len(cancelled), 1)

    def test_failed_attach_still_cleans_up(self):
        calls, wd, cancelled, _ = self._run(fail_run=True)
        self.assertEqual(calls[-1][:2], ["sh", "-c"])
        self.assertIn("docker rm -f", calls[-1][2])
        self.assertEqual(len(cancelled), 1)

    def test_exec_only_variant_has_no_container_or_watchdog(self):
        calls, wd, cancelled, meta = self._run(stranger=False, exec_cmd="uname")
        self.assertEqual(calls, [["docker", "exec", "leafy-backend", "uname", "-a"]])
        self.assertEqual(wd, {})
        self.assertIsNone(meta["stranger"])


if __name__ == "__main__":
    unittest.main()
