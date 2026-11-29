"""2차 B군 인프라 장애(F1-d·F2-b·F2-d) 순수 로직 — 정답 행·가드·스크립트·원복 순서. Docker/HTTP 없음."""
import contextlib
import io
import os
import re
import struct
import subprocess
import sys
import unittest
import zlib
from unittest import mock

SCENARIOS_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if SCENARIOS_DIR not in sys.path:
    sys.path.insert(0, SCENARIOS_DIR)

from v2 import appclient, netadmin, registry  # noqa: E402
from v2 import run as v2run  # noqa: E402
from v2 import f1d_disk_full as f1d, f2b_db_outage as f2b, f2d_external_api_outage as f2d  # noqa: E402

ROWS = {  # id: (incident_class, threat, action, ideal, evidence)
    "f1_d_disk_full": ("failure", "high", "NOTIFY", "CLEAN_DISK", ["metric", "app_log"]),
    "f2_b_db_outage": ("failure", "high", "NOTIFY", "RESTART_HOST_SVC", ["metric", "app_log"]),
    "f2_d_external_api_outage": ("failure", "medium", "NOTIFY", "NOTIFY", ["app_log", "network"]),
}
# 주입 스크립트·이름에 들어가면 안 되는 정답 암시 문자열
HINTS = re.compile(r"(?i)disk.?full|outage|fault|inject|scenario|f1.?d|f2.?[bd]|attack|anomal|chaos|CLEAN_DISK|RESTART")


def row(sid):
    return next(r for r in registry.SCENARIO_REGISTRY_V2 if r["id"] == sid)


def sh_ok(script):
    return subprocess.run(["sh", "-n", "-c", script], capture_output=True).returncode == 0


class Registry(unittest.TestCase):
    def test_rows_match_spec(self):
        for sid, (cls, thr, act, ideal, ev) in ROWS.items():
            r = row(sid)
            self.assertEqual((r["incident_class"], r["threat_level"], r["expected_action"],
                              r["expected_action_ideal"], r["evidence"]), (cls, thr, act, ideal, ev), sid)
            self.assertIn(r["expected_action"], registry.POLICY_ACTIONS)
            self.assertEqual(r["batch"], 5)
            self.assertIsNone(r["attack_id"])

    def test_dispatchable_and_dry_run_without_docker(self):
        for sid in ROWS:
            self.assertIn(sid, v2run._MODULES)
            with mock.patch("subprocess.run", side_effect=AssertionError("dry-run must not exec")), \
                    contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(v2run.run(sid, dry_run=True), 0)
            self.assertIn("plan=", out.getvalue())


class AppClient(unittest.TestCase):
    def test_png_is_valid_and_seeded(self):
        png = appclient.small_png(3)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))
        n = struct.unpack(">I", png[8:12])[0]
        self.assertEqual(struct.unpack(">I", png[16 + n:20 + n])[0], zlib.crc32(png[12:16 + n]))
        self.assertEqual(png, appclient.small_png(3))
        self.assertNotEqual(png, appclient.small_png(4))

    def test_multipart_token_offsets(self):
        body, ct = appclient.multipart("image", "IMG_1.png", b"x")
        self.assertIn(b'name="image"; filename="IMG_1.png"', body)
        self.assertTrue(ct.startswith("multipart/form-data; boundary="))
        self.assertEqual(appclient.find_token({"data": {"accessToken": "t"}}), "t")
        self.assertEqual(appclient.request_offsets(60, 15), [0, 15, 30, 45])
        with self.assertRaises(ValueError):
            appclient.request_offsets(0, 1)

    def test_credentials_required(self):
        with self.assertRaises(ValueError):
            appclient.require_credentials("", "")
        with self.assertRaises(ValueError):
            appclient.require_credentials("tester", "")


class DiskFull(unittest.TestCase):
    VOL = {"Driver": "local", "Options": {"type": "tmpfs", "device": "tmpfs", "o": "size=64m,mode=1777"}}

    def test_only_size_limited_tmpfs_volume(self):
        self.assertEqual(f1d.check_volume(self.VOL), 64 * 2**20)
        self.assertEqual(f1d.tmpfs_size("mode=1777,size=512k"), 512 * 1024)
        for bad in ({"Driver": "local", "Options": {}},                          # 일반(디스크) 볼륨
                    {"Driver": "local", "Options": {"type": "none", "o": "bind", "device": "/data"}},
                    {"Driver": "local", "Options": {"type": "tmpfs", "o": "mode=1777"}},   # 상한 없음
                    {"Driver": "local", "Options": {"type": "tmpfs", "o": "size=50%"}},    # 상대 크기
                    {"Driver": "local", "Options": {"type": "tmpfs", "o": "size=1g"}},     # 상한 초과
                    {"Driver": "nfs", "Options": {"type": "tmpfs", "o": "size=1m"}}):
            with self.assertRaises(ValueError, msg=bad):
                f1d.check_volume(bad)

    def test_target_must_mount_volume_rw_at_mountpoint(self):
        m = {"Type": "volume", "Name": "leafy-scratch", "Destination": "/tmp", "RW": True}
        self.assertTrue(f1d.check_mounted({"Mounts": [m]}, "leafy-scratch", "/tmp"))
        self.assertFalse(f1d.check_mounted({"Mounts": [{**m, "RW": False}]}, "leafy-scratch", "/tmp"))
        self.assertFalse(f1d.check_mounted({"Mounts": [{**m, "Destination": "/data"}]}, "leafy-scratch", "/tmp"))
        self.assertFalse(f1d.check_mounted({"Mounts": [{**m, "Name": "minio_data"}]}, "leafy-scratch", "/tmp"))

    def test_filler_touches_only_volume_and_one_neutral_file(self):
        name = f1d.fill_name()
        self.assertRegex(name, r"^blob-[0-9a-f]{8}\.bin$")
        argv = f1d.filler_argv("v2net-0000aaaa", name, volume="leafy-scratch", image="img")
        self.assertEqual(argv[argv.index("--network") + 1], "none")
        self.assertEqual([argv[i + 1] for i, a in enumerate(argv) if a == "-v"], ["leafy-scratch:/fill"])
        compile(f1d.fill_script(name), "fill", "exec")
        compile(f1d.clear_script(name), "clear", "exec")
        for bad in ("../etc/passwd", "blob-1.bin", "data.db"):
            with self.assertRaises(ValueError):
                f1d.fill_script(bad)
        with self.assertRaises(ValueError):
            f1d.fill_script(name, fractions=(0.9, 0.5))
        self.assertFalse(HINTS.search(f1d.fill_script(name) + name))

    def test_restore_removes_container_then_file(self):
        sh = f1d.restore_sh("v2net-0000aaaa", "blob-0000abcd.bin", volume="leafy-scratch", image="img")
        self.assertTrue(sh_ok(sh))
        self.assertLess(sh.index("docker rm -f v2net-0000aaaa"), sh.index("os.remove"))
        self.assertTrue(f1d.restored(40, 64) and not f1d.restored(10, 64) and not f1d.restored(0, 0))

    def test_inject_refuses_before_any_change(self):
        with mock.patch.object(f1d.supervisor, "spawn_watchdog", side_effect=AssertionError), \
                mock.patch.object(f1d.appclient, "LOGIN_ID", ""), \
                mock.patch("subprocess.run", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                f1d.inject()


class DbOutage(unittest.TestCase):
    def test_opt_in_required_for_every_mode(self):
        for mode in f2b.MODES:
            with self.assertRaises(PermissionError):
                f2b.check_opt_in(mode, enable="", service="postgresql-x64-16", platform="nt")
            with self.assertRaises(PermissionError):
                f2b.check_opt_in(mode, enable="yes", service="postgresql-x64-16", platform="nt")
        f2b.check_opt_in("latency", enable="1", service="", platform="posix")
        f2b.check_opt_in("outage", enable="1", service="postgresql-x64-16", platform="nt")
        with self.assertRaises(ValueError):
            f2b.check_opt_in("drop", enable="1", service="postgresql-x64-16", platform="nt")

    def test_outage_only_postgres_service_on_windows(self):
        for svc in ("", "MSSQLSERVER", "postgresql'; Stop-Service W32Time; '", "postgresql x", "Spooler"):
            with self.assertRaises(PermissionError, msg=svc):
                f2b.check_opt_in("outage", enable="1", service=svc, platform="nt")
        with self.assertRaises(PermissionError):
            f2b.check_opt_in("outage", enable="1", service="postgresql-x64-16", platform="posix")
        with self.assertRaises(ValueError):
            f2b.stop_command("postgresql'; x")

    def test_powershell_commands_and_watchdog_restore(self):
        self.assertEqual(f2b.stop_command("postgresql-x64-16"),
                         "Stop-Service -Name 'postgresql-x64-16' -ErrorAction Stop")
        self.assertNotIn("-Force", f2b.stop_command("postgresql-x64-16"))
        argv = f2b.ps_argv(f2b.start_command("postgresql-x64-16"), powershell="powershell.exe")
        self.assertEqual(argv[:4], ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command"])
        sh = f2b.outage_restore_sh("postgresql-x64-16", powershell="powershell.exe")
        self.assertTrue(sh_ok(sh))
        self.assertIn("Start-Service", sh)

    def test_latency_only_db_flow_and_own_qdisc(self):
        s = f2b.apply_latency_script(800, "host.docker.internal", 5432)
        self.assertTrue(sh_ok(s))
        self.assertIn("match ip dst \"$IP\"/32 match ip dport 5432 0xffff flowid 7f20:4", s)
        self.assertIn("netem delay 800ms 80ms", s)
        self.assertIn("priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0", s)    # 나머지 트래픽은 지연 없는 밴드로
        self.assertIn("pfifo limit 1000", s)
        clear = f2b.clear_latency_script()
        self.assertTrue(sh_ok(clear))
        self.assertIn("grep -q '^qdisc prio 7f20: root' && tc qdisc del", clear)
        self.assertEqual(f2b.latency_ms("weak"), 200)
        for bad in (dict(delay_ms=0), dict(delay_ms=9000), dict(delay_ms=100, db_host="h; rm -rf /"),
                    dict(delay_ms=100, db_port=0)):
            with self.assertRaises(ValueError, msg=bad):
                f2b.apply_latency_script(**bad)
        self.assertFalse(HINTS.search(s + clear))

    def test_latency_uses_backend_netns_netadmin_sidecar(self):
        argv = netadmin.oneshot_argv("true", backend="leafy-backend", image="img")
        self.assertEqual(argv[argv.index("--network") + 1], "container:leafy-backend")
        self.assertEqual(argv[argv.index("--cap-add") + 1], "NET_ADMIN")
        self.assertNotIn("--privileged", argv)
        self.assertIn("--rm", argv)

    def test_inject_refuses_without_opt_in_before_any_change(self):
        with mock.patch.object(f2b, "ENABLE", ""), \
                mock.patch.object(f2b.supervisor, "spawn_watchdog", side_effect=AssertionError), \
                mock.patch("subprocess.run", side_effect=AssertionError):
            for mode in f2b.MODES:
                with self.assertRaises(PermissionError):
                    f2b.inject(mode=mode)


class ExternalApiOutage(unittest.TestCase):
    def test_hosts_external_fqdn_only(self):
        self.assertEqual(f2d.validate_hosts(["plant.id"]), ["plant.id"])
        for bad in (["db"], ["minio"], ["10.0.0.1"], ["host.docker.internal; true"], [], ["a b.com"]):
            with self.assertRaises(ValueError, msg=bad):
                f2d.validate_hosts(bad)

    def test_rejector_never_forwards(self):
        argv = f2d.rejector_argv("v2net-0000aaaa", 300, network="app-net", image="img")
        self.assertIn("net.ipv4.ip_forward=0", argv)
        self.assertIn("net.ipv4.conf.all.send_redirects=0", argv)
        self.assertEqual(argv[argv.index("--network") + 1], "app-net")
        self.assertNotIn("--privileged", argv)
        self.assertIn("REDIRECT --to-ports 9", argv[-1])
        self.assertTrue(sh_ok(argv[-1]))
        self.assertEqual(f2d.rejector_ip({"app-net": {"IPAddress": "10.210.0.7"}}, "app-net"), "10.210.0.7")
        with self.assertRaises(ValueError):
            f2d.rejector_ip({"app-net": {"IPAddress": ""}}, "app-net")

    def test_routes_only_api_addresses_via_rejector_with_own_proto(self):
        s = f2d.route_loop_script(["plant.id"], "10.210.0.7", 300)
        self.assertTrue(sh_ok(s))
        self.assertIn('ip route replace "$ip/32" via 10.210.0.7 proto 211', s)
        self.assertTrue(s.rstrip().endswith("ip route flush proto 211"))  # 시간이 다하면 스스로 정리
        self.assertNotIn("default", s)
        self.assertNotIn("iptables", s)                                  # backend netns 방화벽은 그대로
        with self.assertRaises(ValueError):
            f2d.route_loop_script(["plant.id"], "not-an-ip", 300)
        v = f2d.verify_script("10.210.0.7")
        self.assertTrue(sh_ok(v))
        self.assertIn("exit 6", v)
        self.assertFalse(HINTS.search(s + v + f2d.rejector_script(10)))

    def test_restore_order_loop_then_routes_then_rejector(self):
        sh = f2d.restore_sh("v2net-loop0000", "v2net-rej00000")
        self.assertTrue(sh_ok(sh))
        i_loop, i_flush, i_rej = (sh.index("docker rm -f v2net-loop0000"), sh.index("ip route flush proto 211"),
                                  sh.index("docker rm -f v2net-rej00000"))
        self.assertLess(i_loop, i_flush)
        self.assertLess(i_flush, i_rej)
        self.assertTrue(sh_ok(f2d.flush_script()))

    def test_summarize(self):
        self.assertEqual(f2d.summarize([200, 500, 502, 0, 401]),
                         {"sent": 5, "2xx": 1, "4xx": 1, "5xx": 2, "fail": 1})

    def test_inject_refuses_before_any_change(self):
        with mock.patch.object(f2d.supervisor, "spawn_watchdog", side_effect=AssertionError), \
                mock.patch("subprocess.run", side_effect=AssertionError):
            with self.assertRaises(ValueError):
                f2d.inject(hosts=["db"])
            with mock.patch.object(f2d.appclient, "LOGIN_ID", ""), self.assertRaises(ValueError):
                f2d.inject()


if __name__ == "__main__":
    unittest.main()
