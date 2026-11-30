"""
Docker 이벤트 수집기(S3-b) — 정규화·헬스체크 제외·비밀값 가림·수집기 루프. Docker 없음(가짜 client).
이벤트 모양은 Docker Engine API /events 응답 형식(Type/Action/Actor.Attributes/time/timeNano)을 따른다.
"""

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "docker-events"))

import docker_event_collector as collector  # noqa: E402
from docker_event_map import (container_info, healthcheck_command, normalize,  # noqa: E402
                              redact_command, split_action)

NETS = {"graduation-project_leafy-net": "leafy-net"}
BACKEND_LABELS = {"com.docker.compose.service": "backend",
                  "com.docker.compose.project": "graduation-project", "aiops.site": "gc-pc"}
T = 1764400000
TN = T * 1_000_000_000 + 123_456_789


def cev(action, cid="b" * 64, **attrs):
    a = {"name": "leafy-backend", "image": "gicks/ai-ops-leafy-backend:latest", **BACKEND_LABELS}
    a.update(attrs)
    return {"Type": "container", "Action": action, "Actor": {"ID": cid, "Attributes": a},
            "time": T, "timeNano": TN}


def nev(action, cid, net="graduation-project_leafy-net"):
    return {"Type": "network", "Action": action,
            "Actor": {"ID": "n" * 64, "Attributes": {"container": cid, "name": net, "type": "bridge"}},
            "time": T, "timeNano": TN}


INSPECT_BACKEND = {"Name": "/leafy-backend",
                   "Config": {"Image": "gicks/ai-ops-leafy-backend:latest", "Labels": BACKEND_LABELS},
                   "HostConfig": {"NetworkMode": "graduation-project_leafy-net"}}
INSPECT_MINIO = {"Name": "/leafy-minio",
                 "Config": {"Image": "gicks/minio:x", "Labels": {"com.docker.compose.service": "minio"},
                            "Healthcheck": {"Test": ["CMD", "mc", "ready", "local"]}},
                 "HostConfig": {"NetworkMode": "graduation-project_leafy-net"}}
INSPECT_STRANGER = {"Name": "/app-1a2b3c4d", "Config": {"Image": "s2-sender:latest", "Labels": {}},
                    "HostConfig": {"NetworkMode": "graduation-project_leafy-net"}}


class Mapping(unittest.TestCase):
    def test_split_action(self):
        self.assertEqual(split_action("exec_create: id "), ("exec_create", "id"))
        self.assertEqual(split_action("start"), ("start", None))

    def test_exec_into_managed_container(self):
        rec = normalize(cev("exec_create: id", execID="e1"), container_info(INSPECT_BACKEND), "gc-pc", NETS)
        self.assertEqual((rec["event_type"], rec["service"], rec["target"], rec["site"]),
                         ("exec_create", "backend", "leafy-backend", "gc-pc"))
        self.assertEqual((rec["exec_command"], rec["exec_id"]), ("id", "e1"))
        self.assertEqual(rec["timestamp"], "2025-11-29T07:06:40.123Z")
        self.assertEqual(rec["network_mode"], "graduation-project_leafy-net")
        self.assertEqual(rec["observer"], "docker-event-collector")

    def test_stranger_network_connect(self):
        cid = "s" * 64
        rec = normalize(nev("connect", cid), container_info(INSPECT_STRANGER), "gc-pc", NETS)
        self.assertEqual((rec["event_type"], rec["service"], rec["target"], rec["container_name"]),
                         ("network_connect", "unmanaged", None, "app-1a2b3c4d"))
        self.assertEqual((rec["network"], rec["container_id"], rec["compose_project"]), ("leafy-net", cid, None))

    def test_unmapped_network_keeps_raw_name(self):
        rec = normalize(nev("disconnect", "x"), None, "gc-pc", {})
        self.assertEqual((rec["network"], rec["docker_network"]), (None, "graduation-project_leafy-net"))

    def test_destroy_without_inspect_uses_attributes(self):
        rec = normalize(cev("destroy"), None, "gc-pc", NETS)
        self.assertEqual((rec["service"], rec["container_name"], rec["target"]),
                         ("backend", "leafy-backend", "leafy-backend"))

    def test_ignored_actions(self):
        for action in ("die", "kill", "health_status: healthy", "exec_die", "stop"):
            self.assertIsNone(normalize(cev(action), None, "gc-pc", NETS), action)
        self.assertIsNone(normalize({"Type": "network", "Action": "create", "Actor": {}}, None, "s", NETS))
        self.assertIsNone(normalize({"Type": "image", "Action": "pull", "Actor": {}}, None, "s", NETS))

    def test_healthcheck_exec_dropped_manual_exec_kept(self):
        info = container_info(INSPECT_MINIO)
        self.assertEqual(info["healthcheck_cmd"], "mc ready local")
        self.assertIsNone(normalize(cev("exec_start: mc ready local"), info, "gc-pc", NETS))
        self.assertIsNotNone(normalize(cev("exec_start: mc ready local"), info, "gc-pc", NETS,
                                       drop_healthcheck_exec=False))
        self.assertIsNotNone(normalize(cev("exec_start: id"), info, "gc-pc", NETS))

    def test_healthcheck_command_forms(self):
        self.assertEqual(healthcheck_command(["CMD-SHELL", "pg_isready -U leafy"]),
                         "/bin/sh -c pg_isready -U leafy")
        self.assertEqual(healthcheck_command(["CMD-SHELL", "x"], ["/bin/bash", "-c"]), "/bin/bash -c x")
        self.assertIsNone(healthcheck_command(["NONE"]))
        self.assertIsNone(healthcheck_command(None))

    def test_redaction_and_truncation(self):
        out = redact_command("env PGPASSWORD=hunter2 API_TOKEN=abc PGAPPNAME=x psql --password=pw -c 1")
        for secret in ("hunter2", "abc", "pw "):
            self.assertNotIn(secret, out)
        self.assertIn("PGAPPNAME=x", out)
        self.assertEqual(redact_command('PGPASSWORD="$X" pg_dump'), "PGPASSWORD=*** pg_dump")
        self.assertLessEqual(len(redact_command("a" * 1000)), 257)


class _Api:
    def __init__(self, inspects):
        self.inspects = inspects
        self.calls = []

    def inspect_container(self, cid):
        self.calls.append(("inspect", cid))
        if cid not in self.inspects:
            raise LookupError(cid)
        return self.inspects[cid]


class _Client:
    """GET /events, GET /containers/{id}/json 만 흉내. 다른 API 를 부르면 AttributeError."""

    def __init__(self, events, inspects):
        self._events = events
        self.api = _Api(inspects)
        self.event_calls = []

    def events(self, **kw):
        self.event_calls.append(kw)
        if not self._events:
            collector._running = False   # 두 번째 연결(재연결)에서 루프를 끝낸다
        evs, self._events = self._events, []
        return iter(evs)


class CollectorLoop(unittest.TestCase):
    def setUp(self):
        collector._running = True

    def tearDown(self):
        collector._running = True

    def test_parse_networks(self):
        self.assertEqual(collector.parse_networks(" a=b , bad, c=d,=x"), {"a": "b", "c": "d"})

    def test_run_writes_only_collected_and_uses_read_only_calls(self):
        b, m, s = "b" * 64, "m" * 64, "s" * 64
        events = [cev("exec_create: id", cid=b), cev("exec_start: id", cid=b),
                  cev("exec_start: mc ready local", cid=m, name="leafy-minio"),
                  cev("die", cid=b),
                  cev("create", cid=s, name="app-1a2b3c4d"), nev("connect", s), nev("disconnect", s),
                  cev("destroy", cid=s, name="app-1a2b3c4d")]
        client = _Client(events, {b: INSPECT_BACKEND, m: INSPECT_MINIO, s: INSPECT_STRANGER})
        writer = collector.JsonlWriter(None, to_stdout=True)
        buf = io.StringIO()
        with redirect_stdout(buf):
            collector.run(client, writer, "gc-pc", NETS, True)
        types = [json.loads(line)["event_type"] for line in buf.getvalue().splitlines()]
        self.assertEqual(types, ["exec_create", "exec_start", "container_create", "network_connect",
                                 "network_disconnect", "container_destroy"])
        self.assertEqual(writer.dropped, 1)   # 헬스체크 exec
        self.assertEqual({c[0] for c in client.api.calls}, {"inspect"})
        self.assertEqual(client.event_calls[0]["filters"], {"type": ["container", "network"]})
        self.assertIsNone(client.event_calls[0]["since"])
        self.assertEqual(client.event_calls[1]["since"], T)   # 재연결은 마지막 시각부터


if __name__ == "__main__":
    unittest.main()
