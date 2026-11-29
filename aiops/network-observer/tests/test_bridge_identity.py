"""
브리지 전체 캡처(S3) 쪽 enricher 로직 — Docker/DNS 없이 가짜 client 로만.

  - 짧게 살다 사라진 컨테이너의 IP 를 "떠난 주인"으로 해석, IP 재사용 시 지금 주인이 우선
  - Docker network connect/disconnect 이벤트로 즉시 갱신
  - host_endpoints 의 host(DNS 이름) 해석, 못 풀면 매칭하지 않음
  - backend netns 캡처와의 중복 제거 (suppressed_by_owner)
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "enricher"))

from events import build_connection_event, suppressed_by_owner  # noqa: E402
from identity import IdentityResolver  # noqa: E402

NET = "graduation-project_leafy-net"


class _C:
    def __init__(self, cid, name, ip, service=None, net=NET):
        self.id, self.name = cid, name
        self.labels = {"com.docker.compose.service": service} if service else {}
        self.attrs = {"NetworkSettings": {"Networks": {net: {"IPAddress": ip}}}}


class _Containers:
    def __init__(self):
        self.running = {}

    def list(self):
        return list(self.running.values())

    def get(self, cid):
        if cid not in self.running:
            raise LookupError(cid)
        return self.running[cid]


class _Docker:
    def __init__(self):
        self.containers = _Containers()


class _Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


CFG = {"docker_networks": {NET: "leafy-net"}, "departed_ttl_sec": 600}


def _resolver(cfg=CFG, host_lookup=None):
    d, clock = _Docker(), _Clock()
    return IdentityResolver(cfg, d, clock=clock, host_lookup=host_lookup), d, clock


class DepartedOwner(unittest.TestCase):
    def test_short_lived_container_keeps_identity_after_removal(self):
        r, d, clock = _resolver()
        d.containers.running["c1"] = _C("c1", "app-1a2b", "10.210.0.50")
        r.refresh(force=True)
        del d.containers.running["c1"]
        r.refresh(force=True)
        ep = r.resolve("10.210.0.50", 40000)
        self.assertEqual((ep.service, ep.container, ep.runtime), ("app-1a2b", "app-1a2b", "container"))

    def test_departed_expires(self):
        r, d, clock = _resolver()
        d.containers.running["c1"] = _C("c1", "app-1a2b", "10.210.0.50")
        r.refresh(force=True)
        del d.containers.running["c1"]
        r.refresh(force=True)
        clock.now += 601
        self.assertEqual(r.resolve("10.210.0.50", 1).service, "unknown")

    def test_reused_ip_prefers_current_owner(self):
        r, d, clock = _resolver()
        d.containers.running["c1"] = _C("c1", "old", "10.210.0.50")
        r.refresh(force=True)
        del d.containers.running["c1"]
        d.containers.running["c2"] = _C("c2", "leafy-minio", "10.210.0.50", service="minio")
        r.refresh(force=True)
        ep = r.resolve("10.210.0.50", 9000)
        self.assertEqual((ep.service, ep.container), ("minio", "leafy-minio"))


class NetworkEvents(unittest.TestCase):
    def _ev(self, action, cid, net=NET):
        return {"Type": "network", "Action": action,
                "Actor": {"ID": "n1", "Attributes": {"container": cid, "name": net, "type": "bridge"}}}

    def test_connect_indexes_between_refreshes(self):
        r, d, clock = _resolver()
        r.refresh(force=True)
        d.containers.running["c9"] = _C("c9", "job-77", "10.210.0.77")
        r.on_network_event(self._ev("connect", "c9"))
        del d.containers.running["c9"]            # 주기 갱신 전에 이미 사라짐
        r.on_network_event(self._ev("disconnect", "c9"))
        self.assertEqual(r.resolve("10.210.0.77", 5432).container, "job-77")

    def test_unconfigured_network_ignored(self):
        r, d, clock = _resolver()
        d.containers.running["c9"] = _C("c9", "x", "10.99.0.2", net="other")
        r.on_network_event(self._ev("connect", "c9", net="other"))
        r.refresh(force=True)
        self.assertEqual(r.resolve("10.99.0.2", 1).service, "unknown")


class HostEndpointByName(unittest.TestCase):
    def test_host_name_resolved_and_unresolved_never_matches_by_port_only(self):
        cfg = dict(CFG, host_endpoints=[{"host": "host.docker.internal", "port": 5432,
                                         "service": "db", "network": "host-bound"}])
        r, _, _ = _resolver(cfg, host_lookup=lambda name: "192.0.2.254")
        ep = r.resolve("192.0.2.254", 5432)
        self.assertEqual((ep.service, ep.runtime, ep.container), ("db", "host", None))
        self.assertEqual(r.resolve("10.210.0.9", 5432).service, "unknown")

        def fail(name):
            raise OSError("no dns")
        r2, _, _ = _resolver(cfg, host_lookup=fail)
        self.assertEqual(r2.resolve("192.0.2.254", 5432).service, "unknown")


class Dedup(unittest.TestCase):
    def _event(self, src, dst):
        r, d, _ = _resolver()
        d.containers.running["a"] = _C("a", "leafy-" + src, "10.210.0.2", service=src)
        d.containers.running["b"] = _C("b", "leafy-" + dst, "10.210.0.3", service=dst)
        r.refresh(force=True)
        rec = {"ts": 1.0, "uid": "C1", "id.orig_h": "10.210.0.2", "id.orig_p": 40000,
               "id.resp_h": "10.210.0.3", "id.resp_p": 9001, "proto": "tcp", "conn_state": "REJ"}
        return build_connection_event(rec, r, {"logical_network": "leafy-net"},
                                      {"name": "network-observer", "instance": "leafy-net-bridge"})

    def test_backend_pairs_suppressed_others_kept(self):
        ev = self._event("frontend", "minio")
        self.assertEqual((ev["src_container"], ev["observer_instance"]), ("leafy-frontend", "leafy-net-bridge"))
        self.assertFalse(suppressed_by_owner(ev, ("backend",)))
        self.assertTrue(suppressed_by_owner(self._event("frontend", "backend"), ("backend",)))
        self.assertTrue(suppressed_by_owner(self._event("backend", "minio"), ("backend",)))
        self.assertFalse(suppressed_by_owner(self._event("backend", "minio"), ()))

    def test_unknown_identity_not_suppressed(self):
        ev = {"src_service": "unknown", "dst_service": "unknown"}
        self.assertFalse(suppressed_by_owner(ev, ("backend",)))


if __name__ == "__main__":
    unittest.main()
