"""
Identity enrichment: observed IP -> (service, container, runtime, network).

3단계 fallback (NETWORK_EVENT_SCHEMA.md §7):
  1. Container endpoint : Docker runtime metadata 기반 매핑
  2. Host endpoint      : 설정 기반 명시적 (ip|host, port) 매핑
  3. Unknown            : 해석 실패 시 unknown (event를 버리지 않는다)

원칙:
  - service는 logical identity (compose service 이름)
  - container는 runtime deployment identity -> nullable
  - IP는 identity가 아니라 observed fact -> 매핑 입력으로만 쓰고 키로 보존하지 않는다
  - IP / subnet / 컨테이너 이름을 코드에 하드코딩하지 않는다 (전부 설정 또는 Docker API 유래)

짧게 살다 사라지는 컨테이너 (브리지 전체 캡처, S3):
  Zeek 는 연결이 끝난 뒤에 conn.log 를 쓴다. 그 사이 컨테이너가 지워지면 30초 주기 갱신으로는
  IP 를 해석할 수 없어 unknown 이 된다. 그래서
  - 갱신 때 사라진 IP 는 departed_ttl_sec 동안 "떠난 주인"으로 기억한다. 지금 살아 있는 컨테이너가
    그 IP 를 쓰면 항상 지금 주인이 우선한다(IP 재사용 시 옛 이름을 붙이지 않는다).
  - (선택) Docker network connect/disconnect 이벤트로 인덱스를 즉시 고친다(on_network_event).
"""

import logging
import socket
import threading
import time

import docker  # noqa: F401  (docker_client 의 출처. 실제 호출은 주입된 client 로만)

logger = logging.getLogger(__name__)

RUNTIME_CONTAINER = "container"
RUNTIME_HOST = "host"
RUNTIME_UNKNOWN = "unknown"

# Zeek inactivity timeout(기본 5분)보다 길어야 늦게 쓰인 conn.log 도 해석된다.
DEFAULT_DEPARTED_TTL_SEC = 600


# Canonical Event가 요구하는 endpoint identity 묶음
class Endpoint:
    __slots__ = ("service", "container", "runtime", "network", "container_id")

    def __init__(self, service, container, runtime, network, container_id=None):
        self.service = service
        self.container = container
        self.runtime = runtime
        self.network = network
        self.container_id = container_id


def _default_host_lookup(name):
    return socket.gethostbyname(name)


class IdentityResolver:
    """
    Docker metadata와 설정을 결합해 endpoint identity를 해석한다.

    Docker metadata는 컨테이너 재생성 시 IP가 바뀌므로 주기적으로 갱신한다.
    """

    def __init__(self, config, docker_client=None, clock=time.time, host_lookup=None):
        self._cfg = config
        self._docker = docker_client
        self._lock = threading.Lock()
        self._ip_index = {}      # ip -> Endpoint (container runtime)
        self._departed = {}      # ip -> (Endpoint, 떠난 시각) — 사라진 컨테이너의 마지막 주인
        self._last_refresh = 0.0
        self._clock = clock
        self._host_lookup = host_lookup or _default_host_lookup

        self._docker_networks = config.get("docker_networks") or {}
        self._refresh_interval = float(config.get("refresh_interval_sec", 30))
        self._departed_ttl = float(config.get("departed_ttl_sec", DEFAULT_DEPARTED_TTL_SEC))

        unknown_cfg = config.get("unknown") or {}
        self._unknown_service = unknown_cfg.get("service", "unknown")
        self._unknown_runtime = unknown_cfg.get("runtime", RUNTIME_UNKNOWN)

        # host_endpoints: 설정 기반 명시적 매핑. Docker로는 해결 불가한 endpoint용.
        # ip 대신 host(DNS 이름, 예: host.docker.internal)를 주면 갱신 때 이름을 풀어 쓴다.
        # 이름을 아직 못 풀었으면 그 항목은 매칭하지 않는다(port 만으로 매칭되는 일이 없게).
        self._host_endpoints = []
        for entry in (config.get("host_endpoints") or []):
            self._host_endpoints.append({
                "ip": entry.get("ip"),            # None이고 host도 없으면 port만으로 매칭
                "host": entry.get("host"),
                "resolved": None,
                "port": entry.get("port"),
                "service": entry.get("service", self._unknown_service),
                "network": entry.get("network", "host-bound"),
            })
        self._resolve_host_names()

    # ------------------------------------------------------------------ #
    # Docker metadata
    # ------------------------------------------------------------------ #

    def _resolve_host_names(self):
        for entry in self._host_endpoints:
            if not entry["host"]:
                continue
            try:
                ip = self._host_lookup(entry["host"])
            except Exception as exc:  # 이름 해석 실패는 다음 갱신에 다시 시도
                logger.warning("host_endpoint %s 이름 해석 실패: %s", entry["host"], exc)
                continue
            if ip != entry["resolved"]:
                logger.info("host_endpoint %s -> %s", entry["host"], ip)
                entry["resolved"] = ip

    def _container_endpoints(self, container, only_network=None):
        """컨테이너 1개 -> [(ip, Endpoint)]. 설정에 없는 network 는 범위 밖이라 건너뛴다."""
        labels = container.labels or {}
        # compose service 이름이 곧 canonical logical service다.
        # 없으면(비-compose 컨테이너) 컨테이너 이름으로 대체한다.
        service = labels.get("com.docker.compose.service") or container.name
        networks = container.attrs.get("NetworkSettings", {}).get("Networks", {}) or {}
        out = []
        for docker_net_name, net in networks.items():
            if only_network is not None and docker_net_name != only_network:
                continue
            logical_network = self._docker_networks.get(docker_net_name)
            if logical_network is None:
                # 설정에 없는 network는 매핑 대상이 아니다 (범위 밖 트래픽)
                continue
            for ip in (net.get("IPAddress"), net.get("GlobalIPv6Address")):
                if ip:
                    out.append((ip, Endpoint(service=service, container=container.name,
                                             runtime=RUNTIME_CONTAINER, network=logical_network,
                                             container_id=getattr(container, "id", None))))
        return out

    def _forget_expired(self, now):
        for ip in [ip for ip, (_, t) in self._departed.items() if now - t > self._departed_ttl]:
            del self._departed[ip]

    def refresh(self, force=False):
        """Docker에서 ip -> (service, container, network) 인덱스를 다시 만든다."""
        now = time.monotonic()
        if not force and (now - self._last_refresh) < self._refresh_interval:
            return

        self._resolve_host_names()

        if self._docker is None:
            self._last_refresh = now
            return

        index = {}
        try:
            for container in self._docker.containers.list():
                for ip, ep in self._container_endpoints(container):
                    index[ip] = ep
        except Exception as exc:  # Docker 접근 실패가 event 유실로 이어지면 안 된다
            logger.warning("Docker metadata 갱신 실패 (unknown으로 처리): %s", exc)
            self._last_refresh = now
            return

        wall = self._clock()
        with self._lock:
            for ip, ep in self._ip_index.items():
                if ip not in index:
                    self._departed[ip] = (ep, wall)
            for ip in index:
                self._departed.pop(ip, None)   # 새 주인이 생긴 IP 의 옛 주인은 버린다
            self._forget_expired(wall)
            self._ip_index = index
            self._last_refresh = now
            departed = len(self._departed)
        logger.info("Docker metadata 갱신: %d개 IP 매핑 (떠난 주인 %d)", len(index), departed)

    def on_network_event(self, event):
        """
        Docker network connect/disconnect 이벤트로 인덱스를 즉시 고친다.
        30초 갱신 주기 사이에 붙었다 떨어지는 컨테이너도 이름이 붙게 하기 위함이다.
        설정에 없는 network 의 이벤트는 무시한다. Docker 조회는 inspect(GET) 뿐이다.
        """
        if event.get("Type") != "network":
            return
        attrs = (event.get("Actor") or {}).get("Attributes") or {}
        net_name, cid = attrs.get("name"), attrs.get("container")
        logical = self._docker_networks.get(net_name)
        if logical is None or not cid:
            return
        action = event.get("Action")
        if action == "connect":
            if self._docker is None:
                return
            try:
                container = self._docker.containers.get(cid)
            except Exception as exc:  # 이미 지워졌으면 주기 갱신/unknown 으로 넘긴다
                logger.info("network connect 컨테이너 조회 실패(%s): %s", cid[:12], exc)
                return
            eps = self._container_endpoints(container, only_network=net_name)
            with self._lock:
                for ip, ep in eps:
                    self._ip_index[ip] = ep
                    self._departed.pop(ip, None)
        elif action == "disconnect":
            wall = self._clock()
            with self._lock:
                for ip, ep in list(self._ip_index.items()):
                    if ep.container_id == cid and ep.network == logical:
                        del self._ip_index[ip]
                        self._departed[ip] = (ep, wall)

    # ------------------------------------------------------------------ #
    # Resolution
    # ------------------------------------------------------------------ #

    def resolve(self, ip, port):
        """
        observed (ip, port) -> Endpoint.

        순서가 중요하다. host_endpoints를 먼저 보는 이유는, Docker Desktop에서
        host 목적지가 gateway 주소로 관측되는데 그 주소가 Docker network 대역과
        겹칠 가능성을 배제할 수 없기 때문이다. 명시적 설정이 항상 우선한다.
        떠난 주인은 강제 갱신으로도 지금 주인을 못 찾았을 때만 쓴다.
        """
        host_ep = self._match_host_endpoint(ip, port)
        if host_ep is not None:
            return host_ep

        with self._lock:
            container_ep = self._ip_index.get(ip)
        if container_ep is not None:
            return container_ep

        # 캐시에 없으면 1회 강제 갱신 후 재시도 (새로 뜬 컨테이너 대응)
        self.refresh(force=True)
        with self._lock:
            container_ep = self._ip_index.get(ip)
            if container_ep is None:
                self._forget_expired(self._clock())
                gone = self._departed.get(ip)
                container_ep = gone[0] if gone else None
        if container_ep is not None:
            return container_ep

        return Endpoint(
            service=self._unknown_service,
            container=None,
            runtime=self._unknown_runtime,
            network=None,
        )

    def _match_host_endpoint(self, ip, port):
        for entry in self._host_endpoints:
            if entry["port"] is not None and entry["port"] != port:
                continue
            if entry["host"]:
                if entry["resolved"] != ip:
                    continue
            elif entry["ip"] is not None and entry["ip"] != ip:
                continue
            return Endpoint(
                service=entry["service"],
                container=None,          # host runtime에는 container가 없다
                runtime=RUNTIME_HOST,
                network=entry["network"],
            )
        return None
