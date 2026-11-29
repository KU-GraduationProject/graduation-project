"""
Docker 이벤트 수집기 (S3-b 관측) — Docker Engine 이벤트 스트림 -> Docker Event v1.0 JSONL.

Docker 소켓은 읽기만 한다: GET /events, GET /containers/{id}/json 두 가지만 부른다.
(docker.sock 을 :ro 로 마운트해도 API 가 읽기 전용이 되지는 않는다. 이 코드가 쓰기 API 를
 부르지 않는 것이 보장의 전부다. 더 강하게 막으려면 GET 만 허용하는 소켓 프록시를 앞에 둔다.)

출력 JSONL 은 같은 compose 의 Fluent Bit(network-events-shipper)가 tail 해 AIOps 장비
Fluentd 24224 로 tag docker.event 로 보낸다. 중앙 Fluentd 가 Loki 라벨
log_type=docker_event, site, event_type, service, target 을 붙인다 (leafy/fluentd/fluent.conf).

환경변수
  LEAFY_SITE                      (필수) 이 장비 이름. 앱 로그 site 라벨과 같은 값 (예: gc-pc)
  DOCKER_EVENTS_NETWORKS          Docker network 이름=논리 이름, 쉼표 구분
                                  (기본 graduation-project_leafy-net=leafy-net,graduation-project_mgmt-net=mgmt-net)
  DOCKER_EVENTS_OUT               출력 JSONL (기본 /var/log/docker-events/docker-events.jsonl)
  DOCKER_EVENTS_DROP_HEALTHCHECK  1(기본)=컨테이너 헬스체크와 같은 exec 는 버린다, 0=남긴다
"""

from __future__ import annotations

import json
import logging
import os
import signal
import sys
import threading
import time
from collections import OrderedDict

from docker_event_map import container_id_of, container_info, event_type_of, normalize

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"),
                    format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("docker-event-collector")

DEFAULT_NETWORKS = "graduation-project_leafy-net=leafy-net,graduation-project_mgmt-net=mgmt-net"
_running = True


def parse_networks(raw: str) -> dict:
    out = {}
    for part in (raw or "").split(","):
        name, sep, logical = part.strip().partition("=")
        if sep and name and logical:
            out[name.strip()] = logical.strip()
    return out


class InfoCache:
    """컨테이너 id -> container_info. destroy 뒤에도 이름을 붙이려고 inspect 결과를 잠시 기억한다."""

    def __init__(self, docker_client, max_items: int = 2048):
        self._docker = docker_client
        self._items: OrderedDict[str, dict] = OrderedDict()
        self._max = max_items

    def get(self, cid: str | None) -> dict | None:
        if not cid:
            return None
        if cid in self._items:
            self._items.move_to_end(cid)
            return self._items[cid]
        try:
            attrs = self._docker.api.inspect_container(cid)   # GET /containers/{id}/json
        except Exception:  # 이미 지워졌으면 이벤트 Attributes 로만 채운다
            return None
        info = container_info(attrs)
        self._items[cid] = info
        if len(self._items) > self._max:
            self._items.popitem(last=False)
        return info

    def forget(self, cid: str | None) -> None:
        self._items.pop(cid, None)


class JsonlWriter:
    def __init__(self, path: str | None, to_stdout: bool = True):
        self._lock = threading.Lock()
        self._out = None
        if path:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self._out = open(path, "a", encoding="utf-8")
        self._stdout = to_stdout
        self.emitted = 0
        self.dropped = 0

    def emit(self, record: dict) -> None:
        line = json.dumps(record, ensure_ascii=False)
        with self._lock:
            if self._out is not None:
                self._out.write(line + "\n")
                self._out.flush()
            if self._stdout:
                print(line, flush=True)
            self.emitted += 1

    def close(self) -> None:
        if self._out is not None:
            self._out.close()


def handle(event: dict, cache: InfoCache, writer: JsonlWriter, site: str, networks: dict,
           drop_healthcheck: bool) -> None:
    event_type = event_type_of(event)
    if event_type is None:
        return
    cid = container_id_of(event)
    record = normalize(event, cache.get(cid), site, networks, drop_healthcheck)
    if record is None:
        writer.dropped += 1
    else:
        writer.emit(record)
    if event_type == "container_destroy":
        cache.forget(cid)


def run(client, writer: JsonlWriter, site: str, networks: dict, drop_healthcheck: bool) -> None:
    cache = InfoCache(client)
    since = None   # 처음에는 지금부터. 끊겼다 다시 붙을 때는 마지막으로 본 시각부터 다시 받는다.
    while _running:
        try:
            stream = client.events(decode=True, since=since,
                                   filters={"type": ["container", "network"]})
            for event in stream:
                if not _running:
                    return
                since = int(event.get("time") or time.time())
                handle(event, cache, writer, site, networks, drop_healthcheck)
        except Exception as exc:
            logger.warning("Docker 이벤트 스트림 끊김(5초 뒤 %s 부터 재연결): %s", since, exc)
            time.sleep(5)


def _stop(signum, _frame):
    global _running
    logger.info("종료 신호 수신(%s)", signum)
    _running = False
    raise SystemExit(0)


def main() -> int:
    import docker

    site = os.getenv("LEAFY_SITE", "").strip()
    if not site:
        logger.error("LEAFY_SITE 가 비어 있다 — site 없는 이벤트는 출처를 알 수 없어 기동하지 않는다")
        return 2
    networks = parse_networks(os.getenv("DOCKER_EVENTS_NETWORKS", DEFAULT_NETWORKS))
    drop_hc = os.getenv("DOCKER_EVENTS_DROP_HEALTHCHECK", "1") != "0"
    out = os.getenv("DOCKER_EVENTS_OUT", "/var/log/docker-events/docker-events.jsonl")

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    client = docker.from_env()
    client.ping()
    writer = JsonlWriter(out)
    logger.info("수집 시작 site=%s networks=%s drop_healthcheck=%s out=%s", site, networks, drop_hc, out)
    try:
        run(client, writer, site, networks, drop_hc)
    finally:
        writer.close()
        logger.info("종료. %d건 기록, %d건 버림(헬스체크 exec)", writer.emitted, writer.dropped)
    return 0


if __name__ == "__main__":
    sys.exit(main())
