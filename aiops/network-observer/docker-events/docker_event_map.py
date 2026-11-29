"""
Docker Engine 이벤트 -> Docker Event v1.0 레코드 (순수 함수, Docker/파일 IO 없음).

무엇을 남기나 (S3-b 관측):
  container : create / start / attach / destroy / exec_create / exec_start
  network   : connect / disconnect
  그 밖의 이벤트(die, kill, health_status, network create 등)는 버린다.

헬스체크 exec:
  Docker 는 HEALTHCHECK 도 exec 로 돌리고 exec_create/exec_start 이벤트를 남긴다(10초마다).
  컨테이너에 설정된 헬스체크 명령과 똑같은 exec 는 기본으로 버린다(drop_healthcheck_exec).
  같은 문자열을 손으로 exec 하면 구분되지 않는다 — 알려진 한계.

비밀값:
  exec 명령 문자열은 Docker 가 이벤트에 그대로 싣는다. KEY=VALUE 의 KEY 가 비밀처럼 보이거나
  --password 류 옵션이면 값을 가린다. 그리고 길이를 자른다. 완전한 보장은 아니다.

정체성:
  body.service = compose 서비스 이름, 없으면 "unmanaged"(compose 밖 컨테이너)
  body.target  = 컨테이너에 aiops.site 라벨이 있을 때만 컨테이너 이름 (앱 로그의 target 라벨과 같은 규칙)
  body.site    = 수집기가 도는 장비(LEAFY_SITE). 모든 이벤트에 붙는다.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

SCHEMA_VERSION = "1.0"
OBSERVER = "docker-event-collector"
UNMANAGED = "unmanaged"
MAX_EXEC_COMMAND = 256

# (Docker 이벤트 Type, Action 앞부분) -> event_type
COLLECTED = {
    ("container", "create"): "container_create",
    ("container", "start"): "container_start",
    ("container", "attach"): "container_attach",
    ("container", "destroy"): "container_destroy",
    ("container", "exec_create"): "exec_create",
    ("container", "exec_start"): "exec_start",
    ("network", "connect"): "network_connect",
    ("network", "disconnect"): "network_disconnect",
}
EXEC_TYPES = ("exec_create", "exec_start")

# 컨테이너 이벤트 Attributes 에서 라벨이 아닌 키
_NON_LABEL_ATTRS = {"name", "image", "execID", "exitCode", "signal"}

_SECRET_KEY = re.compile(r"(?i)(pass|secret|token|key|cred|auth)")
_ASSIGN = re.compile(r"(?<![^\s'\"])([A-Za-z_][A-Za-z0-9_]*)=(\S+)")
_PASS_OPT = re.compile(r"(?i)(--?(?:password|passwd|pass|token|secret)(?:=|\s+))(\S+)")


def split_action(action: str) -> tuple[str, str | None]:
    """'exec_create: sh -c id' -> ('exec_create', 'sh -c id'), 'start' -> ('start', None)."""
    base, sep, rest = (action or "").partition(":")
    return base.strip(), (rest.strip() or None) if sep else None


def healthcheck_command(test, shell=None) -> str | None:
    """
    Config.Healthcheck.Test -> exec 이벤트에 찍히는 명령 문자열.
    Docker 는 '<entrypoint> <args...>' 로 적는다. CMD-SHELL 은 컨테이너 Shell(기본 /bin/sh -c) 로 감싼다.
    """
    if not test or test[0] not in ("CMD", "CMD-SHELL"):
        return None
    if test[0] == "CMD":
        return " ".join(test[1:]).strip() or None
    sh = list(shell) if shell else ["/bin/sh", "-c"]
    return " ".join(sh + [" ".join(test[1:])]).strip()


def container_info(attrs: dict) -> dict:
    """`docker inspect` 결과 -> 정규화에 필요한 것만 (캐시용)."""
    cfg = attrs.get("Config") or {}
    host = attrs.get("HostConfig") or {}
    health = cfg.get("Healthcheck") or {}
    return {
        "name": (attrs.get("Name") or "").lstrip("/") or None,
        "image": cfg.get("Image"),
        "labels": cfg.get("Labels") or {},
        "network_mode": host.get("NetworkMode"),
        "healthcheck_cmd": healthcheck_command(health.get("Test"), cfg.get("Shell")),
    }


def redact_command(cmd: str | None) -> str | None:
    if not cmd:
        return None

    def _assign(m):
        return f"{m.group(1)}=***" if _SECRET_KEY.search(m.group(1)) else m.group(0)

    out = _ASSIGN.sub(_assign, cmd)
    out = _PASS_OPT.sub(lambda m: m.group(1) + "***", out)
    if len(out) > MAX_EXEC_COMMAND:
        out = out[:MAX_EXEC_COMMAND] + "…"
    return out


def to_utc_rfc3339_ms(event: dict) -> str:
    nano = event.get("timeNano")
    secs = (int(nano) / 1e9) if nano else float(event.get("time") or 0)
    dt = datetime.fromtimestamp(secs, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def container_id_of(event: dict) -> str | None:
    """이벤트가 가리키는 컨테이너 id. network 이벤트는 Attributes.container 에 있다."""
    actor = event.get("Actor") or {}
    if event.get("Type") == "network":
        return (actor.get("Attributes") or {}).get("container")
    return actor.get("ID") or event.get("id")


def event_type_of(event: dict) -> str | None:
    base, _ = split_action(event.get("Action") or event.get("status") or "")
    return COLLECTED.get((event.get("Type"), base))


def normalize(event: dict, info: dict | None, site: str | None, docker_networks: dict,
              drop_healthcheck_exec: bool = True) -> dict | None:
    """
    Docker 이벤트 1건 -> Docker Event v1.0. 수집 대상이 아니거나 헬스체크 exec 면 None.
    info 는 container_info() 결과(캐시). 없으면 이벤트 Attributes 로만 채운다(destroy 직후 등).
    """
    event_type = event_type_of(event)
    if event_type is None:
        return None
    etype = event.get("Type")
    base, arg = split_action(event.get("Action") or event.get("status") or "")
    attrs = (event.get("Actor") or {}).get("Attributes") or {}
    info = info or {}

    if etype == "container":
        labels = info.get("labels") or {k: v for k, v in attrs.items() if k not in _NON_LABEL_ATTRS}
        name = info.get("name") or attrs.get("name")
        image = info.get("image") or attrs.get("image")
        docker_network = None
    else:
        labels = info.get("labels") or {}
        name = info.get("name")
        image = info.get("image")
        docker_network = attrs.get("name")

    exec_command = None
    if event_type in EXEC_TYPES:
        exec_command = (arg or "").strip() or None
        if drop_healthcheck_exec and exec_command and exec_command == info.get("healthcheck_cmd"):
            return None

    container_site = labels.get("aiops.site")
    return {
        "schema_version": SCHEMA_VERSION,
        "timestamp": to_utc_rfc3339_ms(event),
        "event_type": event_type,
        "observer": OBSERVER,
        "site": site,
        "service": labels.get("com.docker.compose.service") or UNMANAGED,
        "target": name if container_site else None,
        "container_id": container_id_of(event),
        "container_name": name,
        "image": image,
        "compose_project": labels.get("com.docker.compose.project"),
        "container_site": container_site,
        "network_mode": info.get("network_mode") if etype == "container" else None,
        "network": docker_networks.get(docker_network) if docker_network else None,
        "docker_network": docker_network,
        "exec_id": attrs.get("execID") if event_type in EXEC_TYPES else None,
        "exec_command": redact_command(exec_command),
        "observer_meta": {"raw_type": etype, "raw_action": base},
    }
