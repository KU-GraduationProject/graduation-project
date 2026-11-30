"""
S3-a — 다른 컨테이너 직접 접속 (lateral), scenarios-v2 2차 B군.

위협 정의: 침해된 공개 컨테이너(frontend)가 backend 를 거치지 않고 내부 데이터 서비스
  — DB 와 MinIO 관리 콘솔 — 에 **직접** 연결한다. 정상 경로는 frontend → backend → DB/MinIO 이고,
  frontend 가 DB 나 MinIO 관리 포트에 붙을 일은 없다(frontend → minio:9000 의 /files/ 프록시는 정상이라 넣지 않는다).

주입: frontend 의 netns 를 공유하는 사이드카(--network container:<frontend>)에서 **TCP connect/close 만** 한다.
  페이로드 0바이트 — 인증 시도도, 자격증명 사용도 없다. 연결이 되면 곧바로 닫는다.
  대상은 env 로 받는다(IP 하드코딩 없음). split 구성에서 DB 는 Windows 호스트 PostgreSQL 이므로
  기본값이 `host.docker.internal:5432` 다(컨테이너 DB 면 S3A_TARGETS=db:5432,minio:9001).
관측: leafy-net 브리지 전체 캡처(network-observer, observer_instance=leafy-net-bridge) 의 연결 이벤트.
  사이드카는 frontend 의 IP 를 쓰므로 src_service=frontend 로 보인다(실제 출발 netns 와 같다).
정리: 사이드카 종료(--rm, 스크립트가 끝나면 스스로 지워짐) + watchdog 강제 제거. 상태 변화 없음.

자기신고 없음: Loki/Pipeline 에 쓰지 않는다. 사이드카 이름은 중립(run 별 랜덤), 스크립트에 정답 암시 문자열 없음.
순수 로직(계획·스크립트 생성)은 단위 테스트, 실행은 Docker 필요 — UNVERIFIED (측정 PC).
"""

from __future__ import annotations

import json
import os

from v2 import netns, supervisor
from v2.s2d_internal_recon import assert_internal

SOURCE_CONTAINER = os.getenv("S3A_SOURCE_CONTAINER", "leafy-frontend")
# host:port 쉼표 목록. 기본 = 호스트 PostgreSQL(split) + MinIO 관리 콘솔.
DEFAULT_TARGETS = os.getenv("S3A_TARGETS", "host.docker.internal:5432,minio:9001")

# strength → (반복 횟수, 반복 간격 초). 사람이 손으로 붙어 보는 속도 ~ 스크립트 반복.
STRENGTH_PROFILE = {"weak": (1, 20.0), "medium": (3, 15.0), "strong": (6, 5.0)}
DEFAULT_STRENGTH = "medium"
DEFAULT_MAX_SECONDS = 600
BACKGROUND_DEFAULT = True


def parse_targets(raw) -> list[tuple[str, int]]:
    """'host:port,host:port' 또는 [(host, port)] → 검증된 목록. 내부 서비스 이름만(외부·IP 금지)."""
    items = raw.split(",") if isinstance(raw, str) else list(raw)
    out = []
    for item in items:
        if isinstance(item, str):
            host, sep, port = item.strip().rpartition(":")
            if not sep:
                raise ValueError(f"host:port 형식이 아님: {item!r}")
        else:
            host, port = item
        port = int(port)
        if not 1 <= port <= 65535:
            raise ValueError(f"port 범위 밖: {port}")
        out.append((host, port))
    if not out:
        raise ValueError("대상이 비어 있음")
    assert_internal([h for h, _ in out])
    return out


def plan_connect(strength: str = DEFAULT_STRENGTH, targets=None) -> dict:
    if strength not in STRENGTH_PROFILE:
        raise ValueError(f"unknown strength: {strength}")
    rounds, gap = STRENGTH_PROFILE[strength]
    tg = parse_targets(targets if targets is not None else DEFAULT_TARGETS)
    return {"strength": strength, "targets": [f"{h}:{p}" for h, p in tg], "rounds": rounds,
            "gap_seconds": gap, "connections": rounds * len(tg),
            # 연결마다 최대 1초 쉼 + 반복 사이 간격(최대 1.2배) + 여유 5초
            "est_seconds": round(rounds * len(tg) * 1.0 + max(rounds - 1, 0) * gap * 1.2 + 5, 1)}


def connect_script(plan: dict, seed: int = 0) -> str:
    """사이드카에서 돌 스크립트: connect → 즉시 close. 아무것도 보내지 않는다."""
    tg = [[h, int(p)] for h, p in (t.rsplit(":", 1) for t in plan["targets"])]
    cfg = json.dumps({"t": tg, "r": plan["rounds"], "g": plan["gap_seconds"], "seed": seed})
    return (
        "import json,random,socket,time\n"
        f"c=json.loads({cfg!r})\n"
        "rnd=random.Random(c['seed'])\n"
        "for i in range(c['r']):\n"
        "    order=list(c['t']);rnd.shuffle(order)\n"
        "    for h,p in order:\n"
        "        s=socket.socket();s.settimeout(2.0)\n"
        "        try:\n"
        "            s.connect((h,p))\n"
        "        except Exception:\n"
        "            pass\n"
        "        finally:\n"
        "            s.close()\n"
        "        time.sleep(rnd.uniform(0.2,1.0))\n"
        "    if i+1<c['r']:\n"
        "        time.sleep(c['g']*rnd.uniform(0.8,1.2))\n"
    )


def inject(strength: str = DEFAULT_STRENGTH, targets=None, seed: int = 0,
           max_seconds: int = DEFAULT_MAX_SECONDS, work_dir: str | None = None,
           background: bool | None = None, traffic_gen_path: str | None = None,
           traffic_target: str | None = None, source: str = SOURCE_CONTAINER):
    plan = plan_connect(strength, targets)
    name = netns.sidecar_name()
    wd = supervisor.spawn_watchdog(netns.kill_sh(name), max(max_seconds, int(plan["est_seconds"]) + 60),
                                   tag="s3a", work_dir=work_dir)
    bg = None
    if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
        bg = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
    netns.start(connect_script(plan, seed), name, backend=source)
    print(f"[S3-a] strength={strength} source={source} targets={len(plan['targets'])} "
          f"connections={plan['connections']} est={plan['est_seconds']}s sidecar={name}", flush=True)
    return {"plan": plan, "sidecar": name, "source": source, "watchdog": wd, "background": bg}


def cleanup(meta: dict | None) -> None:
    meta = meta or {}
    try:
        if meta.get("sidecar"):
            netns.stop(meta["sidecar"])
    finally:
        supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))


def dry_run() -> dict:
    return {"plan": plan_connect(), "source": SOURCE_CONTAINER, "image": netns.NET_IMAGE,
            "env": ["S3A_SOURCE_CONTAINER", "S3A_TARGETS", "V2_NET_IMAGE", "V2_WORK_DIR"],
            "note": "TCP connect/close 만(0바이트, 인증·자격증명 없음). 관측=브리지 캡처"}


def main(**kw):
    import time
    meta = None
    try:
        meta = inject(**kw)
        time.sleep(meta["plan"]["est_seconds"] + 5)
    finally:
        cleanup(meta)


if __name__ == "__main__":
    main()
