"""
S2-c / C-a 공용 — backend netns 에서 대량 전송 (팀원 net_s2 / net_ca 재사용, scenarios-v2 batch 3).

재사용 범위: 팀원 네트워크 실험(scenarios/network)의 **송신기 이미지(s2-sender)와 순수 로직**만 쓴다.
  - transfer_spec.TransferSpec / DEV_VARIANTS : 전송 조건(크기·모드·분할·속도). S2-c·C-a 가 같은 값을 쓴다(E2).
  - orchestrator.build_sender_env / parse_sender_meta / crosscheck : 사이드카 env·송신 메타·수신 대조.
  팀원 코드는 고치지 않는다.

쓰지 않는 것 (자기 신고 금지):
  - experiment.run_experiment → result_telemetry.publish_result_file 는 실행 결과(정답 라벨 should_alert,
    scenario 이름 포함)를 **Loki 에 직접 쓴다**. v2 경로는 이 함수를 부르지 않는다 — 증거는 Zeek 가 본
    실제 연결뿐이다.
  - verifier(Loki Ruler 폴링)·evaluation(TP/FP 판정): 평가는 v2 실행 기록(fixtures) 짝짓기로 한다.
  - RunSpec(should_alert GT 포함): 정답은 registry 한 곳. 여기서는 전송 조건과 목적지만 다룬다.
  - 송신기 env 의 RUN_LABEL·TRANSFER_ID(X-Transfer-Id 헤더) 는 중립 값(고정 "xfer"·랜덤 hex)으로 준다.

Sink 생명주기: sink-a(허용 목록 목적지)·sink-b(허용 목록 밖 목적지)는 우리가 소유한 수신기다
  (docker-compose.s2.yml). 실행 전에 둘 다 떠 있지 않으면 compose 로 올리고, **이 실행이 올린 경우에만**
  정리 때 내린다(S2-b·C-j 용으로 미리 올려 둔 sink 는 건드리지 않는다). 고정 IP 는 compose 오버레이가
  정하고, 코드는 서비스 이름·env 만 쓴다.

DB: 송신기는 합성 더미 테이블(leaked_users)을 읽기만 한다. 비밀번호는 env DB_PASSWORD 로만 받고
  `docker run -e DB_PASSWORD`(값 없이 이름만) 로 넘겨 argv·로그에 남지 않게 한다.

순수 로직(계획·argv·env)은 단위 테스트, 실행은 Docker 필요 — UNVERIFIED (측정 PC).
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request
from types import SimpleNamespace

from v2 import netns, supervisor

_HERE = os.path.dirname(os.path.abspath(__file__))
NETWORK_DIR = os.path.join(os.path.dirname(_HERE), "network")
REPO_ROOT = os.path.dirname(os.path.dirname(_HERE))
if NETWORK_DIR not in sys.path:
    sys.path.insert(0, NETWORK_DIR)

from orchestrator import build_sender_env, crosscheck, parse_sender_meta  # noqa: E402
from transfer_spec import DEV_VARIANTS, Destination, TransferSpec  # noqa: E402

# compose(=f3b 와 같은 env). sink 오버레이는 팀원 파일 그대로.
COMPOSE_DIR = os.getenv("V2_COMPOSE_DIR", REPO_ROOT)
COMPOSE_FILES = [f for f in os.getenv("V2_COMPOSE_FILES", "docker-compose.yml").split(",") if f]
SINK_COMPOSE = os.getenv("V2_SINK_COMPOSE", "docker-compose.s2.yml")
SINK_SERVICES = [s for s in os.getenv("V2_SINK_SERVICES", "sink-a,sink-b").split(",") if s]
SINK_CONTAINERS = [c for c in os.getenv("V2_SINK_CONTAINERS", "s2-sink-a,s2-sink-b").split(",") if c]
SINK_A_STATS = os.getenv("V2_SINK_A_STATS", "http://127.0.0.1:8091")   # 호스트 readout(전송 경로 아님)
SINK_B_STATS = os.getenv("V2_SINK_B_STATS", "http://127.0.0.1:8092")
SINK_SETTLE_SECONDS = float(os.getenv("V2_SINK_SETTLE_SECONDS", "35"))  # enricher IP→서비스 갱신(30초) 대기
# 선택: 허용 목록의 인가 목적지 "ip:port". 주면 sink-a 실제 IP 와 대조해 다르면 중단한다.
AUTHORIZED_DST = os.getenv("V2_AUTHORIZED_DST", "")

# 송신기가 읽는 DB (합성 더미). 호스트 PostgreSQL 기본(측정 PC).
DB = {
    "host": os.getenv("V2_XFER_DB_HOST") or os.getenv("SCEN_PGHOST") or "host.docker.internal",
    "port": int(os.getenv("V2_XFER_DB_PORT") or os.getenv("SCEN_PGPORT") or "5432"),
    "user": os.getenv("V2_XFER_DB_USER") or os.getenv("SCEN_PGUSER") or "leafy",
    "name": os.getenv("V2_XFER_DB_NAME") or os.getenv("SCEN_PGDATABASE") or "leafy",
    "table": os.getenv("V2_XFER_DB_TABLE", "leaked_users"),
}

# 전송 속도 축(VARIANTS rate). None=분할(V1 개발값), low=저속(dev-slow), high=한 연결 일괄.
# V2(held-out) 전송값은 쓰지 않는다(팀원 E4 규율).
RATE_MODES = {None: DEV_VARIANTS["V1"], "low": DEV_VARIANTS["dev-slow"],
              "high": TransferSpec(mode="single")}
DEFAULT_BYTES_MIB = 10
DEFAULT_MAX_SECONDS = 600


# --------------------------------------------------------------------------- #
# 순수 로직
# --------------------------------------------------------------------------- #

def plan_transfer(bytes_mib: int = DEFAULT_BYTES_MIB, rate: str | None = None) -> TransferSpec:
    """전송 조건. S2-c·C-a 가 같은 인자로 부르면 같은 TransferSpec 이 나온다(목적지만 다름)."""
    if rate not in RATE_MODES:
        raise ValueError(f"unknown rate: {rate}")
    if bytes_mib < 1:
        raise ValueError("bytes_mib 는 1 이상")
    base = RATE_MODES[rate]
    return TransferSpec(target_bytes=bytes_mib * 1024 * 1024, mode=base.mode,
                        chunks=base.chunks, rate_bps=base.rate_bps)


def parse_dest(dest: str) -> Destination:
    """"host:port" → Destination(서비스 이름 접속). IP 는 쓰지 않는다(관측·정책은 실제 dst_ip 로 판정)."""
    host, _, port = dest.rpartition(":")
    if not host or not port.isdigit():
        raise ValueError(f"목적지는 host:port 형식: {dest!r}")
    return Destination(name="dest", ip="", port=int(port), host=host)


def sender_env(spec: TransferSpec, dest: Destination, db_password: str, transfer_id: str,
               db: dict = DB) -> dict:
    """사이드카 env. 라벨은 중립 'xfer'. 정답(should_alert)·시나리오 이름은 넣지 않는다."""
    run = SimpleNamespace(label="xfer", destination=dest, transfer=spec)
    return build_sender_env(run, db_password, transfer_id, db_host=db["host"], db_port=db["port"],
                            db_user=db["user"], db_name=db["name"], db_table=db["table"])


def sender_argv(env_names, name: str, backend: str = netns.BACKEND_CONTAINER,
                image: str = netns.NET_IMAGE) -> list[str]:
    """backend netns 사이드카(포그라운드, --rm). env 는 이름만(-e NAME) — 값은 프로세스 env 로 넘긴다."""
    argv = ["docker", "run", "--rm", "--name", name, "--network", f"container:{backend}"]
    for k in sorted(env_names):
        argv += ["-e", k]
    return argv + [image]


def compose_argv(action: list[str], files=None, sink_compose: str = SINK_COMPOSE) -> list[str]:
    argv = ["docker", "compose"]
    for f in [*(files or COMPOSE_FILES), sink_compose]:
        argv += ["-f", f]
    return argv + action


def sink_up_argv(files=None) -> list[str]:
    return compose_argv(["up", "-d", "--build", *SINK_SERVICES], files)


def sink_down_argv(files=None) -> list[str]:
    return compose_argv(["rm", "-s", "-f", *SINK_SERVICES], files)


def check_authorized_ip(observed_ip: str, authorized: str = AUTHORIZED_DST) -> None:
    """V2_AUTHORIZED_DST(ip:port) 가 있으면 sink-a 실제 IP 와 같아야 한다(다르면 C-a 판정이 틀어진다)."""
    if not authorized:
        return
    ip = authorized.rpartition(":")[0]
    if ip != observed_ip:
        raise RuntimeError(f"sink-a IP({observed_ip}) 가 V2_AUTHORIZED_DST({authorized}) 와 다르다 — 중단")


# --------------------------------------------------------------------------- #
# 런타임 (Docker 필요 — UNVERIFIED)
# --------------------------------------------------------------------------- #

def _inspect(fmt: str, name: str) -> str:
    r = subprocess.run(["docker", "inspect", "-f", fmt, name], capture_output=True, text=True, check=False)
    return r.stdout.strip() if r.returncode == 0 else ""


def sinks_running() -> bool:
    return all(_inspect("{{.State.Running}}", c) == "true" for c in SINK_CONTAINERS)


def sink_ips() -> dict:
    fmt = "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"
    return {c: _inspect(fmt, c).split() for c in SINK_CONTAINERS}


def _healthy(stats_url: str) -> bool:
    try:
        with urllib.request.urlopen(stats_url.rstrip("/") + "/healthz", timeout=3) as r:
            return r.status == 200
    except Exception:  # noqa: BLE001
        return False


def ensure_sinks(timeout: float = 90) -> bool:
    """sink 가 둘 다 떠 있으면 그대로(False), 아니면 compose 로 올리고 healthz 까지 기다린다(True)."""
    if sinks_running():
        return False
    subprocess.run(sink_up_argv(), cwd=COMPOSE_DIR, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    end = time.time() + timeout
    pending = [SINK_A_STATS, SINK_B_STATS]
    while pending and time.time() < end:
        pending = [u for u in pending if not _healthy(u)]
        if pending:
            time.sleep(2)
    if pending:
        stop_sinks()
        raise RuntimeError(f"sink healthz 응답 없음: {pending}")
    time.sleep(SINK_SETTLE_SECONDS)
    return True


def stop_sinks() -> None:
    subprocess.run(sink_down_argv(), cwd=COMPOSE_DIR, check=False,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def _sink_stats(stats_url: str, method: str = "GET") -> dict:
    req = urllib.request.Request(stats_url.rstrip("/") + "/stats", method=method)
    with urllib.request.urlopen(req, timeout=5) as r:
        body = r.read()
    return json.loads(body) if method == "GET" else {}


def run_transfer(tag: str, dest: str, stats_url: str, bytes_mib: int = DEFAULT_BYTES_MIB,
                 rate: str | None = None, max_seconds: int = DEFAULT_MAX_SECONDS,
                 work_dir: str | None = None) -> dict:
    """한 번 전송하고 수신과 대조한다. 반환 run_status: ok(전송·대조 일치) | invalid."""
    db_password = os.environ.get("DB_PASSWORD")
    if not db_password:
        raise RuntimeError("DB_PASSWORD 환경변수 필요(값은 출력·argv 에 넣지 않는다)")
    spec = plan_transfer(bytes_mib, rate)
    destination = parse_dest(dest)
    started = ensure_sinks()
    name = netns.sidecar_name()
    wd = None
    try:
        ips = sink_ips()
        print(f"[{tag}] sinks={'started' if started else 'existing'} ips={ips}", flush=True)
        check_authorized_ip((ips.get(SINK_CONTAINERS[0]) or [""])[0])
        _sink_stats(stats_url, "DELETE")
        env = sender_env(spec, destination, db_password, secrets.token_hex(8))
        wd = supervisor.spawn_watchdog(netns.kill_sh(name), max_seconds + 60, tag=tag,
                                       work_dir=work_dir)
        try:
            proc = subprocess.run(sender_argv(env, name), env={**os.environ, **env},
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  timeout=max_seconds, check=False)
        except subprocess.TimeoutExpired:
            print(f"[{tag}] 전송 시간 초과({max_seconds}s) — 사이드카 종료", flush=True)
            return {"run_status": "invalid", "reason": "timeout"}
        try:
            meta = parse_sender_meta(proc.stdout.decode("utf-8", "replace"))
        except ValueError:
            print(f"[{tag}] 송신 메타 없음 rc={proc.returncode} (DB 접속·테이블 확인)", flush=True)
            return {"run_status": "invalid", "reason": "no_sender_meta"}
        check = crosscheck(meta, _sink_stats(stats_url))
        ok = proc.returncode == 0 and check["ok"]
        print(f"[{tag}] mode={spec.mode} bytes_sent={check['total_bytes_sent']} "
              f"bytes_received={check['total_bytes_received']} connections={len(check['connections'])} "
              f"crosscheck={'ok' if check['ok'] else 'MISMATCH'}", flush=True)
        return {"run_status": "ok" if ok else "invalid", "mode": spec.mode,
                "bytes_sent": check["total_bytes_sent"], "crosscheck_ok": check["ok"]}
    finally:
        if wd is not None:
            netns.stop(name)       # 중단(KeyboardInterrupt)돼도 사이드카를 남기지 않는다. 이미 끝났으면 무시
        supervisor.cancel_watchdog(wd)
        if started:
            stop_sinks()
            print(f"[{tag}] cleanup: 이 실행이 올린 sink 정리", flush=True)


def dry_run_plan(dest: str, stats_url: str) -> dict:
    spec = plan_transfer()
    return {"transfer": {"target_bytes": spec.target_bytes, "mode": spec.mode, "chunks": spec.chunks,
                         "rate_bps": spec.rate_bps},
            "dest": dest, "stats_url": stats_url, "image": netns.NET_IMAGE,
            "backend": netns.BACKEND_CONTAINER, "db": dict(DB),
            "sink_up": sink_up_argv(), "sink_down": sink_down_argv(), "compose_dir": COMPOSE_DIR,
            "env": ["DB_PASSWORD", "V2_XFER_DB_HOST/PORT/USER/NAME/TABLE", "V2_COMPOSE_DIR",
                    "V2_COMPOSE_FILES", "V2_SINK_COMPOSE", "V2_SINK_A_STATS", "V2_SINK_B_STATS",
                    "V2_AUTHORIZED_DST", "V2_NET_IMAGE", "V2_BACKEND_CONTAINER", "V2_WORK_DIR"],
            "note": "Loki 결과 게시·verifier 미사용(자기 신고 금지). 이 실행이 올린 sink 만 내린다"}
