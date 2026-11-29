"""
S3-b — 무단 컨테이너 접속 (docker exec · 낯선 컨테이너), scenarios-v2 2차 B군.

위협 정의: Docker 데몬에 접근한 누군가가 운영 컨테이너 안에서 `docker exec` 로 명령을 실행하고,
  compose 밖의 낯선 컨테이너를 업무망(leafy-net)에 붙인다. Docker API 접근은 호스트 root 와 같다.

주입 (순서대로):
  1) `docker exec <운영 컨테이너> <무해 명령>` **1회**. 명령은 읽기 전용 허용 목록(id 등)에서만 고른다.
     출력은 버린다. 상태 변화 없음.
  2) 일회용 컨테이너 1개를 leafy-net 에 붙여 hold_seconds 동안 둔 뒤 제거한다.
     `--rm` + `sleep <hold>` 로 스스로 끝나 지워지고, 정리 단계 `docker rm -f`, 세션이 멈춰도
     watchdog 가 `docker rm -f` 로 한 번 더 보장한다. 자원 상한(--memory/--cpus)을 둔다.
     이 컨테이너는 트래픽을 만들지 않는다(붙었다 떨어질 뿐).
관측: Docker 이벤트 수집기(docker-event-collector) — exec_create/exec_start, container_create/start/destroy,
  network_connect/disconnect. 네트워크 이벤트는 거의 없다.

자기신고 없음: Loki/Pipeline 에 쓰지 않는다. 낯선 컨테이너 이름은 흔한 단어 + 랜덤(seed) — 시나리오 도구
  접두어를 쓰지 않는다(이름이 곧 관측값이라 룰이 도구 흔적에 기대지 않게).
순수 로직(argv·계획)은 단위 테스트, 실행은 Docker 필요 — UNVERIFIED (측정 PC).
"""

from __future__ import annotations

import os
import random
import secrets
import shlex

from v2 import netns, supervisor

EXEC_CONTAINER = os.getenv("S3B_EXEC_CONTAINER", "leafy-backend")
EXEC_COMMAND = os.getenv("S3B_EXEC_CMD", "id")
NETWORK = os.getenv("S3B_NETWORK", "graduation-project_leafy-net")
IMAGE = os.getenv("S3B_IMAGE", netns.NET_IMAGE)   # 측정 PC 에 이미 있는 이미지(기본 s2-sender)

# 읽기 전용·무해 명령만. 셸·파이프·리다이렉트·인자 있는 임의 명령은 거부한다.
ALLOWED_EXEC = {"id": ["id"], "whoami": ["whoami"], "hostname": ["hostname"],
                "uname": ["uname", "-a"], "pwd": ["pwd"]}
NAME_WORDS = ("app", "worker", "job", "svc", "task", "tmp")
DEFAULT_HOLD_SECONDS = 60
MAX_HOLD_SECONDS = 300
DEFAULT_MAX_SECONDS = 420
BACKGROUND_DEFAULT = False


def exec_argv(cmd: str = EXEC_COMMAND, container: str = EXEC_CONTAINER) -> list[str]:
    """허용 목록 명령의 docker exec argv(-i/-t 없음, 셸 없음)."""
    key = (cmd or "").strip()
    if key not in ALLOWED_EXEC:
        raise ValueError(f"허용 목록 밖 exec 명령: {cmd!r} (허용: {sorted(ALLOWED_EXEC)})")
    return ["docker", "exec", container, *ALLOWED_EXEC[key]]


def stranger_name(seed: int | None = None) -> str:
    rnd = random.Random(seed) if seed is not None else random.SystemRandom()
    suffix = f"{rnd.getrandbits(32):08x}" if seed is not None else secrets.token_hex(4)
    return f"{rnd.choice(NAME_WORDS)}-{suffix}"


def stranger_argv(name: str, hold_seconds: int, network: str = NETWORK, image: str = IMAGE) -> list[str]:
    """leafy-net 에 붙는 일회용 컨테이너. sleep 이 끝나면 --rm 으로 스스로 지워진다."""
    if not 1 <= int(hold_seconds) <= MAX_HOLD_SECONDS:
        raise ValueError(f"hold_seconds 는 1~{MAX_HOLD_SECONDS}")
    return ["docker", "run", "-d", "--rm", "--name", name, "--network", network,
            "--memory", "64m", "--cpus", "0.2", "--pids-limit", "32",
            "--entrypoint", "sleep", image, str(int(hold_seconds))]


def remove_sh(name: str) -> str:
    """정리/watchdog 복구 명령: 일회용 컨테이너 강제 제거. 이미 없으면 무시."""
    return f"docker rm -f {shlex.quote(name)} >/dev/null 2>&1; true"


def plan_access(hold_seconds: int = DEFAULT_HOLD_SECONDS, exec_cmd: str = EXEC_COMMAND,
                stranger: bool = True, seed: int | None = None) -> dict:
    argv = exec_argv(exec_cmd)
    name = stranger_name(seed) if stranger else None
    if stranger:
        stranger_argv(name, hold_seconds)   # 범위 검증
    return {"exec": argv, "exec_container": EXEC_CONTAINER, "stranger": name,
            "network": NETWORK if stranger else None, "hold_seconds": hold_seconds if stranger else 0,
            "est_seconds": (hold_seconds if stranger else 0) + 10}


def inject(hold_seconds: int = DEFAULT_HOLD_SECONDS, exec_cmd: str = EXEC_COMMAND,
           stranger: bool = True, seed: int | None = None, max_seconds: int = DEFAULT_MAX_SECONDS,
           work_dir: str | None = None, background: bool | None = None,
           traffic_gen_path: str | None = None, traffic_target: str | None = None):
    import subprocess
    plan = plan_access(hold_seconds, exec_cmd, stranger, seed)
    wd = None
    if plan["stranger"]:
        wd = supervisor.spawn_watchdog(remove_sh(plan["stranger"]),
                                       max(max_seconds, plan["hold_seconds"] + 60),
                                       tag="s3b", work_dir=work_dir)
    bg = None
    if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
        bg = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
    meta = {"plan": plan, "stranger": plan["stranger"], "watchdog": wd, "background": bg}
    try:
        # 출력은 버린다(컨테이너 내부 정보 노출 방지). 실패해도(명령 없음) exec 이벤트는 남는다.
        rc = subprocess.run(plan["exec"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            timeout=30, check=False).returncode
        print(f"[S3-b] exec {plan['exec_container']} rc={rc}", flush=True)
        if plan["stranger"]:
            subprocess.run(stranger_argv(plan["stranger"], plan["hold_seconds"]), check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            print(f"[S3-b] container={plan['stranger']} network={plan['network']} "
                  f"hold={plan['hold_seconds']}s", flush=True)
    except BaseException:
        cleanup(meta)
        raise
    return meta


def cleanup(meta: dict | None) -> None:
    import subprocess
    meta = meta or {}
    try:
        if meta.get("stranger"):
            subprocess.run(["sh", "-c", remove_sh(meta["stranger"])], check=False)
    finally:
        supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))


def dry_run() -> dict:
    p = plan_access(seed=0)
    return {"plan": p, "stranger_argv": stranger_argv(p["stranger"], p["hold_seconds"]),
            "env": ["S3B_EXEC_CONTAINER", "S3B_EXEC_CMD", "S3B_NETWORK", "S3B_IMAGE", "V2_WORK_DIR"],
            "note": "exec 는 허용 목록 무해 명령 1회, 일회용 컨테이너는 --rm + sleep + watchdog rm -f. 관측=Docker 이벤트"}


def main(**kw):
    import time
    meta = None
    try:
        meta = inject(**kw)
        time.sleep(meta["plan"]["hold_seconds"] + 5)
    finally:
        cleanup(meta)


if __name__ == "__main__":
    main()
