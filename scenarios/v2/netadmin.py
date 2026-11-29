"""
scenarios-v2 backend netns 한정 네트워크 조작 보조 (F2-b 지연·F2-d 외부 API 차단 공용).

`--network container:<backend> --cap-add NET_ADMIN` 일회용 사이드카로 **backend netns 안에서만**
라우팅(ip route)·큐(tc)를 바꾼다. 다른 컨테이너·Docker VM·Windows 호스트의 방화벽/라우팅은 건드리지 않는다.
backend 가 재시작·재생성되면 netns 가 새로 만들어져 바꾼 것은 저절로 사라진다(최후의 안전장치).

이미지: iproute2·tc·dig 가 든 도구 이미지(env V2_NETADMIN_IMAGE, 기본 nicolaka/netshoot 고정 태그).
  측정 PC 에 미리 받아 둔다(실행 중 pull 하지 않게 --pull never).
출력은 상태 확인용 짧은 문자열만 쓴다(비밀·응답 본문 없음).

순수 로직(argv·sh 문자열)은 단위 테스트, 실행은 Docker 필요 — UNVERIFIED (측정 PC).
"""

from __future__ import annotations

import os
import shlex

from v2.netns import BACKEND_CONTAINER

NETADMIN_IMAGE = os.getenv("V2_NETADMIN_IMAGE", "nicolaka/netshoot:v0.13")


def oneshot_argv(script: str, backend: str = BACKEND_CONTAINER, image: str = NETADMIN_IMAGE,
                 name: str | None = None) -> list[str]:
    """backend netns 를 공유하는 NET_ADMIN 사이드카(끝나면 --rm 으로 사라짐).
    name 을 주면 detached(-d)로 띄워 이름으로 정리한다(긴 루프용)."""
    if not script.strip():
        raise ValueError("script 가 비어 있음")
    detach = ["-d", "--name", name] if name else []
    return ["docker", "run", *detach, "--rm", "--pull", "never", "--network", f"container:{backend}",
            "--cap-add", "NET_ADMIN", "--entrypoint", "sh", image, "-c", script]


def oneshot_sh(script: str, backend: str = BACKEND_CONTAINER, image: str = NETADMIN_IMAGE) -> str:
    """watchdog(호스트 sh)용 같은 명령."""
    return " ".join(shlex.quote(a) for a in oneshot_argv(script, backend, image))


def run_oneshot(script: str, backend: str = BACKEND_CONTAINER, image: str = NETADMIN_IMAGE,
                timeout: int = 60):
    """실행 후 (returncode, stdout) — 런타임, UNVERIFIED."""
    import subprocess
    p = subprocess.run(oneshot_argv(script, backend, image), capture_output=True, text=True,
                       timeout=timeout, check=False)
    return p.returncode, (p.stdout or "").strip()
