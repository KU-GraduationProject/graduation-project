"""
F1-d — 저장 공간 고갈 (scenarios-v2, 2차 B군).

장애 정의: 서비스가 쓰는 저장 공간이 가득 차 **쓰기가 실패**한다. 프로세스는 살아 있고 CPU·메모리도 정상인데,
  파일을 써야 하는 기능(사진 업로드)만 "No space left on device" 로 실패한다.

어디에 쓰다가 실패하나: backend(Spring Boot/Tomcat)는 multipart 업로드를 처리할 때 요청 본문을 먼저
  `java.io.tmpdir`(= /tmp, Tomcat 작업 디렉터리)에 파일로 쓴다(file-size-threshold 기본 0).
  측정 PC 배포에서 backend 의 /tmp 를 **전용 크기 제한 tmpfs 볼륨**(leafy-scratch, 기본 64MiB)으로 둔다
  (deploy/leafy-pc/scratch/docker-compose.scratch.yml). 그 볼륨이 차면 업로드가 앱 안에서 쓰기 실패로 끝난다.

주입: 그 볼륨**만** 붙인 일회용 컨테이너(--network none)가 볼륨을 단계적으로(50→80→95%) 채운 뒤 끝까지 채운다.
  가득 찬 뒤 전용 테스트 계정으로 사진 업로드를 주기적으로 보낸다(정상 사용자 요청 → 실제 쓰기 실패).
안전:
  - 실데이터 볼륨은 절대 쓰지 않는다. 대상 볼륨이 `local` 드라이버 + `type=tmpfs` + `size=` 상한(기본 최대 256MiB)
    이 아니면 실행을 거부한다(tmpfs 라 Docker VM 디스크·DB·MinIO 볼륨과 무관, 재부팅·재생성 시 비워짐).
  - 대상 컨테이너가 그 볼륨을 기대한 마운트 지점(/tmp)에 쓰기 가능으로 붙이고 있지 않으면 거부(증거 경로 없음).
  - 채움 파일은 run 별 중립 이름 하나뿐. 정리는 그 파일만 지운다.
  - 워치독: 세션이 멈춰도 max_seconds 뒤 채움 컨테이너 제거 + 채움 파일 삭제.
  - 업로드 요청은 가득 찬 뒤에만 보낸다(앱이 MinIO 에 쓰기 전에 실패하므로 MinIO 객체가 생기지 않는다).
정리: 채움 파일 삭제 → 여유 공간이 절반 이상 돌아왔는지 확인 → 워치독 취소.

자기신고 없음: Loki·웹훅에 쓰지 않는다. 증거는 볼륨 여유 공간 지표(텔레메트리 수집기 leafy_volume_*)와
  앱의 쓰기 실패 로그뿐이다.

순수 로직(볼륨 검증·스크립트·argv)은 단위 테스트, Docker/HTTP 는 측정 PC — UNVERIFIED.
"""

from __future__ import annotations

import os
import re
import secrets
import shlex

from v2 import appclient, netns, supervisor

VOLUME = os.getenv("F1D_VOLUME", "leafy-scratch")
TARGET = os.getenv("F1D_TARGET_CONTAINER", netns.BACKEND_CONTAINER)
MOUNTPOINT = os.getenv("F1D_MOUNTPOINT", "/tmp")
MAX_VOLUME_BYTES = int(os.getenv("F1D_MAX_VOLUME_BYTES", str(256 * 1024 * 1024)))
FILL_IMAGE = os.getenv("F1D_IMAGE", netns.NET_IMAGE)       # python 이 든 이미지(기본: 네트워크 사이드카 이미지)
UPLOAD_PATH = os.getenv("F1D_UPLOAD_PATH", "/api/images/upload")
UPLOAD_FIELD = os.getenv("F1D_UPLOAD_FIELD", "file")
RAMP_FRACTIONS = (0.5, 0.8, 0.95)   # 이 단계를 거친 뒤 끝까지 채운다(여유 공간 하강 추세가 지표에 보이게)
DEFAULT_RAMP_STEP_SECONDS = 30
DEFAULT_HOLD_SECONDS = 180
DEFAULT_INTERVAL_SECONDS = 10
DEFAULT_MAX_SECONDS = 600
BACKGROUND_DEFAULT = True

_NAME_RE = re.compile(r"^blob-[0-9a-f]{8}\.bin$")
_UNITS = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}


# --------------------------------------------------------------------------- #
# 순수 로직
# --------------------------------------------------------------------------- #

def tmpfs_size(options: str) -> int:
    """mount 옵션 문자열(`size=64m,mode=1777`)의 size → 바이트. 없거나 % 면 ValueError."""
    for opt in (options or "").split(","):
        k, _, v = opt.strip().partition("=")
        if k == "size":
            m = re.fullmatch(r"(\d+)([kmgKMG]?)", v)
            if not m:
                raise ValueError(f"size 형식 불가(절대 크기만): {v!r}")
            return int(m[1]) * _UNITS[m[2].lower()]
    raise ValueError("tmpfs size 상한이 없다")


def check_volume(inspect: dict, max_bytes: int = MAX_VOLUME_BYTES) -> int:
    """`docker volume inspect` 한 항목 → 크기. 전용 크기 제한 tmpfs 가 아니면 거부."""
    opts = inspect.get("Options") or {}
    if inspect.get("Driver") != "local" or opts.get("type") != "tmpfs":
        raise ValueError("대상 볼륨이 local tmpfs 가 아니다 — 실데이터 볼륨일 수 있어 거부")
    size = tmpfs_size(opts.get("o", ""))
    if not 0 < size <= max_bytes:
        raise ValueError(f"tmpfs 크기 {size}B 가 상한 {max_bytes}B 를 넘는다")
    return size


def check_mounted(container_attrs: dict, volume: str = VOLUME, mountpoint: str = MOUNTPOINT) -> bool:
    """대상 컨테이너가 그 볼륨을 mountpoint 에 쓰기 가능으로 붙였는가(증거 경로)."""
    return any(m.get("Type") == "volume" and m.get("Name") == volume
               and m.get("Destination") == mountpoint and m.get("RW", False)
               for m in container_attrs.get("Mounts") or [])


def fill_name() -> str:
    return f"blob-{secrets.token_hex(4)}.bin"


def _check_name(name: str) -> str:
    if not _NAME_RE.fullmatch(name):
        raise ValueError("채움 파일 이름 형식 오류")
    return name


def fill_script(name: str, fractions=RAMP_FRACTIONS, step_seconds: int = DEFAULT_RAMP_STEP_SECONDS) -> str:
    """/fill(대상 볼륨) 안 파일 하나를 단계별 비율까지 채운 뒤 쓰기가 실패할 때까지 채운다."""
    fr = [float(f) for f in fractions]
    if any(not 0 < f < 1 for f in fr) or fr != sorted(fr):
        raise ValueError("fractions 는 0~1 사이 오름차순")
    return (
        "import os, time\n"
        f"D = '/fill'; P = os.path.join(D, {_check_name(name)!r})\n"
        "fd = os.open(P, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)\n"
        "buf = b'\\0' * 1048576\n"
        "def used():\n"
        "    s = os.statvfs(D)\n"
        "    return (s.f_blocks - s.f_bavail) * s.f_frsize, s.f_blocks * s.f_frsize\n"
        "def fill(limit):\n"
        "    while True:\n"
        "        u, t = used()\n"
        "        n = len(buf) if limit is None else min(len(buf), limit - u)\n"
        "        if n <= 0:\n"
        "            return\n"
        "        try:\n"
        "            os.write(fd, buf[:n])\n"
        "        except OSError:\n"
        "            return\n"
        f"for f in {fr!r}:\n"
        "    fill(int(used()[1] * f))\n"
        f"    time.sleep({int(step_seconds)})\n"
        "fill(None)\n"
        "os.close(fd)\n"
    )


def clear_script(name: str) -> str:
    """채움 파일만 지우고 '여유 전체' 바이트를 출력한다."""
    return (
        "import os\n"
        f"p = os.path.join('/fill', {_check_name(name)!r})\n"
        "if os.path.exists(p):\n"
        "    os.remove(p)\n"
        "s = os.statvfs('/fill')\n"
        "print(s.f_bavail * s.f_frsize, s.f_blocks * s.f_frsize)\n"
    )


def _volume_argv(script: str, volume: str, image: str, name: str | None = None) -> list[str]:
    detach = ["-d", "--name", name] if name else []
    return ["docker", "run", *detach, "--rm", "--pull", "never", "--network", "none",
            "-v", f"{volume}:/fill", "--entrypoint", "python", image, "-c", script]


def filler_argv(container: str, name: str, volume: str = VOLUME, image: str = FILL_IMAGE,
                step_seconds: int = DEFAULT_RAMP_STEP_SECONDS) -> list[str]:
    return _volume_argv(fill_script(name, step_seconds=step_seconds), volume, image, container)


def clear_argv(name: str, volume: str = VOLUME, image: str = FILL_IMAGE) -> list[str]:
    return _volume_argv(clear_script(name), volume, image)


def restore_sh(container: str, name: str, volume: str = VOLUME, image: str = FILL_IMAGE) -> str:
    """watchdog 복구(호스트 sh): 채움 컨테이너 제거 → 채움 파일 삭제."""
    return ("{ docker rm -f " + shlex.quote(container) + " >/dev/null 2>&1; "
            + " ".join(shlex.quote(a) for a in clear_argv(name, volume, image)) + " >/dev/null; }")


def restored(free: int, total: int) -> bool:
    """정리 후 여유 공간이 절반 이상이면 복구로 본다(Tomcat 임시 파일 등은 작다)."""
    return total > 0 and free * 2 >= total


def ramp_seconds(step_seconds: int = DEFAULT_RAMP_STEP_SECONDS) -> int:
    return len(RAMP_FRACTIONS) * int(step_seconds)


# --------------------------------------------------------------------------- #
# Docker/HTTP 런타임 (측정 PC — UNVERIFIED)
# --------------------------------------------------------------------------- #

def _docker_json(*args):
    import json
    import subprocess
    out = subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=30).stdout
    return json.loads(out)


def preflight(volume: str = VOLUME, target: str = TARGET, mountpoint: str = MOUNTPOINT) -> int:
    size = check_volume(_docker_json("volume", "inspect", volume)[0])
    if not check_mounted(_docker_json("inspect", target)[0], volume, mountpoint):
        raise ValueError(f"{target} 가 {volume} 를 {mountpoint} 에 쓰기 가능으로 붙이지 않았다 "
                         "(scratch overlay 로 재생성 필요) — 증거 경로가 없어 거부")
    return size


def inject(hold_seconds: int = DEFAULT_HOLD_SECONDS, step_seconds: int = DEFAULT_RAMP_STEP_SECONDS,
           interval_seconds: float = DEFAULT_INTERVAL_SECONDS, max_seconds: int = DEFAULT_MAX_SECONDS,
           work_dir: str | None = None, background: bool | None = None,
           traffic_gen_path: str | None = None, traffic_target: str | None = None, seed: int = 0):
    import subprocess
    appclient.require_credentials()
    size = preflight()
    ramp = ramp_seconds(step_seconds)
    ttl = max(max_seconds, ramp + hold_seconds + 120)
    container, name = netns.sidecar_name(), fill_name()
    meta = {"container": container, "name": name, "size": size, "hold_seconds": hold_seconds,
            "interval_seconds": interval_seconds, "seed": seed, "watchdog": None, "background": None}
    meta["watchdog"] = supervisor.spawn_watchdog(restore_sh(container, name), ttl, tag="f1d",
                                                 work_dir=work_dir)
    try:
        token = appclient.login()
        if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
            meta["background"] = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
        subprocess.run(filler_argv(container, name, step_seconds=step_seconds), check=True,
                       stdout=subprocess.DEVNULL)
        print(f"[F1-d] {VOLUME}({size}B) 단계 채움 시작 ramp={ramp}s", flush=True)
        # 채움 컨테이너는 가득 차면 스스로 끝난다(--rm). 끝날 때까지 기다린다.
        subprocess.run(["docker", "wait", container], timeout=ramp + 120, check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        meta["token"] = token
        return meta
    except BaseException:
        cleanup(meta)
        raise


def cleanup(meta: dict | None) -> bool:
    import subprocess
    meta = meta or {}
    if not meta.get("container"):
        return True
    ok = False
    try:
        subprocess.run(["docker", "rm", "-f", meta["container"]], check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = subprocess.run(clear_argv(meta["name"]), check=True, capture_output=True, text=True,
                             timeout=60).stdout.split()
        free, total = int(out[0]), int(out[1])
        ok = restored(free, total)
        print(f"[F1-d] 원복: free={free}B total={total}B ok={ok}", flush=True)
    except Exception as exc:  # noqa: BLE001
        print(f"[F1-d] 정리 실패(워치독이 다시 시도): {exc}", flush=True)
    finally:
        if ok:
            supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))
    return ok


def dry_run() -> dict:
    return {"volume": VOLUME, "target": TARGET, "mountpoint": MOUNTPOINT,
            "max_volume_bytes": MAX_VOLUME_BYTES, "ramp_fractions": list(RAMP_FRACTIONS),
            "ramp_seconds": ramp_seconds(), "hold_seconds": DEFAULT_HOLD_SECONDS,
            "feature": f"POST {UPLOAD_PATH} (multipart field {UPLOAD_FIELD}) every {DEFAULT_INTERVAL_SECONDS}s",
            "preflight": ["volume local tmpfs with size<=max", f"{TARGET} mounts it at {MOUNTPOINT} rw"],
            "filler_argv": filler_argv("<sidecar>", "blob-00000000.bin")[:12] + ["<fill script>"],
            "restore": "rm filler container; remove fill file only; check free>=50%",
            "watchdog_max_seconds": DEFAULT_MAX_SECONDS,
            "env": ["F1D_VOLUME", "F1D_TARGET_CONTAINER", "F1D_MOUNTPOINT", "F1D_MAX_VOLUME_BYTES",
                    "F1D_IMAGE", "F1D_UPLOAD_PATH", "V2_APP_BASE_URL", "V2_APP_LOGIN_ID",
                    "V2_APP_PASSWORD_FILE", "V2_WORK_DIR", "V2_TRAFFIC_GEN"],
            "note": "전용 tmpfs 볼륨만, 실데이터 볼륨 거부, 채움 파일 하나만 삭제"}


def main(**kw):
    meta = None
    ok = False
    try:
        meta = inject(**kw)
        statuses = appclient.drive_uploads(UPLOAD_PATH, UPLOAD_FIELD, meta["hold_seconds"],
                                           meta["interval_seconds"], meta["token"], seed=meta["seed"])
        print(f"[F1-d] 업로드 sent={len(statuses)} 2xx={sum(200 <= s < 300 for s in statuses)} "
              f"5xx={sum(s >= 500 for s in statuses)} fail={statuses.count(0)}", flush=True)
    finally:
        ok = cleanup(meta)
    if not ok:
        raise SystemExit("[F1-d] 볼륨 원복 확인 실패 — 워치독이 다시 시도, 수동 확인 필요")


if __name__ == "__main__":
    main()
