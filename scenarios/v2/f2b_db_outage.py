"""
F2-b — DB 중단·지연 (scenarios-v2, 2차 B군).

장애 정의: 앱 DB(측정 PC = Windows 호스트 PostgreSQL 서비스)가 **멈추거나(outage)**, backend 와 DB 사이가
  **느려진다(latency)**. 컨테이너 DB 가 아니라 호스트 서비스라 F2-a(컨테이너 stop)와 복구 경로가 다르다.
  F2-c(연결 슬롯 고갈)와 달리 DB 자체가 응답하지 않거나 모든 왕복이 느리다.

모드
  outage (기본): 관리자 권한 PowerShell `Stop-Service -Name <서비스>` 로 PostgreSQL 서비스를 멈췄다가
      `Start-Service` 로 되살린다. stop ≠ delete — 서비스의 정상 종료(fast shutdown)라 데이터는 그대로다.
      `-Force` 를 쓰지 않는다(의존 서비스가 있으면 멈추지 않고 실패).
  latency: Windows 에는 tc 가 없다. 대신 backend netns(리눅스, Docker VM 안) NET_ADMIN 사이드카가
      **backend → DB(호스트:포트) 패킷에만** netem 지연을 건다(prio 4밴드 + u32 필터, 나머지 트래픽은 지연 없음).
      DB 서비스·다른 컨테이너·Windows 호스트 네트워크는 건드리지 않는다.

안전
  - 명시적 opt-in: `F2B_ENABLE=1` 이 없으면 어떤 모드도 실행하지 않는다(dry-run 만 가능).
  - outage 는 추가로 `F2B_PG_SERVICE`(이름이 postgresql 로 시작해야 함), Windows, 관리자 권한, 현재 Running 을 확인한다.
  - 워치독(supervisor): 세션이 멈춰도 max_seconds 뒤 Start-Service / 지연 해제를 실행한다.
  - 정상 cleanup 은 복구를 **확인**(서비스 Running + 포트 연결 / 지연 qdisc 없음)한 뒤에만 워치독을 취소한다.
    확인에 실패하면 워치독을 남겨 두어 한 번 더 복구를 시도하게 한다.
  - latency 는 backend 재시작·재생성 시 netns 와 함께 저절로 사라진다.

자기신고 없음: Loki·웹훅에 쓰지 않는다. 증거는 DB 가 실제로 멈추거나 느려져 생기는 exporter 지표(`pg_up`·트랜잭션 시간)
  와 앱의 DB 연결 오류 로그뿐이다. 앱 오류가 남으려면 배경 트래픽(traffic_gen)이 돌고 있어야 한다.

순수 로직(가드·명령·스크립트)은 단위 테스트, 실행은 측정 PC — UNVERIFIED.
"""

from __future__ import annotations

import os
import re
import shlex

from v2 import netadmin, supervisor

MODES = ("outage", "latency")
ENABLE = os.getenv("F2B_ENABLE", "")                      # "1" 이어야 실행
SERVICE = os.getenv("F2B_PG_SERVICE", "")                 # 예: postgresql-x64-16 (Get-Service 로 확인)
POWERSHELL = os.getenv("F2B_POWERSHELL", "powershell.exe")
DB_HOST = os.getenv("F2B_DB_HOST", "host.docker.internal")  # backend 가 보는 DB 주소
DB_PORT = int(os.getenv("F2B_DB_PORT", os.getenv("SCEN_PGPORT", "5432")))
CHECK_HOST = os.getenv("F2B_CHECK_HOST", "localhost")      # 실행 PC 에서 복구 확인용 주소
SERVICE_RE = re.compile(r"^postgresql[A-Za-z0-9_.-]{0,60}$", re.IGNORECASE)
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")

LATENCY_MS = {"weak": 200, "medium": 800, "strong": 2000}   # 패킷당 추가 지연(왕복마다 누적)
QDISC = "7f20"              # 우리 qdisc 핸들(해제 시 이것만 지운다)
DEFAULT_MODE = os.getenv("F2B_MODE", "outage")   # run.py 경로에서 latency 를 고르는 방법
DEFAULT_STRENGTH = "medium"
DEFAULT_DURATION_SECONDS = 120
DEFAULT_MAX_SECONDS = 300
BACKGROUND_DEFAULT = True


# --------------------------------------------------------------------------- #
# 순수 로직
# --------------------------------------------------------------------------- #

def check_opt_in(mode: str, enable: str | None = None, service: str | None = None,
                 platform: str | None = None) -> None:
    """실행 전 가드. 위반 시 예외 — 아무것도 바꾸기 전에 멈춘다."""
    enable = ENABLE if enable is None else enable
    service = SERVICE if service is None else service
    if mode not in MODES:
        raise ValueError(f"mode 는 {MODES} 중 하나")
    if enable != "1":
        raise PermissionError("F2B_ENABLE=1 없이 DB 장애를 주입하지 않는다(명시적 opt-in)")
    if mode == "outage":
        if not SERVICE_RE.fullmatch(service or ""):
            raise PermissionError("F2B_PG_SERVICE 는 postgresql 로 시작하는 서비스 이름이어야 한다")
        if (platform or os.name) != "nt":
            raise PermissionError("outage 는 Windows 호스트 PostgreSQL 서비스 전용")


def ps_argv(command: str, powershell: str = POWERSHELL) -> list[str]:
    return [powershell, "-NoProfile", "-NonInteractive", "-Command", command]


def _svc(service: str) -> str:
    if not SERVICE_RE.fullmatch(service):
        raise ValueError("서비스 이름 형식 오류")
    return service   # 형식 검증으로 따옴표·공백·명령 구분자가 없다


def status_command(service: str) -> str:
    return f"(Get-Service -Name '{_svc(service)}' -ErrorAction Stop).Status"


def stop_command(service: str) -> str:
    return f"Stop-Service -Name '{_svc(service)}' -ErrorAction Stop"


def start_command(service: str) -> str:
    return f"Start-Service -Name '{_svc(service)}' -ErrorAction Stop"


ADMIN_COMMAND = ("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
                 ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)")


def outage_restore_sh(service: str, powershell: str = POWERSHELL) -> str:
    """watchdog 복구(Git Bash sh): 서비스 시작. 이미 Running 이면 아무 일도 하지 않는다."""
    return " ".join(shlex.quote(a) for a in ps_argv(start_command(service), powershell))


def latency_ms(strength: str) -> int:
    if strength not in LATENCY_MS:
        raise ValueError(f"unknown strength: {strength}")
    return LATENCY_MS[strength]


def apply_latency_script(delay_ms: int, db_host: str = DB_HOST, db_port: int = DB_PORT) -> str:
    """backend netns 안: DB 주소로 가는 경로의 장치에 우리 qdisc 를 건다. 기본 루트 qdisc 일 때만.
    exit 3 = 이미 걸려 있음, 4 = DB 주소 해석 실패, 5 = 장치 없음, 6 = 기본 아닌 qdisc 가 있음(건드리지 않음)."""
    if not _HOST_RE.fullmatch(db_host):
        raise ValueError("DB 호스트 형식 오류")
    if not (1 <= int(delay_ms) <= 5000) or not (1 <= int(db_port) <= 65535):
        raise ValueError("지연(1~5000ms)·포트 범위 오류")
    jitter = max(1, int(delay_ms) // 10)
    h = shlex.quote(db_host)
    return (f"IP=$({{ getent ahostsv4 {h} 2>/dev/null | awk '{{print $1}}'; dig +short A {h} 2>/dev/null; }}"
            " | grep -E '^[0-9]+(\\.[0-9]+){3}$' | head -1); [ -n \"$IP\" ] || exit 4; "
            "DEV=$(ip -4 route get \"$IP\" | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -1); "
            "[ -n \"$DEV\" ] || exit 5; "
            f"tc qdisc show dev \"$DEV\" | grep -q 'qdisc prio {QDISC}:' && exit 3; "
            "tc qdisc show dev \"$DEV\" | head -1 | grep -qE '^qdisc (noqueue|pfifo_fast|fq_codel|mq) 0: root' || exit 6; "
            "set -e; "
            f"tc qdisc add dev \"$DEV\" root handle {QDISC}: prio bands 4 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0; "
            f"for b in 1 2 3; do tc qdisc add dev \"$DEV\" parent {QDISC}:$b pfifo limit 1000; done; "
            f"tc qdisc add dev \"$DEV\" parent {QDISC}:4 netem delay {int(delay_ms)}ms {jitter}ms; "
            f"tc filter add dev \"$DEV\" parent {QDISC}: protocol ip prio 1 u32 "
            f"match ip dst \"$IP\"/32 match ip dport {int(db_port)} 0xffff flowid {QDISC}:4; "
            "echo \"$DEV\"")


def clear_latency_script() -> str:
    """backend netns 의 모든 장치에서 우리 qdisc(핸들)만 지운다. 남은 것이 없으면 exit 0."""
    return (f"for d in $(ls /sys/class/net); do tc qdisc show dev \"$d\" 2>/dev/null "
            f"| grep -q '^qdisc prio {QDISC}: root' && tc qdisc del dev \"$d\" root; done; "
            f"! tc qdisc show 2>/dev/null | grep -q 'qdisc prio {QDISC}:'")


# --------------------------------------------------------------------------- #
# 런타임 (측정 PC — UNVERIFIED)
# --------------------------------------------------------------------------- #

def _ps(command: str, timeout: int = 60) -> tuple[int, str]:
    import subprocess
    p = subprocess.run(ps_argv(command), capture_output=True, text=True, timeout=timeout, check=False)
    return p.returncode, (p.stdout or "").strip()


def _wait_status(service: str, want: str, timeout: int = 90) -> bool:
    import time
    deadline = time.monotonic() + timeout
    while True:
        rc, out = _ps(status_command(service))
        if rc == 0 and out == want:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(2)


def _port_ready(host: str = CHECK_HOST, port: int = DB_PORT, timeout: int = 60) -> bool:
    import socket
    import time
    deadline = time.monotonic() + timeout
    while True:
        try:
            with socket.create_connection((host, port), timeout=3):
                return True
        except OSError:
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)


def inject(mode: str = DEFAULT_MODE, strength: str = DEFAULT_STRENGTH,
           duration_seconds: int = DEFAULT_DURATION_SECONDS, max_seconds: int = DEFAULT_MAX_SECONDS,
           work_dir: str | None = None, background: bool | None = None,
           traffic_gen_path: str | None = None, traffic_target: str | None = None):
    check_opt_in(mode)
    ttl = max(max_seconds, duration_seconds + 60)
    meta = {"mode": mode, "service": SERVICE, "duration_seconds": duration_seconds,
            "watchdog": None, "background": None}
    if mode == "outage":
        rc, out = _ps(ADMIN_COMMAND)
        if rc != 0 or out != "True":
            raise PermissionError("관리자 권한 PowerShell 에서 실행해야 한다")
        rc, out = _ps(status_command(SERVICE))
        if rc != 0 or out != "Running":
            raise RuntimeError(f"서비스가 Running 이 아니다(status={out!r}) — 주입하지 않음")
        restore = outage_restore_sh(SERVICE)
    else:
        delay = latency_ms(strength)
        meta["delay_ms"] = delay
        restore = netadmin.oneshot_sh(clear_latency_script())
    meta["watchdog"] = supervisor.spawn_watchdog(restore, ttl, tag="f2b", work_dir=work_dir)
    try:
        if mode == "outage":
            print("[F2-b] DB 서비스 중지 요청", flush=True)
            rc, _ = _ps(stop_command(SERVICE))
            if rc != 0 or not _wait_status(SERVICE, "Stopped"):
                raise RuntimeError("서비스 중지 확인 실패")
        else:
            rc, out = netadmin.run_oneshot(apply_latency_script(meta["delay_ms"]))
            if rc != 0:
                raise RuntimeError(f"지연 적용 실패(rc={rc})")
            print(f"[F2-b] backend→DB 지연 {meta['delay_ms']}ms (dev={out})", flush=True)
        if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
            meta["background"] = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
        return meta
    except BaseException:
        cleanup(meta)
        raise


def cleanup(meta: dict | None) -> bool:
    meta = meta or {}
    if not meta.get("mode"):
        return True
    ok = False
    try:
        if meta["mode"] == "outage":
            _ps(start_command(meta["service"]))
            ok = _wait_status(meta["service"], "Running") and _port_ready()
        else:
            rc, _ = netadmin.run_oneshot(clear_latency_script())
            ok = rc == 0
    except Exception as exc:  # noqa: BLE001
        print(f"[F2-b] 복구 실패(워치독이 다시 시도): {exc}", flush=True)
    finally:
        print(f"[F2-b] 복구 확인: mode={meta['mode']} ok={ok}", flush=True)
        if ok:
            supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))
    return ok


def dry_run() -> dict:
    svc = SERVICE if SERVICE_RE.fullmatch(SERVICE or "") else "postgresql-UNSET"  # 미설정 시 자리표시
    return {"modes": MODES, "default_mode": DEFAULT_MODE, "opt_in": "F2B_ENABLE=1",
            "enabled": ENABLE == "1", "duration_seconds": DEFAULT_DURATION_SECONDS,
            "outage": {"stop": ps_argv(stop_command(svc)), "restore": outage_restore_sh(svc),
                       "checks": ["Windows", "Administrator", "status Running", "after: Running + port"]},
            "latency": {"delay_ms": LATENCY_MS, "db": f"{DB_HOST}:{DB_PORT}",
                        "apply_preview": apply_latency_script(LATENCY_MS[DEFAULT_STRENGTH]),
                        "restore": clear_latency_script()},
            "watchdog_max_seconds": DEFAULT_MAX_SECONDS,
            "env": ["F2B_ENABLE", "F2B_MODE", "F2B_PG_SERVICE", "F2B_POWERSHELL", "F2B_DB_HOST", "F2B_DB_PORT",
                    "F2B_CHECK_HOST", "V2_NETADMIN_IMAGE", "V2_BACKEND_CONTAINER", "V2_WORK_DIR",
                    "V2_TRAFFIC_GEN"],
            "note": "opt-in 없으면 실행 거부. outage=관리자 PowerShell Stop/Start-Service, latency=backend netns tc"}


def main(**kw):
    import time
    meta = None
    ok = False
    try:
        meta = inject(**kw)
        time.sleep(meta["duration_seconds"])
    finally:
        ok = cleanup(meta)
    if not ok:
        raise SystemExit("[F2-b] 복구 확인 실패 — 워치독이 다시 시도, 수동 확인 필요")


if __name__ == "__main__":
    main()
