"""
F2-e — 앱 커넥션 풀 누수 (scenarios-v2, 2차).

장애 정의: 앱 코드가 빌린 DB 커넥션을 반납하지 않아 **앱의 HikariCP 풀**이 바닥난다.
  DB 서버의 연결 슬롯은 남아 있고(F2-c 와 구분), 서버에서 보이는 세션 수도 평소(= 풀 크기)와 같다.
  누수는 자가 치유되지 않고 재기동 전까지 유지된다.

주입: 앱 레포의 장애 주입 훅(faultpool)을 부른다. 훅은 `fault-injection` 프로필에서만 켜지고
  `-PwithFault` 로 빌드한 `<sha>-fault` 이미지에만 들어 있다(운영 이미지 latest·develop-* 에는 없음).
  - 호출은 backend 컨테이너 안에서 busybox wget 으로 관리 포트(127.0.0.1:9090, actuator)에 한다.
    지표 읽기와 같은 경로라 측정 PC 의 포트 publish 와 무관하다.
  - 훅은 앱 자신의 DataSource 에서 interval 마다 커넥션 1개를 빌려 쥐고 풀 최대치까지 간다.
    **새 DB 서버 세션은 만들지 않는다**(Hikari 가 이미 가진 연결을 내준다). 로그를 쓰지 않는다(자기 신고 없음).
  - 훅이 없는 이미지거나 프로필이 꺼져 있으면 주입하지 않고 멈춘다.
강도 = 누수 속도(커넥션 1개당 초). 상한은 풀 크기다(누수는 결국 풀을 다 먹는다).
검증: backend 관리 포트(컨테이너 안 127.0.0.1:9090)의 `hikaricp_connections_active == _max` 이고 idle == 0.
  Prometheus 가 수집하는 값과 같은 출처다(docker exec busybox wget).
사용자 요청(probe, 선택): 프런트 경유로 DB 를 읽는 공개 API 를 주기적으로 불러, 실제 사용자가 겪는
  풀 타임아웃(약 30초 후 5xx)을 만든다. 끄려면 probe_interval_s=0.
복구(3중): 정상 cleanup = 훅 stop(쥔 커넥션 반납) / 훅 TTL(세션이 죽어도 앱 안에서 반납) /
  호스트 watchdog(최후 수단 docker restart. 정답 조치 RESTART 와 같은 효과).
조치(RESTART)가 hold 중에 실행되면 컨테이너 시작 시각이 바뀐다 → hold 를 끝내고 복구만 확인한다.

순수 로직(지표·상태 파싱, 계획, 명령 생성)은 단위 테스트. 실제 실행은 Docker 필요.
로컬 격리 샌드박스(--internal 네트워크, <sha>-fault 이미지)에서 실측: F2E_RUNTIME.md.
"""

from __future__ import annotations

import os
import re
import json
import secrets
import shlex
import subprocess
import time

from v2 import supervisor

CONTAINER = os.getenv("F2E_CONTAINER", "leafy-backend")
MANAGEMENT_PORT = int(os.getenv("F2E_MANAGEMENT_PORT", "9090"))
BASE_URL = os.getenv("F2E_BASE_URL", "http://localhost")
PROBE_PATH = "/api/v1/auth/check-login-id"   # 공개·DB 읽기 API (회원가입 아이디 중복 확인)
HOOK_PATH = "/actuator/faultpool"           # 앱 레포 fault-injection 훅(관리 포트 전용)

DEFAULT_STRENGTH = "medium"
BACKGROUND_DEFAULT = True
DEFAULT_PROBE_INTERVAL_S = 30
POLL_S = 5
RAMP_SLACK_S = 60       # 사용자 요청과 경쟁해 한 번 빌리기가 늦어질 수 있는 여유(풀 대기 30초 + α)
RECOVERY_BUDGET_S = 60  # stop → 반납 확인 여유
WATCHDOG_SLACK_S = 90   # 훅 TTL 다음에 호스트 watchdog
RECOVER_SLACK = 2       # 복구 판정: active 가 기준선 + 이 값 이하

# 강도 = 누수 속도. 근거는 실제 누수 패턴이다.
#   weak   : 드문 예외 경로에서만 close() 를 빼먹음 → 수 분에 걸쳐 서서히 고갈
#   medium : 자주 쓰는 경로 일부에서 샘 → 몇 분 안에 고갈
#   strong : 대부분의 요청이 샘 → 1분 안에 고갈
STRENGTH_PROFILE = {
    "weak":   {"interval_s": 45, "hold_seconds": 180},
    "medium": {"interval_s": 20, "hold_seconds": 240},
    "strong": {"interval_s": 5,  "hold_seconds": 300},
}

_METRIC = re.compile(r'^(hikaricp_connections(?:_active|_idle|_max|_pending|_timeout_total)?)'
                     r'\{([^}]*)\}\s+(\S+)')
_KEYS = {"hikaricp_connections": "total", "hikaricp_connections_active": "active",
         "hikaricp_connections_idle": "idle", "hikaricp_connections_max": "max",
         "hikaricp_connections_pending": "pending", "hikaricp_connections_timeout_total": "timeout_total"}


class RuntimeFailure(RuntimeError):
    """주입·유지·복구를 검증하지 못했다(안전한 메시지만 담는다)."""


# --------------------------------------------------------------------------- #
# 순수 로직 (단위 테스트 대상)
# --------------------------------------------------------------------------- #

def parse_pool_metrics(text: str, pool: str | None = None) -> dict:
    """/actuator/prometheus 본문에서 Hikari 풀 지표를 읽는다. 풀이 여럿이면 pool 로 고른다(없으면 첫 풀)."""
    out: dict = {}
    chosen = pool
    for line in text.splitlines():
        m = _METRIC.match(line)
        if not m:
            continue
        labels = dict(re.findall(r'(\w+)="([^"]*)"', m.group(2)))
        name = labels.get("pool")
        if chosen is None:
            chosen = name
        if name != chosen:
            continue
        out[_KEYS[m.group(1)]] = float(m.group(3))
    if out:
        out["pool"] = chosen
    return out


def parse_status(text: str) -> dict:
    """훅 상태(JSON). 읽을 수 없으면 빈 dict."""
    try:
        out = json.loads(text)
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


def exhausted(m: dict) -> bool:
    """앱 풀 고갈: 모든 커넥션이 사용 중이고 남는 커넥션이 없다."""
    return bool(m) and m.get("max", 0) >= 1 and m.get("active", 0) >= m["max"] and m.get("idle", 1) == 0


def healthy_start(m: dict) -> bool:
    """주입 전 가드: 풀이 보이고, 이미 고갈 상태가 아니고, 대기 스레드가 없다."""
    return bool(m) and m.get("max", 0) >= 1 and m.get("active", 0) < m["max"] and m.get("pending", 0) == 0


def recovered(m: dict, baseline_active: float, slack: int = RECOVER_SLACK) -> bool:
    """복구: 대기 스레드 없고, active 가 주입 전 기준선 근처로 돌아왔다."""
    return (bool(m) and m.get("pending", 1) == 0 and m.get("active", 1e9) <= baseline_active + slack
            and m.get("active", 1e9) < m.get("max", 0))


def plan_leak(strength: str = DEFAULT_STRENGTH, pool_max: int = 10, hold_seconds: int | None = None,
              interval_s: float | None = None) -> dict:
    """누수 속도·고갈까지 걸리는 시간·유지 시간·훅 TTL·watchdog 상한을 정한다."""
    if strength not in STRENGTH_PROFILE:
        raise ValueError(f"unknown strength: {strength}")
    if pool_max < 1:
        raise ValueError("pool_max 는 1 이상")
    prof = STRENGTH_PROFILE[strength]
    iv = prof["interval_s"] if interval_s is None else interval_s
    hold = prof["hold_seconds"] if hold_seconds is None else hold_seconds
    if iv < 0 or not isinstance(hold, int) or hold < 1:
        raise ValueError("interval_s >= 0, hold_seconds >= 1")
    ramp = int(pool_max * iv) + RAMP_SLACK_S
    ttl = ramp + hold + RECOVERY_BUDGET_S
    return {"strength": strength, "interval_s": iv, "pool_max": pool_max, "ramp_budget_s": ramp,
            "hold_seconds": hold, "hook_ttl_s": ttl, "watchdog_s": ttl + WATCHDOG_SLACK_S}


def hook_start_body(interval_ms: int, target: int, ttl_ms: int) -> str:
    """훅 start 요청 본문. target 0 = 풀 최대치."""
    if min(interval_ms, target) < 0 or ttl_ms < 1:
        raise ValueError("interval_ms·target >= 0, ttl_ms >= 1")
    return json.dumps({"intervalMs": int(interval_ms), "target": int(target), "ttlMs": int(ttl_ms)},
                      separators=(",", ":"))


def hook_argv(container: str, action: str | None, port: int = MANAGEMENT_PORT, body: str | None = None) -> list[str]:
    """backend 안에서 관리 포트 훅을 부르는 docker exec 인자. action None = 상태 조회(GET)."""
    if action not in (None, "start", "stop"):
        raise ValueError("action")
    url = f"http://127.0.0.1:{int(port)}{HOOK_PATH}" + (f"/{action}" if action else "")
    argv = ["exec", container, "wget", "-qO-", "-T", "10"]
    if action:
        argv += ["--header", "Content-Type: application/json", f"--post-data={body or '{}'}"]
    return argv + [url]


def watchdog_restore_sh(container: str = CONTAINER) -> str:
    """최후 복구(호스트 sh): 컨테이너 재시작 → 새 JVM, 새 풀. 정답 조치 RESTART 와 같다."""
    return f"docker restart {shlex.quote(container)}"


def probe_url(base_url: str = BASE_URL, login_id: str | None = None) -> str:
    """사용자 요청 1개: 회원가입 화면의 아이디 중복 확인. 아이디는 매번 다른 평범한 값."""
    login_id = login_id or f"user{secrets.randbelow(10000):04d}"
    return f"{base_url.rstrip('/')}{PROBE_PATH}?loginId={login_id}"


# --------------------------------------------------------------------------- #
# docker 런타임
# --------------------------------------------------------------------------- #

def _docker(args: list[str], input_bytes: bytes | None = None, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], input=input_bytes, capture_output=True, timeout=timeout, check=False)


def inspect(container: str, fmt: str) -> str:
    r = _docker(["inspect", "-f", fmt, container], timeout=15)
    if r.returncode:
        raise RuntimeFailure(f"{container} 를 찾지 못함")
    return r.stdout.decode().strip()


def read_metrics(container: str = CONTAINER, port: int = MANAGEMENT_PORT) -> dict:
    r = _docker(["exec", container, "wget", "-qO-", "-T", "5",
                 f"http://127.0.0.1:{int(port)}/actuator/prometheus"], timeout=20)
    return parse_pool_metrics(r.stdout.decode(errors="replace")) if r.returncode == 0 else {}


def read_status(container: str = CONTAINER) -> dict:
    r = _docker(hook_argv(container, None), timeout=20)
    return parse_status(r.stdout.decode(errors="replace")) if r.returncode == 0 else {}


def call_hook(container: str, action: str, body: str | None = None) -> None:
    r = _docker(hook_argv(container, action, body=body), timeout=30)
    if r.returncode:
        # 응답 원문은 출력하지 않는다. 거부 사유는 상태 조회로 본다.
        raise RuntimeFailure(f"훅 {action} 실패 (rc={r.returncode}, error={read_status(container).get('error', '?')})")


def probe(url: str, timeout: float = 45.0) -> tuple[int, float]:
    """(HTTP 상태, 걸린 초). 연결 실패는 상태 0."""
    import urllib.error
    import urllib.request
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:  # noqa: S310 (운영자가 정한 Leafy 주소)
            code = resp.status
    except urllib.error.HTTPError as exc:
        code = exc.code
    except Exception:  # noqa: BLE001
        code = 0
    return code, time.monotonic() - t0


def inject(strength: str = DEFAULT_STRENGTH, hold_seconds: int | None = None,
           interval_s: float | None = None, container: str = CONTAINER,
           probe_interval_s: float | None = None, work_dir: str | None = None,
           background: bool | None = None, traffic_gen_path: str | None = None,
           traffic_target: str | None = None) -> dict:
    """가드 → watchdog → 훅 start → 풀 고갈 확인까지. 실패하면 정리하고 RuntimeFailure."""
    if inspect(container, "{{.State.Running}}") != "true":
        raise RuntimeFailure(f"{container} 가 실행 중이 아님")
    if not read_status(container).get("state"):
        raise RuntimeFailure("faultpool 훅 없음 — <sha>-fault 이미지와 fault-injection 프로필이 필요(F2E_RUNTIME.md)")
    base = read_metrics(container)
    if not healthy_start(base):
        raise RuntimeFailure("주입 전 풀 지표를 읽지 못했거나 이미 고갈/대기 상태 — 주입 중단")
    plan = plan_leak(strength, int(base["max"]), hold_seconds, interval_s)
    if probe_interval_s is None:
        probe_interval_s = float(os.getenv("F2E_PROBE_INTERVAL", DEFAULT_PROBE_INTERVAL_S))
    meta = {"container": container, "image": inspect(container, "{{.Image}}"),
            "started_at": inspect(container, "{{.State.StartedAt}}"), "plan": plan,
            "baseline": base, "probe_interval_s": probe_interval_s,
            "probes": [], "restarted": False, "watchdog": None, "background": None, "started": False}
    print(f"[F2-e] plan={plan} baseline active={base['active']:.0f}/{base['max']:.0f}", flush=True)
    try:
        meta["watchdog"] = supervisor.spawn_watchdog(watchdog_restore_sh(container), plan["watchdog_s"],
                                                     tag="f2e", work_dir=work_dir)
        if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
            meta["background"] = supervisor.spawn_background_traffic(
                traffic_gen_path, traffic_target, duration=plan["watchdog_s"])
        body = hook_start_body(int(plan["interval_s"] * 1000), 0, plan["hook_ttl_s"] * 1000)
        meta["started"] = True  # start 가 중간에 실패해도 정리 단계가 stop 을 시도한다.
        call_hook(container, "start", body)
        until = time.monotonic() + plan["ramp_budget_s"]
        while True:
            st = read_status(container)
            if st.get("error"):
                raise RuntimeFailure(f"hook error={st['error']}")
            m = read_metrics(container)
            if st.get("state") == "full" and exhausted(m):
                break
            if time.monotonic() >= until:
                raise RuntimeFailure(f"고갈 미확인 (held={st.get('held')} active={m.get('active')})")
            time.sleep(POLL_S)
        meta["exhausted_at"] = time.monotonic()
        meta["at_exhaustion"] = m
        print(f"[F2-e] app pool exhausted: active={m['active']:.0f}/{m['max']:.0f} idle={m['idle']:.0f} "
              f"pending={m.get('pending', 0):.0f}", flush=True)
        return meta
    except BaseException:
        cleanup(meta)
        raise


def hold(meta: dict) -> None:
    """고갈 상태를 hold_seconds 동안 유지·재확인한다. 재시작(조치)이 보이면 거기서 끝낸다."""
    end = meta["exhausted_at"] + meta["plan"]["hold_seconds"]
    next_probe = time.monotonic()
    url = probe_url()
    while time.monotonic() < end:
        if inspect(meta["container"], "{{.State.StartedAt}}") != meta["started_at"]:
            meta["restarted"] = True
            print("[F2-e] backend 재시작 감지(조치 또는 watchdog) — hold 종료, 복구 확인으로", flush=True)
            return
        m = read_metrics(meta["container"])
        if not exhausted(m):
            raise RuntimeFailure("hold 중 고갈 상태가 풀림")
        meta["last"] = m
        if meta["probe_interval_s"] and time.monotonic() >= next_probe:
            meta["probes"].append(probe(url))
            next_probe = time.monotonic() + meta["probe_interval_s"]
        time.sleep(min(POLL_S, max(0.0, end - time.monotonic())))
    meta["hold_completed"] = True


def cleanup(meta: dict | None) -> bool:
    """훅 stop → 반납 확인. 확인되면 watchdog 취소. 반환: 복구 확인 여부."""
    if not meta:
        return False
    c = meta["container"]
    ok = False
    try:
        restarted = meta.get("restarted") or (
            inspect(c, "{{.State.StartedAt}}") != meta["started_at"])
        if meta.get("started") and not restarted:
            try:
                call_hook(c, "stop")
            except RuntimeFailure as exc:
                print(f"[F2-e] stop 실패: {exc} — 훅 TTL/watchdog 이 복구", flush=True)
        until = time.monotonic() + RECOVERY_BUDGET_S
        while time.monotonic() < until:
            m = read_metrics(c)
            if recovered(m, meta["baseline"].get("active", 0)):
                ok = True
                break
            time.sleep(2)
    except Exception as exc:  # noqa: BLE001
        print(f"[F2-e] cleanup 오류: {type(exc).__name__} — watchdog 유지", flush=True)
    finally:
        if ok:
            supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))
    codes = [p[0] for p in meta.get("probes", [])]
    print(f"[F2-e] cleanup recovered={ok} restarted={meta.get('restarted')} "
          f"probes={len(codes)} probe_5xx={sum(1 for x in codes if x >= 500)} "
          f"watchdog_retained={not ok}", flush=True)
    return ok


def dry_run() -> dict:
    """Docker 없이 계획·명령만 보여 준다."""
    plan = plan_leak()
    body = hook_start_body(int(plan["interval_s"] * 1000), 0, plan["hook_ttl_s"] * 1000)
    return {"plan": plan, "strength_profile": STRENGTH_PROFILE,
            "requires": "<sha>-fault 이미지 + SPRING_PROFILES_ACTIVE 에 fault-injection",
            "status": ["docker", *hook_argv(CONTAINER, None)],
            "start": ["docker", *hook_argv(CONTAINER, "start", body=body)],
            "stop": ["docker", *hook_argv(CONTAINER, "stop")],
            "verify": "docker exec <backend> wget 127.0.0.1:9090/actuator/prometheus → "
                      "hikaricp_connections_active == _max, idle == 0",
            "probe": probe_url(login_id="user0000"), "watchdog": watchdog_restore_sh(),
            "db_server_sessions": "변화 없음(새 세션 0) — F2-c 와 구분",
            "env": ["F2E_CONTAINER", "F2E_MANAGEMENT_PORT", "F2E_BASE_URL", "F2E_PROBE_INTERVAL",
                    "V2_WORK_DIR", "V2_TRAFFIC_GEN"]}


def main(**kw) -> int:
    """주입 → 유지 → 정리. 검증된 주입·복구면 0. 아니면 SystemExit(1), 중단이면 SystemExit(130)."""
    meta = None
    ok = False
    try:
        meta = inject(**kw)
        hold(meta)
    except KeyboardInterrupt:
        print("[F2-e] interrupted", flush=True)
        if meta is not None:
            cleanup(meta)
        raise SystemExit(130)
    except RuntimeFailure as exc:
        print(f"[F2-e] FAIL: {exc}", flush=True)
        if meta is not None:
            cleanup(meta)
        raise SystemExit(1)
    ok = cleanup(meta)
    if not ok:
        raise SystemExit(1)
    print(f"[F2-e] PASS restarted={meta['restarted']} hold_completed={meta.get('hold_completed', False)}",
          flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
