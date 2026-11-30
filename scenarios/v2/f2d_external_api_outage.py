"""
F2-d — 외부 API 장애 (scenarios-v2, 2차 B군).

장애 정의: backend 가 실제로 의존하는 외부 API(식물 인식 Plant.id — backend `plant.id.base-url`
  = https://plant.id/api/v3, `POST /api/v1/plants/identify` 가 동기 호출)에 연결할 수 없게 된다.
  앱·DB·스토리지는 정상인데 그 외부 API 를 쓰는 기능만 계속 실패한다.
  S2-b(비인가 목적지로 나가는 연결)와 달리 목적지는 **정상 의존 대상**이고, 연결이 **거부**된다.

주입 (backend netns 한정 — 다른 서비스·Docker VM·Windows 호스트 방화벽은 그대로, 제3자에게 패킷이 가지 않는다):
  (1) 거부기 컨테이너를 앱 네트워크(leafy-net)에 띄운다. 자기에게 온 TCP 를 닫힌 포트로 돌려(nat REDIRECT)
      커널이 RST 로 거부하게 한다. ip_forward=0·send_redirects=0 — 아무것도 밖으로 내보내지 않는다.
  (2) backend netns NET_ADMIN 사이드카가 외부 API 호스트의 IPv4 주소마다 `ip route <ip>/32 via <거부기>` 를
      전용 proto 번호로 넣는다. CDN 주소가 바뀔 수 있어 주기적으로 다시 해석해 추가한다.
  (3) 확인: 라우트가 거부기를 가리키고 그 주소:443 연결이 성공하지 않는지. 성공하면 즉시 원복·중단.
  (4) 장애 구간 동안 전용 테스트 계정으로 식물 인식 요청을 주기적으로 보낸다(정상 사용자 요청).
  왜 backend netns 의 iptables REJECT 가 아닌가: OUTPUT 체인에서 거부된 패킷은 eth0 으로 나가지 않아
      backend netns 에 붙은 Zeek 가 연결 시도를 전혀 못 본다. 라우트로 보내면 SYN 이 eth0 으로 나가고
      (Zeek 관측, 목적지 = 실제 외부 IP) 거부기의 RST 가 돌아와 conn_state=REJ(거부)가 남는다.
정리: 라우트 루프 사이드카 종료 → `ip route flush proto N`(우리가 넣은 라우트만) → 거부기 제거.
워치독: 세션이 멈춰도 max_seconds 뒤 같은 순서로 원복. 거부기·루프도 시간 상한 뒤 스스로 끝난다
  (루프는 끝날 때 라우트를 스스로 지운다). backend 가 재생성되면 netns 와 함께 라우트도 사라진다.

자기신고 없음: Loki·웹훅에 쓰지 않는다. 사이드카 이름은 중립(run 별 랜덤). 증거는 앱의 외부 호출 실패 로그와
  Zeek 의 거부된 연결뿐이다. 데이터: 식물 인식은 외부 호출 전에 사진을 MinIO 에 올린다(앱 동작) — 테스트 계정의
  작은 PNG 가 요청 수만큼 생긴다(정상 traffic_gen 업로드와 같은 종류).

순수 로직(검증·스크립트·argv)은 단위 테스트, Docker/HTTP 는 측정 PC — UNVERIFIED.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex

from v2 import appclient, netadmin, netns, supervisor

API_HOSTS = [h for h in os.getenv("F2D_API_HOSTS", "plant.id").split(",") if h]
API_PORT = int(os.getenv("F2D_API_PORT", "443"))
APP_NETWORK = os.getenv("V2_APP_NETWORK", "graduation-project_leafy-net")
FEATURE_PATH = os.getenv("F2D_FEATURE_PATH", "/api/v1/plants/identify")
FEATURE_FIELD = os.getenv("F2D_FEATURE_FIELD", "image")
ROUTE_PROTO = 211           # 우리가 넣은 라우트만 지우기 위한 전용 proto 번호
CLOSED_PORT = 9             # 거부기 안에서 아무도 듣지 않는 포트 → 커널 RST
REFRESH_SECONDS = 10
DEFAULT_DURATION_SECONDS = 240
DEFAULT_INTERVAL_SECONDS = 15
DEFAULT_MAX_SECONDS = 480
BACKGROUND_DEFAULT = True

# 외부 FQDN 만(점 포함, 마지막 라벨은 영문) — compose 서비스 이름(db, minio)·IP 리터럴은 거부.
_HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


# --------------------------------------------------------------------------- #
# 순수 로직
# --------------------------------------------------------------------------- #

def validate_hosts(hosts) -> list[str]:
    hosts = list(hosts)
    if not hosts:
        raise ValueError("외부 API 호스트가 비어 있음")
    for h in hosts:
        if not _HOST_RE.fullmatch(h):
            raise ValueError(f"외부 FQDN 만 허용: {h!r}")
    return hosts


def _ipv4(ip: str) -> str:
    return str(ipaddress.IPv4Address(ip))


def rejector_script(ttl_seconds: int) -> str:
    return (f"iptables -t nat -A PREROUTING -p tcp -j REDIRECT --to-ports {CLOSED_PORT}"
            f" && touch /tmp/ready && exec sleep {int(ttl_seconds)}")


def rejector_argv(name: str, ttl_seconds: int, network: str = APP_NETWORK,
                  image: str = netadmin.NETADMIN_IMAGE) -> list[str]:
    """앱 네트워크에 붙는 거부기. 포워딩·리다이렉트 송신을 꺼서 패킷을 밖으로 내보내지 않는다."""
    return ["docker", "run", "-d", "--rm", "--pull", "never", "--name", name, "--network", network,
            "--cap-add", "NET_ADMIN", "--sysctl", "net.ipv4.ip_forward=0",
            "--sysctl", "net.ipv4.conf.all.send_redirects=0",
            "--entrypoint", "sh", image, "-c", rejector_script(ttl_seconds)]


def rejector_ip(networks: dict, network: str = APP_NETWORK) -> str:
    """`docker inspect` 의 NetworkSettings.Networks → 앱 네트워크 IPv4."""
    ip = (networks.get(network) or {}).get("IPAddress") or ""
    return _ipv4(ip)


def resolve_snippet(hosts) -> str:
    """사이드카 안(backend 의 DNS 설정)에서 호스트들의 IPv4 목록을 내는 sh 조각."""
    hs = " ".join(shlex.quote(h) for h in validate_hosts(hosts))
    return ("{ for h in " + hs + "; do dig +short A \"$h\" 2>/dev/null; "
            "getent ahostsv4 \"$h\" 2>/dev/null | awk '{print $1}'; done; } "
            "| grep -E '^[0-9]+(\\.[0-9]+){3}$' | sort -u")


def route_loop_script(hosts, via_ip: str, ttl_seconds: int, refresh: int = REFRESH_SECONDS,
                      proto: int = ROUTE_PROTO) -> str:
    """ttl 동안 주기적으로 재해석해 /32 라우트를 거부기로 향하게 하고, 끝나면 우리 라우트만 지운다."""
    via = _ipv4(via_ip)
    return (f"end=$(( $(date +%s) + {int(ttl_seconds)} )); "
            f"while [ \"$(date +%s)\" -lt \"$end\" ]; do "
            f"for ip in $({resolve_snippet(hosts)}); do "
            f"ip route replace \"$ip/32\" via {via} proto {proto}; done; "
            f"sleep {int(refresh)}; done; "
            f"ip route flush proto {proto}")


def verify_script(via_ip: str, port: int = API_PORT, proto: int = ROUTE_PROTO) -> str:
    """exit 0 = 우리 라우트가 있고 모두 거부기 경유이며 연결이 성공하지 않음. 출력 = 차단 주소 수."""
    via = _ipv4(via_ip)
    return (f"ips=$(ip route show proto {proto} | awk '{{print $1}}' | cut -d/ -f1); "
            "[ -n \"$ips\" ] || exit 4; "
            "for ip in $ips; do "
            f"ip route get \"$ip\" | grep -q ' via {via} ' || exit 5; "
            f"if nc -z -w 3 \"$ip\" {int(port)} 2>/dev/null; then exit 6; fi; done; "
            "echo \"$ips\" | wc -l")


def flush_script(proto: int = ROUTE_PROTO) -> str:
    """우리 proto 라우트만 지우고, 남은 것이 없으면 exit 0."""
    return (f"ip route flush proto {proto} >/dev/null 2>&1; "
            f"[ -z \"$(ip route show proto {proto})\" ]")


def restore_sh(loop_name: str, rejector_name: str) -> str:
    """watchdog 복구(호스트 sh): 루프 종료 → 우리 라우트 삭제 → 거부기 제거. 결과는 라우트 삭제 성공 여부."""
    return ("{ docker rm -f " + shlex.quote(loop_name) + " >/dev/null 2>&1; "
            + netadmin.oneshot_sh(flush_script()) + "; rc=$?; "
            "docker rm -f " + shlex.quote(rejector_name) + " >/dev/null 2>&1; [ $rc -eq 0 ]; }")


def summarize(statuses: list[int]) -> dict:
    return {"sent": len(statuses), "2xx": sum(200 <= s < 300 for s in statuses),
            "4xx": sum(400 <= s < 500 for s in statuses), "5xx": sum(s >= 500 for s in statuses),
            "fail": statuses.count(0)}


# --------------------------------------------------------------------------- #
# Docker/HTTP 런타임 (측정 PC — UNVERIFIED)
# --------------------------------------------------------------------------- #

def _docker(*args, check=True, capture=False, timeout=60):
    import subprocess
    return subprocess.run(["docker", *args], check=check, timeout=timeout, text=True,
                          stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL)


def _wait_rejector(name: str, timeout: int = 30) -> str:
    import time
    deadline = time.monotonic() + timeout
    while _docker("exec", name, "test", "-f", "/tmp/ready", check=False).returncode != 0:
        if time.monotonic() >= deadline:
            raise RuntimeError("거부기 준비 실패(iptables nat 미지원 또는 이미지 없음)")
        time.sleep(1)
    out = _docker("inspect", "-f", "{{json .NetworkSettings.Networks}}", name, capture=True).stdout
    return rejector_ip(json.loads(out))


def _wait_routes(via_ip: str, timeout: int = 40) -> int:
    import time
    deadline = time.monotonic() + timeout
    while True:
        rc, out = netadmin.run_oneshot(verify_script(via_ip))
        if rc == 0:
            return int(out.split()[-1])
        if rc == 6:
            raise RuntimeError("차단 확인 실패: 외부 API 주소로 연결이 성공함 — 원복 후 중단")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"라우트 확인 실패(rc={rc})")
        time.sleep(3)


def inject(duration_seconds: int = DEFAULT_DURATION_SECONDS,
           interval_seconds: float = DEFAULT_INTERVAL_SECONDS, hosts=None,
           max_seconds: int = DEFAULT_MAX_SECONDS, work_dir: str | None = None,
           background: bool | None = None, traffic_gen_path: str | None = None,
           traffic_target: str | None = None, seed: int = 0):
    hosts = validate_hosts(hosts or API_HOSTS)
    appclient.require_credentials()
    ttl = max(max_seconds, duration_seconds + 60)
    rej, loop = netns.sidecar_name(), netns.sidecar_name()
    meta = {"rejector": rej, "loop": loop, "hosts": hosts, "duration_seconds": duration_seconds,
            "interval_seconds": interval_seconds, "seed": seed, "watchdog": None, "background": None}
    meta["watchdog"] = supervisor.spawn_watchdog(restore_sh(loop, rej), ttl, tag="f2d", work_dir=work_dir)
    try:
        token = appclient.login()                      # 장애 전 로그인(외부 API 와 무관)
        netadmin.run_oneshot(flush_script())           # 이전 실행이 남긴 우리 라우트가 있으면 제거
        _docker(*rejector_argv(rej, ttl)[1:])
        via = _wait_rejector(rej)
        _docker(*netadmin.oneshot_argv(route_loop_script(hosts, via, ttl), name=loop)[1:])
        blocked = _wait_routes(via)
        if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
            meta["background"] = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
        print(f"[F2-d] 외부 API 차단 시작: hosts={len(hosts)} addrs={blocked} "
              f"duration={duration_seconds}s", flush=True)
        meta["token"] = token
        return meta
    except BaseException:
        cleanup(meta)
        raise


def cleanup(meta: dict | None) -> bool:
    meta = meta or {}
    if not meta.get("rejector"):
        return True
    ok = False
    try:
        _docker("rm", "-f", meta["loop"], check=False)
        rc, _ = netadmin.run_oneshot(flush_script())
        ok = rc == 0
    except Exception as exc:  # noqa: BLE001
        print(f"[F2-d] 라우트 정리 실패(워치독이 다시 시도): {exc}", flush=True)
    finally:
        _docker("rm", "-f", meta["rejector"], check=False)
        print(f"[F2-d] 원복: routes_cleared={ok}", flush=True)
        if ok:  # 실패하면 워치독을 남겨 max 시간 뒤 다시 원복하게 한다
            supervisor.cancel_watchdog(meta.get("watchdog"))
        supervisor.stop_background_traffic(meta.get("background"))
    return ok


def dry_run() -> dict:
    return {"hosts": API_HOSTS, "port": API_PORT, "app_network": APP_NETWORK,
            "feature": f"POST {FEATURE_PATH} (multipart field {FEATURE_FIELD})",
            "duration_seconds": DEFAULT_DURATION_SECONDS, "interval_seconds": DEFAULT_INTERVAL_SECONDS,
            "steps": ["login(test account)", "rejector on app network (REDIRECT→RST, no forwarding)",
                      f"backend netns: ip route <api ip>/32 via <rejector> proto {ROUTE_PROTO} (refresh)",
                      "verify: routes via rejector, connect not succeeding",
                      "drive feature requests", "loop stop → flush proto routes → rejector rm"],
            "route_loop_preview": route_loop_script(API_HOSTS, "192.0.2.1", DEFAULT_MAX_SECONDS)
            .replace("192.0.2.1", "<rejector-ip>"),
            "watchdog_max_seconds": DEFAULT_MAX_SECONDS,
            "env": ["F2D_API_HOSTS", "F2D_API_PORT", "F2D_FEATURE_PATH", "V2_APP_NETWORK",
                    "V2_NETADMIN_IMAGE", "V2_BACKEND_CONTAINER", "V2_APP_BASE_URL", "V2_APP_LOGIN_ID",
                    "V2_APP_PASSWORD_FILE", "V2_WORK_DIR", "V2_TRAFFIC_GEN"],
            "note": "backend netns 라우트만 변경, 제3자 호출 없음, Zeek 에 REJ 연결이 남음"}


def main(**kw):
    meta = None
    ok = False
    try:
        meta = inject(**kw)
        statuses = appclient.drive_uploads(FEATURE_PATH, FEATURE_FIELD, meta["duration_seconds"],
                                           meta["interval_seconds"], meta["token"], seed=meta["seed"])
        print(f"[F2-d] 기능 요청 {summarize(statuses)}", flush=True)
    finally:
        ok = cleanup(meta)
    if not ok:
        raise SystemExit("[F2-d] 라우트 원복 실패 — 워치독이 다시 시도, 수동 확인 필요")


if __name__ == "__main__":
    main()
