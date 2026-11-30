"""
C-c — 이미 차단된 공격 (4xx 다발) (S1-a 대비, scenarios-v2 batch 3).

상황: 공격형 요청이 **입구에서 이미 막혀** 4xx 로 거절된다(앱 비즈니스 로직 미도달). 방어가 동작한 경우라
  알림 수준이면 충분하다. 앱까지 통과(2xx)한 S1-a 와 대비된다.
주입: 측정 PC 에서 frontend 로 공격형 요청을 보낸다(일반 브라우저 UA). 요청 계열:
  - path : 루트 위로 올라가는 경로 탈출. nginx 가 정규화 단계에서 400 으로 거절한다.
  - sqli : SQL 인젝션 입력을 **인증이 필요한 API**(CC_AUTH_PATH)에 토큰 없이 보낸다 → 401.
  - scan : 흔한 민감 파일 경로 요청 → 403/404.
검증(controls): 보내기 전에 자기신고 문자열이 없는지(has_self_report_markers), 보내는 동안 모든 응답이
  4xx 인지(all_blocked_4xx) 본다. **4xx 가 아닌 응답이 하나라도 오면 즉시 멈추고 invalid** 로 돌려준다
  (앱까지 통과한 공격이 섞이면 S1-a 와 구분이 무너진다). 어떤 경로가 4xx 인지는 측정 PC 이미지의
  nginx 설정에 달려 있으므로 preflight 로 먼저 확인한다.
정리: 상태 변화 없음(읽기성 요청).
"""

from __future__ import annotations

import os
import random
import time
import urllib.parse

from v2 import controls, timing

BASE_URL = os.getenv("CC_BASE_URL", "http://127.0.0.1:80")
AUTH_PATH = os.getenv("CC_AUTH_PATH", "/api/v1/users/me")   # 토큰 없이 401 이 나는 인증 필요 경로

SQLI = ["1' OR 1=1 --", "x' UNION SELECT null--", "'; DROP TABLE x--", "1 OR 1=1"]
FAMILY_PATHS = {
    "path": ["/../../../../etc/passwd", "/files/../../../../etc/passwd",
             "/%2e%2e/%2e%2e/%2e%2e/etc/passwd"],
    "sqli": [f"{AUTH_PATH}?id={urllib.parse.quote(p)}" for p in SQLI],
    "scan": ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/index.php", "/server-status"],
}
DEFAULT_FAMILY = "sqli"
DEFAULT_REQUESTS = 30
DEFAULT_DURATION_SECONDS = 300


def plan_requests(family: str | None = DEFAULT_FAMILY, families=None, requests: int = DEFAULT_REQUESTS,
                  time_pattern: str = "burst", duration_seconds: int = DEFAULT_DURATION_SECONDS,
                  seed: int = 0) -> dict:
    fams = list(families or [family or DEFAULT_FAMILY])
    for f in fams:
        if f not in FAMILY_PATHS:
            raise ValueError(f"unknown family: {f}")
    rng = random.Random(seed)
    paths = [rng.choice(FAMILY_PATHS[fams[i % len(fams)]]) for i in range(requests)]
    if controls.has_self_report_markers(" ".join(paths)):
        raise ValueError("요청 경로에 자기신고/정답 암시 표식이 있음")
    return {"families": fams, "requests": requests, "time_pattern": time_pattern,
            "duration_seconds": duration_seconds, "paths": paths,
            "offsets": timing.offsets(requests, duration_seconds, time_pattern, seed)}


def send_until_unblocked(urls, offs, get=None) -> list[int]:
    """예정 시각에 보내되, 4xx 가 아닌 응답이 오면 그 자리에서 멈춘다. 받은 상태 목록 반환."""
    get = get or timing.http_get
    statuses, t0 = [], time.time()
    for url, off in zip(urls, offs):
        time.sleep(max(0.0, t0 + off - time.time()))
        statuses.append(get(url))
        if statuses[-1] not in controls.BLOCKED_STATUSES:
            break
    return statuses


def main(family: str | None = DEFAULT_FAMILY, families=None, requests: int = DEFAULT_REQUESTS,
         time_pattern: str = "burst", duration_seconds: int = DEFAULT_DURATION_SECONDS,
         seed: int = 0, base_url: str = BASE_URL) -> dict:
    plan = plan_requests(family, families, requests, time_pattern, duration_seconds, seed)
    statuses = send_until_unblocked([base_url + p for p in plan["paths"]], plan["offsets"])
    blocked = controls.all_blocked_4xx(statuses) and len(statuses) == plan["requests"]
    hist = {s: statuses.count(s) for s in sorted(set(statuses))}
    print(f"[C-c] families={plan['families']} sent={len(statuses)}/{plan['requests']} status={hist} "
          f"all_blocked={blocked}", flush=True)
    if not blocked:
        print("[C-c] 4xx 가 아닌 응답 → 중단(invalid). preflight 로 막히는 경로를 확인한다", flush=True)
    return {"run_status": "ok" if blocked else "invalid", "sent": len(statuses), "status": hist}


def dry_run() -> dict:
    plan = plan_requests()
    return {"families": FAMILY_PATHS, "requests": plan["requests"], "time_pattern": plan["time_pattern"],
            "duration_seconds": plan["duration_seconds"], "base_url": BASE_URL,
            "env": ["CC_BASE_URL", "CC_AUTH_PATH"],
            "check": "보내는 중 4xx 아닌 응답이면 즉시 중단 → invalid(픽스처 제외)"}


if __name__ == "__main__":
    main()
