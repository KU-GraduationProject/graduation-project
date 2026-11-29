"""
S1-d — 파일 경로 남용 (`/files/` 대량 다운로드) (scenarios-v2, 2차 B군).

위협 정의: 공개 파일 경로(nginx → MinIO 프록시)로 **이미 알고 있는 객체 키를 반복·대량으로 내려받아**
  데이터를 스크래핑·반출한다. 없는 키 열거(404 다발)는 S1-b(정찰)와 겹치므로 여기서는 다루지 않는다
  — 이 시나리오는 **실제로 존재하는 공개 객체 키의 대량 GET** 만이다.

주입: 측정 PC 에서 `S1D_KEYS`(앱 API 로 얻은 공개 객체 키 목록) 를 `/files/` 아래로 반복 GET 한다.
  키는 **반드시 env 로 주며**, 코드가 키를 열거·추측하지 않는다(열거는 S1-b). 대역폭 포화로 정상
  사용자가 영향받지 않게 **동시성 상한**(MAX_CONCURRENCY) 을 두고, 워치독이 최대 시간 뒤 주입
  프로세스를 끊는다.
정리: 요청을 멈추면 끝 — 읽기만 하므로 객체·상태 변화가 없다(원복 불필요). 세션이 멈춰도 워치독이
  최대 시간 뒤 이 프로세스를 끊어 요청을 멈춘다.

증거: `/files/` 요청은 nginx 를 거치므로 nginx 액세스 로그에 한 출발지의 `/files/` 요청량·전송
  바이트가 평소보다 크게 남는다(S1-b 와 같은 nginx_log 채널). MinIO 쪽 전송량 메트릭도 보조 증거.

강도(현실적인 반출 속도): strong=쉬지 않는 동시 다운로드, medium=보통, weak=느린 은닉 수집.
"""

from __future__ import annotations

import os

from v2 import supervisor, timing

BASE_URL = os.getenv("S1D_BASE_URL", "http://127.0.0.1:80")
PREFIX = os.getenv("S1D_PREFIX", "/files/")
# 앱 API 로 얻은 공개 객체 키 목록(측정 PC 에서 env 로 준다). 코드가 추측·열거하지 않는다.
KEYS = [k for k in os.getenv("S1D_KEYS", "").split(",") if k]

# 파일 다운로드는 요청당 바이트가 커 F1-a 보다 낮은 동시성을 쓴다(대역폭 보호).
STRENGTH_CONCURRENCY = {"weak": 2, "medium": 6, "strong": 16}
MAX_CONCURRENCY = 32        # 대역폭 포화로 정상 사용자 영향 방지 상한
DEFAULT_STRENGTH = "medium"
DEFAULT_DURATION_SECONDS = 300
DEFAULT_MAX_SECONDS = 600
BACKGROUND_DEFAULT = True
PER_WORKER_RPS = 2          # 워커당 초당 다운로드(파일이 크면 실제로는 더 낮아진다)

# dry-run·테스트에서 키 없이도 계획을 보여주기 위한 예시 키(실제 주입에는 쓰지 않는다).
EXAMPLE_KEYS = ["plants/sample-a.png", "journal/sample-b.jpg"]


def assert_object_keys(keys) -> list[str]:
    """키 목록이 비어 있지 않고, 경로 탈출·스킴·공백이 없는지 검사. 통과한 목록 반환.

    코드가 키를 추측·열거하지 않는다는 규율: 키는 호출자가 env 로 준 '존재하는 공개 키'뿐이다.
    """
    if not keys:
        raise ValueError("S1D_KEYS(앱 API 로 얻은 공개 객체 키) 필요 — 키 열거/추측 금지")
    for k in keys:
        if not k or "://" in k or ".." in k or any(c.isspace() for c in k):
            raise ValueError(f"허용되지 않은 객체 키: {k!r}")
    return list(keys)


def plan_scrape(strength: str = DEFAULT_STRENGTH, duration_seconds: int = DEFAULT_DURATION_SECONDS,
                concurrency: int | None = None) -> dict:
    if strength not in STRENGTH_CONCURRENCY:
        raise ValueError(f"unknown strength: {strength}")
    if duration_seconds < 1:
        raise ValueError("duration_seconds 는 1 이상")
    c = min(concurrency or STRENGTH_CONCURRENCY[strength], MAX_CONCURRENCY)
    return {"strength": strength, "concurrency": c, "duration_seconds": duration_seconds,
            "target_requests": c * PER_WORKER_RPS * duration_seconds}


def build_urls(count: int, keys=None, base_url: str = BASE_URL, prefix: str = PREFIX) -> list[str]:
    """존재하는 공개 객체 키를 순환하며 count 개의 /files/ 다운로드 URL 을 만든다."""
    keys = assert_object_keys(keys if keys is not None else KEYS)
    pre = "/" + prefix.strip("/") + "/"
    return [base_url + pre + keys[i % len(keys)].lstrip("/") for i in range(count)]


def inject(strength: str = DEFAULT_STRENGTH, duration_seconds: int = DEFAULT_DURATION_SECONDS,
           concurrency: int | None = None, seed: int = 0, keys=None,
           max_seconds: int = DEFAULT_MAX_SECONDS, work_dir: str | None = None,
           background: bool | None = None, traffic_gen_path: str | None = None,
           traffic_target: str | None = None):
    plan = plan_scrape(strength, duration_seconds, concurrency)
    urls = build_urls(plan["target_requests"], keys)   # 키 없으면 여기서 중단(열거 금지)
    # 워치독: 세션이 멈춰도 이 프로세스(다운로더)를 끊는다 = 요청 종료(읽기만이라 그 외 원복 불필요).
    wd = supervisor.spawn_watchdog(f"kill {os.getpid()} 2>/dev/null; true",
                                   max(max_seconds, duration_seconds + 60), tag="s1d",
                                   work_dir=work_dir)
    bg = None
    if supervisor.background_enabled(BACKGROUND_DEFAULT, background) and traffic_target:
        bg = supervisor.spawn_background_traffic(traffic_gen_path, traffic_target)
    try:
        offs = timing.offsets(len(urls), duration_seconds, "spread", seed)
        statuses = timing.run_schedule(urls, offs, workers=plan["concurrency"])
        # 키·URL 은 출력하지 않는다 — 건수만.
        print(f"[S1-d] strength={strength} concurrency={plan['concurrency']} sent={len(statuses)} "
              f"2xx={sum(1 for s in statuses if 200 <= s < 300)} fail={statuses.count(0)}", flush=True)
        return {"plan": plan, "sent": len(statuses)}
    finally:
        supervisor.cancel_watchdog(wd)
        supervisor.stop_background_traffic(bg)


def dry_run() -> dict:
    plan = plan_scrape()
    return {"plan": plan, "prefix": "/" + PREFIX.strip("/") + "/", "base_url": BASE_URL,
            "keys_from_env": bool(KEYS), "max_concurrency": MAX_CONCURRENCY,
            "example_urls": build_urls(2, EXAMPLE_KEYS),
            "watchdog_max_seconds": DEFAULT_MAX_SECONDS,
            "env": ["S1D_BASE_URL", "S1D_PREFIX", "S1D_KEYS", "V2_WORK_DIR", "V2_TRAFFIC_GEN"],
            "note": "존재하는 공개 키 대량 GET(읽기만), 키는 env 로만·열거 금지(열거는 S1-b)"}


def main(**kw):
    return inject(**kw)


if __name__ == "__main__":
    main()
