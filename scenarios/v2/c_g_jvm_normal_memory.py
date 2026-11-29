"""
C-g — JVM 평상시 메모리 (F1-b 음성 대조, scenarios-v2 batch 3). **실제 실행**.

정상 상황: 서비스가 평상시 부하에서 정상 범위의 메모리를 쓴다(누수 없음). 여기에 두 가지가 들어간다.
  1) backend JVM 의 평상시 힙·GC 등락 — 정상 트래픽(traffic_gen 정상 모드)만 흘리고 기다린다.
  2) 도감 이미지를 한꺼번에 다시 읽을 때 생기는 **페이지 캐시** — 공개 도감 이미지 키(CG_KEYS)를 한 번씩
     읽는다. 파일 캐시는 회수 가능한 메모리라 누수가 아니다.
판단(실제 실행 vs 재생): 둘 다 측정 PC 에서 실제로 만들 수 있다. 다만 도감 이미지 **복구(MinIO 에 다시
  쓰기)** 자체는 실데이터 변경이라 하지 않고, 같은 페이지 캐시가 생기는 **읽기**로 대신한다. 복구 때의
  메모리 모양이 꼭 필요하면 그 구간을 C-n 과 같은 재생(replay_rule)으로 따로 잰다(RUNBOOK 참조).
정리: 배경 트래픽 종료. 상태 변화 없음.
"""

from __future__ import annotations

import os
import time

from v2 import supervisor, timing

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TRAFFIC_GEN = os.getenv("V2_TRAFFIC_GEN", os.path.join(_REPO, "tools", "measurement", "traffic_gen.py"))
BASE_URL = os.getenv("CG_BASE_URL", "http://127.0.0.1:80")
PREFIX = os.getenv("CG_PREFIX", "/files/")
KEYS = [k for k in os.getenv("CG_KEYS", "").split(",") if k]   # 공개 도감 이미지 키만(사용자 데이터 제외)
DEFAULT_DURATION_MIN = 20
BACKGROUND_DEFAULT = True


def plan(duration_min: int = DEFAULT_DURATION_MIN, background: bool | None = None,
         keys=None) -> dict:
    if duration_min < 1:
        raise ValueError("duration_min 은 1 이상")
    keys = KEYS if keys is None else list(keys)
    for k in keys:
        if "://" in k or ".." in k or any(c.isspace() for c in k):
            raise ValueError(f"허용되지 않은 객체 키: {k!r}")
    return {"duration_seconds": duration_min * 60,
            "background": supervisor.background_enabled(BACKGROUND_DEFAULT, background),
            "cache_sweep_at": duration_min * 30 if keys else None, "keys": len(keys)}


def main(duration_min: int = DEFAULT_DURATION_MIN, background: bool | None = None, keys=None,
         base_url: str = BASE_URL) -> dict:
    p = plan(duration_min, background, keys)
    keys = KEYS if keys is None else list(keys)
    bg = supervisor.spawn_background_traffic(TRAFFIC_GEN, base_url) if p["background"] else None
    if p["background"] and bg is None:
        return {"run_status": "invalid", "reason": "traffic_gen 없음(V2_TRAFFIC_GEN)"}
    swept = []
    try:
        t0 = time.time()
        if p["cache_sweep_at"] is not None:
            time.sleep(max(0.0, t0 + p["cache_sweep_at"] - time.time()))
            swept = [timing.http_get(base_url + PREFIX + k, timeout=30) for k in keys]
        time.sleep(max(0.0, t0 + p["duration_seconds"] - time.time()))
        alive = bg is None or bg["process"].poll() is None   # 배경 트래픽이 끝까지 돌았나
    finally:
        supervisor.stop_background_traffic(bg)
    ok_reads = sum(1 for s in swept if s in (200, 304))
    print(f"[C-g] duration={p['duration_seconds']}s background={p['background']} alive={alive} "
          f"cache_sweep={ok_reads}/{len(swept)}", flush=True)
    valid = alive and ok_reads == len(swept)
    return {"run_status": "ok" if valid else "invalid", "cache_reads": ok_reads, "background": p["background"]}


def dry_run() -> dict:
    return {**plan(), "base_url": BASE_URL, "prefix": PREFIX, "traffic_gen": TRAFFIC_GEN,
            "pair": "f1_b_memory_leak",
            "env": ["CG_BASE_URL", "CG_KEYS", "CG_PREFIX", "V2_TRAFFIC_GEN", "V2_WORK_DIR"],
            "note": "실제 실행. 도감 이미지 복구(쓰기)는 하지 않고 같은 페이지 캐시를 읽기로 만든다"}


if __name__ == "__main__":
    main()
