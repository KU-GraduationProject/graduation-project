"""
C-n — AIOps 자체 부하 (모델 다운로드) (scenarios-v2 batch 3).

정상 상황: AIOps 구성요소가 모델 다운로드 같은 자체 작업으로 네트워크·자원을 쓴다. 출발지는 보호 대상
  서비스가 아니다.

판단(실제 실행 vs 재생):
  - split 구성에서 AIOps(ollama·pipeline)는 **맥**에 있다. 모델 다운로드 트래픽은 맥에서 나고, 네트워크
    관측(Zeek)은 측정 PC backend netns 만 본다 → 측정 PC 에서 돌려도, 맥에서 돌려도 네트워크 채널에는
    증거가 생기지 않는다. 올인원(단일 장비)에서도 ollama 는 backend netns 밖이라 Zeek 에는 안 잡히고,
    호스트·컨테이너 네트워크 메트릭에만 흔적이 남는다.
  - 그래서 기본은 **재생(task=replay)**: 실제로 모델을 받은 과거 구간에 룰 식을 다시 적용해
    (tools/measurement/replay_rule.py) 발화 여부를 잰다. 실행 기록 상태는 'replay' 로 남아
    지금 구간 경보와 짝지어지지 않는다(픽스처 오염 방지).
  - task=model_pull 은 AIOps 장비(split 이면 맥)에서만 쓰는 실제 실행이다: ollama 컨테이너에서
    `ollama pull <모델>`. 컨테이너·모델은 env 로만 받는다(기본값 없음 → 없으면 거부).

재생 env (CN_REPLAY_*): EXPR(PromQL 또는 LogQL 메트릭 식), FOR(초), START·END(ISO, 실제 다운로드 구간),
  URL(Prometheus 주소. Loki 식이면 '<loki>/loki'), STEP(기본 5). 식은 룰 작성자의 룰 파일에서 가져온다
  — 이 모듈은 룰 이름·식을 담지 않는다.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time

from v2 import supervisor

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REPLAY_RULE = os.getenv("V2_REPLAY_RULE", os.path.join(_REPO, "tools", "measurement", "replay_rule.py"))
TASKS = ("replay", "model_pull")
DEFAULT_TASK = "replay"
REPLAY_KEYS = ("EXPR", "FOR", "START", "END", "URL")


def replay_config(env=None) -> dict:
    env = os.environ if env is None else env
    missing = [f"CN_REPLAY_{k}" for k in REPLAY_KEYS if not env.get(f"CN_REPLAY_{k}")]
    if missing:
        raise RuntimeError(f"재생 env 없음: {missing}")
    return {"expr": env["CN_REPLAY_EXPR"], "for_sec": float(env["CN_REPLAY_FOR"]),
            "start": env["CN_REPLAY_START"], "end": env["CN_REPLAY_END"], "url": env["CN_REPLAY_URL"],
            "step": float(env.get("CN_REPLAY_STEP") or 5)}


def replay_argv(cfg: dict, out: str, script: str = REPLAY_RULE) -> list[str]:
    return [sys.executable, "-I", script, "--expr", cfg["expr"], "--for", str(cfg["for_sec"]),
            "--start", cfg["start"], "--end", cfg["end"], "--step", str(cfg["step"]),
            "--prom", cfg["url"], "--out", out]


def pull_argv(container: str, model: str) -> list[str]:
    return ["docker", "exec", container, "ollama", "pull", model]


def run_replay(work_dir: str | None = None) -> dict:
    cfg = replay_config()
    wd = supervisor.resolve_work_dir(work_dir)
    os.makedirs(wd, exist_ok=True)
    out = os.path.join(wd, f"cn_replay_{int(time.time())}.json")
    subprocess.run(replay_argv(cfg, out), check=True)
    with open(out, encoding="utf-8") as fh:
        total = json.load(fh)["total"]
    print(f"[C-n] replay window={cfg['start']}~{cfg['end']} fired={total['fired_count']} "
          f"firing_sec={total['firing_sec']:.0f} out={out}", flush=True)
    return {"run_status": "replay", "fired_count": total["fired_count"], "out": out}


def run_model_pull() -> dict:
    container, model = os.getenv("CN_OLLAMA_CONTAINER"), os.getenv("CN_MODEL")
    if not container or not model:
        raise RuntimeError("model_pull 은 CN_OLLAMA_CONTAINER·CN_MODEL 필요(AIOps 장비에서만 실행)")
    timeout = int(os.getenv("CN_PULL_TIMEOUT", "3600"))
    rc = subprocess.run(pull_argv(container, model), check=False, timeout=timeout,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
    print(f"[C-n] model_pull rc={rc}", flush=True)
    return {"run_status": "ok" if rc == 0 else "invalid", "rc": rc}


def main(task: str = DEFAULT_TASK, work_dir: str | None = None) -> dict:
    if task not in TASKS:
        raise ValueError(f"unknown task: {task}")
    return run_replay(work_dir) if task == "replay" else run_model_pull()


def dry_run() -> dict:
    return {"default_task": DEFAULT_TASK, "tasks": TASKS, "replay_rule": REPLAY_RULE,
            "env": [f"CN_REPLAY_{k}" for k in (*REPLAY_KEYS, "STEP")]
            + ["CN_OLLAMA_CONTAINER", "CN_MODEL", "CN_PULL_TIMEOUT", "V2_WORK_DIR"],
            "note": "split 에서는 모델 다운로드가 맥에서 나 관측(측정 PC backend netns) 밖 → 기본 재생. "
                    "재생 실행 기록은 status=replay(짝짓기 제외)"}


if __name__ == "__main__":
    main()
