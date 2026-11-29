"""
C-e — 비밀번호 오입력 (S1-c 음성 대조, scenarios-v2 batch 3).

정상 상황: 정상 사용자 한 명이 비밀번호를 **가끔 틀린다**(산발적 소수 실패, 변형에 따라 곧 성공).
주입: 측정 도구 traffic_gen.py 의 계정·요청 형태를 그대로 쓴다 — 같은 Client(UA·헤더·본문 키)로
  기존 테스트 계정(accounts.json, traffic_gen --setup 으로 만든 것) 하나에 한 글자 틀린 비밀번호로
  로그인한다(401). then_success 면 1~3초 뒤 올바른 비밀번호로 다시 로그인한다.
  S1-c 전용 계정(S1C_LOGIN_ID)은 고르지 않는다. 비밀번호는 출력·로그에 남기지 않는다(traffic_gen 은
  요청 기록에 경로·상태만 쓴다).
배경: 기본으로 traffic_gen 정상 트래픽을 함께 돌린다(V2_TRAFFIC_GEN, 같은 run 폴더의 계정 사용).
검증: 틀린 시도가 모두 401 이고(400 이면 본문 형식 오류 = 인증 실패가 아님) 재시도가 2xx 여야 ok.
정리: 상태 변화 없음.
"""

from __future__ import annotations

import importlib.util
import json
import os
import random
import string
import time

from v2 import supervisor, timing

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TRAFFIC_GEN = os.getenv("V2_TRAFFIC_GEN", os.path.join(_REPO, "tools", "measurement", "traffic_gen.py"))
BASE_URL = os.getenv("CE_BASE_URL", "http://127.0.0.1:80")
LOGIN_PATH = os.getenv("CE_LOGIN_PATH", "/api/v1/auth/login")
EXCLUDE_LOGIN_ID = os.getenv("S1C_LOGIN_ID", "")
FAIL_STATUS = 401
DEFAULT_FAILURES = 2
DEFAULT_DURATION_SECONDS = 600
BACKGROUND_DEFAULT = True


def accounts_path() -> str:
    return os.getenv("CE_ACCOUNTS") or os.path.join(supervisor.resolve_work_dir(), "bg_traffic",
                                                    "accounts.json")


def load_traffic_gen(path: str = TRAFFIC_GEN):
    spec = importlib.util.spec_from_file_location("v2_traffic_gen", path)
    if spec is None or not os.path.exists(path):
        raise RuntimeError(f"traffic_gen.py 없음: {path} (V2_TRAFFIC_GEN)")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def pick_account(accounts, seed: int = 0, exclude: str = EXCLUDE_LOGIN_ID) -> dict:
    pool = [a for a in accounts if a.get("login_id") and a.get("password") and a["login_id"] != exclude]
    if not pool:
        raise RuntimeError("쓸 수 있는 테스트 계정 없음 — traffic_gen --setup 으로 먼저 만든다")
    return random.Random(seed).choice(pool)


def typo(password: str, rng: random.Random) -> str:
    """한 글자만 바꾼 비밀번호(실사용자 오타). 원래 값과 항상 다르다."""
    i = rng.randrange(len(password))
    pool = [c for c in string.ascii_letters + string.digits if c != password[i]]
    return password[:i] + rng.choice(pool) + password[i + 1:]


def plan_attempts(failures: int = DEFAULT_FAILURES, time_pattern: str = "spread",
                  duration_seconds: int = DEFAULT_DURATION_SECONDS, then_success: bool = False,
                  seed: int = 0) -> dict:
    if not 1 <= failures <= 5:
        raise ValueError("failures 는 1~5 (대입 공격과 구분되는 소수)")
    return {"failures": failures, "then_success": bool(then_success), "time_pattern": time_pattern,
            "duration_seconds": duration_seconds,
            "offsets": timing.offsets(failures, duration_seconds, time_pattern, seed)}


def judge(fail_statuses, success_statuses, then_success: bool) -> bool:
    ok = bool(fail_statuses) and all(s == FAIL_STATUS for s in fail_statuses)
    if then_success:
        ok = ok and len(success_statuses) == len(fail_statuses) and all(200 <= s < 300 for s in success_statuses)
    return ok


def main(failures: int = DEFAULT_FAILURES, time_pattern: str = "spread",
         duration_seconds: int = DEFAULT_DURATION_SECONDS, then_success: bool = False, seed: int = 0,
         background: bool | None = None, base_url: str = BASE_URL) -> dict:
    plan = plan_attempts(failures, time_pattern, duration_seconds, then_success, seed)
    tg = load_traffic_gen()
    with open(accounts_path(), encoding="utf-8") as fh:
        account = pick_account(json.load(fh), seed)
    run_dir = os.path.join(supervisor.resolve_work_dir(), "c_e")
    os.makedirs(run_dir, exist_ok=True)
    logf = open(os.path.join(run_dir, "requests.jsonl"), "a", encoding="utf-8")

    def log(row):
        logf.write(json.dumps(row) + "\n")
        logf.flush()

    bg = None
    if supervisor.background_enabled(BACKGROUND_DEFAULT, background):
        bg = supervisor.spawn_background_traffic(TRAFFIC_GEN, base_url,
                                                 run_dir=os.path.dirname(accounts_path()))
    rng = random.Random(seed + 1)
    fails, oks = [], []
    try:
        t0 = time.time()
        for off in plan["offsets"]:
            time.sleep(max(0.0, t0 + off - time.time()))
            body = {"login_id": account["login_id"], "password": typo(account["password"], rng)}
            fails.append(tg.Client(base_url, log, tag="wrong_password").req("POST", LOGIN_PATH, body=body)[0])
            if plan["then_success"]:
                time.sleep(rng.uniform(1.0, 3.0))
                right = {"login_id": account["login_id"], "password": account["password"]}
                oks.append(tg.Client(base_url, log, tag="retry_ok").req("POST", LOGIN_PATH, body=right)[0])
        time.sleep(max(0.0, t0 + plan["duration_seconds"] - time.time()))
    finally:
        supervisor.stop_background_traffic(bg)
        logf.close()
    ok = judge(fails, oks, plan["then_success"])
    print(f"[C-e] failures={fails} retries={oks} valid={ok}", flush=True)
    return {"run_status": "ok" if ok else "invalid", "fail_status": fails, "retry_status": oks}


def dry_run() -> dict:
    plan = plan_attempts()
    return {"failures": plan["failures"], "then_success": plan["then_success"],
            "offsets": plan["offsets"], "base_url": BASE_URL, "login_path": LOGIN_PATH,
            "accounts": accounts_path(), "traffic_gen": TRAFFIC_GEN, "pair": "s1_c_login_bruteforce",
            "env": ["CE_BASE_URL", "CE_LOGIN_PATH", "CE_ACCOUNTS", "S1C_LOGIN_ID", "V2_TRAFFIC_GEN",
                    "V2_WORK_DIR"]}


if __name__ == "__main__":
    main()
