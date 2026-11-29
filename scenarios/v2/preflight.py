"""
측정 PC 실행 전 점검 (scenarios-v2). 주입·DB 접속·상태 변경 없음.

  python -m v2.preflight [id ...]            # env·경로·Git Bash 변환만 (네트워크·Docker 안 씀)
  python -m v2.preflight --docker [id ...]   # + 컨테이너 존재·실행·ID, Zeek netns 가 현재 backend 인지, 이미지
  python -m v2.preflight --http [id ...]     # + 앱에 무해한 GET 몇 건(index, S1A 파라미터, F1A 경로 인증 여부)

id 를 안 주면 전체. --http 요청도 nginx 로그에 남으니 측정 구간 **밖에서** 돌린다.
비밀값(DB_PASSWORD 등)은 있는지만 보고 값은 출력하지 않는다. 결과: OK / WARN / FAIL, FAIL 이 있으면 rc=1.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

from v2.registry import SCENARIO_REGISTRY_V2

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# 시나리오별로 야간 실행에서 반드시 줘야 했던 env (기본값이 측정 PC 에서 틀린 것들).
NEEDS = {
    "s1_a_input_attack": ["S1A_BASE_URL", "S1A_PARAM"],
    "s1_b_recon_scan": ["S1B_BASE_URL"],
    "s1_c_login_bruteforce": ["S1C_BASE_URL", "S1C_LOGIN_PATH", "S1C_LOGIN_ID"],
    "s1_d_file_scrape": ["S1D_BASE_URL", "S1D_KEYS"],
    "f1_a_cpu_overload": ["F1A_BASE_URL", "F1A_PATHS"],
    "c_b_short_load_spike": ["F1A_BASE_URL", "F1A_PATHS"],
    "c_l_broken_link": ["CL_BASE_URL"],
    "s2_d_internal_recon": ["S2D_HOSTS"],
    "f3_a_bad_image_deploy": ["V2_COMPOSE_DIR", "F3A_BACKUP_DIR"],
    "f3_b_bad_env_config": ["V2_COMPOSE_DIR", "V2_COMPOSE_FILES", "F3A_BACKUP_DIR"],
    "c_h_admin_backup": ["CH_BACKUP_DIR"],
    "f2_c_db_pool_exhaustion": ["SCEN_PGDATABASE", "SCEN_PGADMIN", "SCEN_PGUSER",
                                "SCEN_EXPECTED_SYSTEM_ID", "SCEN_CONFIRM_TARGET"],
    "s2_e_db_bulk_read": ["SCEN_PGDATABASE", "SCEN_PGUSER", "SCEN_EXPECTED_SYSTEM_ID",
                          "SCEN_CONFIRM_TARGET"],
    "s2_c_data_exfil": ["DB_PASSWORD", "V2_COMPOSE_DIR", "V2_COMPOSE_FILES"],
    "c_a_authorized_transfer": ["DB_PASSWORD", "V2_COMPOSE_DIR", "V2_COMPOSE_FILES"],
    "c_c_blocked_attack": ["CC_BASE_URL"],
    "c_e_password_mistype": ["CE_BASE_URL", "V2_TRAFFIC_GEN", "S1C_LOGIN_ID"],
    "c_g_jvm_normal_memory": ["CG_BASE_URL", "V2_TRAFFIC_GEN"],
    "c_n_aiops_self_load": ["CN_REPLAY_EXPR", "CN_REPLAY_FOR", "CN_REPLAY_START", "CN_REPLAY_END",
                            "CN_REPLAY_URL"],
}
SECRET = {"DB_PASSWORD"}
COMMON = ["V2_WORK_DIR"]
# 값이 'URL 경로'여야 하는 env — Git Bash(MSYS)는 '/api/..' 를 'C:/Program Files/Git/api/..' 로 바꾼다.
URL_PATH_ENVS = ("S1A_PATH", "S1C_LOGIN_PATH", "S1D_PREFIX", "CC_AUTH_PATH", "CE_LOGIN_PATH", "CG_PREFIX")
LIST_PATH_ENVS = ("F1A_PATHS",)
KEY_ENVS = ("S1D_KEYS", "CG_KEYS")          # 공개 도감 이미지(nongsaro_img) 키만
USER_DATA_KEY = re.compile(r"(^|/)journal/")
EXPECTED = {"S1A_PARAM": "loginId", "S1C_LOGIN_PATH": "/api/v1/auth/login"}
CONTAINERS = ("leafy-backend", "leafy-frontend", "leafy-minio", "network-observer-zeek")
SINKS = ("s2-sink-a", "s2-sink-b")


def _ids(selected):
    known = [r["id"] for r in SCENARIO_REGISTRY_V2]
    known += [i for i in NEEDS if i not in known]     # 다른 브랜치에서 들어올 id(S1-d 등)
    bad = [i for i in selected if i not in known]
    if bad:
        raise SystemExit(f"알 수 없는 id: {bad}")
    return selected or known


def check_env(env, ids, which=None) -> list[tuple[str, str, str]]:
    """순수 점검: (level, name, detail). 비밀값은 '있음/없음'만."""
    import shutil
    out = []
    # watchdog·사이드카 정리는 호스트 `sh` 를 부른다(Windows 는 Git 의 usr\bin 이 PATH 에 있어야 함).
    sh = (which or shutil.which)("sh")
    out.append(("OK", "sh", sh) if sh else ("FAIL", "sh", "PATH 에 없음 — watchdog·사이드카 정리가 실패한다"))
    if env.get("MSYSTEM"):
        out.append(("FAIL", "shell", f"Git Bash(MSYSTEM={env['MSYSTEM']}) — 경로 env 가 Windows 경로로 바뀐다. "
                                     "PowerShell 에서 실행"))
    names = sorted({n for i in ids for n in NEEDS.get(i, [])} | set(COMMON))
    for n in names:
        v = env.get(n)
        if not v:
            out.append(("FAIL", n, "없음 (기본값이 측정 PC 에서 맞지 않음)"))
        elif n in SECRET:
            out.append(("OK", n, "설정됨(값 출력 안 함)"))
        elif n in KEY_ENVS:
            continue                                   # 아래 키 점검에서 개수만 보인다
        elif n in EXPECTED and v != EXPECTED[n]:
            out.append(("WARN", n, f"{v!r} — 야간 실행 확정값은 {EXPECTED[n]!r}"))
        else:
            out.append(("OK", n, v))
    for n in URL_PATH_ENVS:
        v = env.get(n)
        if v and (not v.startswith("/") or re.match(r"^[A-Za-z]:", v) or "Program Files" in v):
            out.append(("FAIL", n, f"{v!r} — URL 경로가 아님(Git Bash 경로 변환 의심)"))
    for n in LIST_PATH_ENVS:
        bad = [p for p in (env.get(n) or "").split(",") if p and not p.startswith("/")]
        if bad:
            out.append(("FAIL", n, f"URL 경로가 아닌 항목 {bad}"))
    for n in KEY_ENVS:
        keys = [k for k in (env.get(n) or "").split(",") if k]
        if any(USER_DATA_KEY.search(k) for k in keys):
            out.append(("FAIL", n, "journal(사용자 데이터) 키 포함 — 공개 nongsaro_img 키만"))
        elif keys:
            out.append(("OK", n, f"{len(keys)}개"))
    wd = env.get("V2_WORK_DIR")
    if wd and os.path.abspath(wd).startswith(_REPO + os.sep):
        out.append(("FAIL", "V2_WORK_DIR", "저장소 안 — 저장소 밖 폴더로"))
    files = [f for f in (env.get("V2_COMPOSE_FILES") or "").split(",") if f]
    cdir = env.get("V2_COMPOSE_DIR") or _REPO
    for f in files:
        if not os.path.exists(os.path.join(cdir, f)):
            out.append(("FAIL", "V2_COMPOSE_FILES", f"{f} 없음 ({cdir})"))
    # split 은 기본 + hostdb·remote-logs·remote-metrics 4개가 최소. scratch(F1-d)·backend-metrics(F2-e) 같은
    # 추가 오버레이는 그 위에 붙는다.
    if files and len(files) < 4:
        out.append(("WARN", "V2_COMPOSE_FILES", f"{len(files)}개 — split 은 오버레이 포함 최소 4개"))
    tg = env.get("V2_TRAFFIC_GEN")
    if tg and not os.path.exists(tg):
        out.append(("FAIL", "V2_TRAFFIC_GEN", f"{tg} 없음"))
    if any(i in ids for i in ("c_e_password_mistype", "c_g_jvm_normal_memory")):
        acc = env.get("CE_ACCOUNTS") or os.path.join(wd or "", "bg_traffic", "accounts.json")
        out.append(("OK" if os.path.exists(acc) else "FAIL", "accounts.json",
                    acc if os.path.exists(acc) else f"{acc} 없음 — traffic_gen --setup 5 --dir <그 폴더>"))
    return out


def _inspect(name):
    r = subprocess.run(["docker", "inspect", name], capture_output=True, text=True, check=False)
    return json.loads(r.stdout)[0] if r.returncode == 0 else None


def zeek_netns_level(zeek, backend) -> tuple[str, str]:
    """Zeek 가 지금 backend 컨테이너의 netns 를 보는지(backend 재생성 뒤 옛 netns 에 남는 문제)."""
    mode = (zeek or {}).get("HostConfig", {}).get("NetworkMode", "")
    if not zeek or not backend:
        return "FAIL", "zeek 또는 backend 없음"
    if mode in (f"container:{backend['Id']}", f"container:{backend['Name'].lstrip('/')}"):
        return "OK", f"{mode[:22]}…"
    return "FAIL", f"{mode[:22]}… ≠ backend {backend['Id'][:12]} — docker restart network-observer-zeek"


def check_docker(ids, inspect=_inspect) -> list[tuple[str, str, str]]:
    out, seen = [], {}
    for c in CONTAINERS:
        info = seen[c] = inspect(c)
        ok = bool(info) and info["State"]["Running"]
        out.append(("OK" if ok else "FAIL", c, info["Id"][:12] if info else "없음"))
    level, detail = zeek_netns_level(seen["network-observer-zeek"], seen["leafy-backend"])
    out.append((level, "zeek netns", detail))
    net_ids = {"s2_b_c2_beacon", "s2_c_data_exfil", "c_a_authorized_transfer", "c_j_allowed_external_call",
               "s2_d_internal_recon"}
    if net_ids & set(ids):
        img = subprocess.run(["docker", "image", "inspect", os.getenv("V2_NET_IMAGE", "s2-sender:latest")],
                             capture_output=True, check=False).returncode == 0
        out.append(("OK" if img else "FAIL", "sender image", "있음" if img else "없음 — scenarios/network 에서 빌드"))
        for s in SINKS:
            info = inspect(s)
            ips = [n.get("IPAddress") for n in (info or {}).get("NetworkSettings", {}).get("Networks", {}).values()]
            out.append(("OK" if info and info["State"]["Running"] else "WARN", s,
                        f"{info['Id'][:12]} ip={ips}" if info else "없음(S2-c·C-a 는 스스로 올림, S2-b·C-j 는 먼저 올려야 함)"))
    return out


def _get(url, timeout=5):
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"}),
                                    timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:  # noqa: BLE001
        return 0


def check_http(env, ids, get=_get) -> list[tuple[str, str, str]]:
    out = []
    bases = sorted({env[n] for i in ids for n in NEEDS.get(i, []) if n.endswith("_BASE_URL") and env.get(n)})
    for b in bases:
        s = get(b.rstrip("/") + "/index.html")
        out.append(("OK" if s == 200 else "FAIL", f"GET {b}/index.html", str(s)))
    if "s1_a_input_attack" in ids and env.get("S1A_BASE_URL"):
        path = env.get("S1A_PATH", "/api/v1/auth/check-login-id")
        s = get(f"{env['S1A_BASE_URL'].rstrip('/')}{path}?{env.get('S1A_PARAM', 'login_id')}=preflight01")
        out.append(("OK" if 200 <= s < 300 else "FAIL", "S1A 경로·파라미터", f"{s} (400 이면 S1A_PARAM 오류)"))
    if any(i in ids for i in ("f1_a_cpu_overload", "c_b_short_load_spike")) and env.get("F1A_BASE_URL"):
        for p in [p for p in (env.get("F1A_PATHS") or "").split(",") if p]:
            s = get(env["F1A_BASE_URL"].rstrip("/") + p)
            out.append(("OK" if 200 <= s < 400 else "FAIL", f"F1A {p}",
                        f"{s} (401/403 이면 인증 필요 경로 — CPU 대신 401 만 생긴다)"))
    return out


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="v2.preflight", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("ids", nargs="*")
    p.add_argument("--docker", action="store_true")
    p.add_argument("--http", action="store_true")
    a = p.parse_args(argv)
    ids = _ids(a.ids)
    rows = check_env(os.environ, ids)
    if a.docker:
        rows += check_docker(ids)
    if a.http:
        rows += check_http(os.environ, ids)
    for level, name, detail in rows:
        print(f"{level:<4} {name:<28} {detail}")
    fails = sum(1 for r in rows if r[0] == "FAIL")
    print(f"\nFAIL {fails} / WARN {sum(1 for r in rows if r[0] == 'WARN')} / 전체 {len(rows)}")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
