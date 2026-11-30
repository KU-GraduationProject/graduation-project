"""
scenarios-v2 앱 사용자 요청 보조 — 전용 테스트 계정으로 로그인해 앱 기능을 정상 경로로 호출한다.

F1-d(사진 업로드)·F2-d(식물 인식)는 장애 중 "실제 사용자 요청이 실패한다"는 부작용이 증거다.
배경 트래픽(traffic_gen)은 업로드가 드물고 식물 인식은 아예 부르지 않아, 장애 구간에 같은 기능을
정상 사용자처럼 주기적으로 호출한다.

자기신고 없음: 요청 내용은 정상 사용자 요청과 같다(작은 PNG 1장, 중립 파일명). 정답 암시 문자열 없음.
비밀번호는 파일(V2_APP_PASSWORD_FILE)로만 받고 어디에도 출력하지 않는다. 계정은 전용 테스트 계정만.

순수 로직(PNG·multipart·토큰·일정)은 단위 테스트, HTTP 호출은 측정 PC — UNVERIFIED.
"""

from __future__ import annotations

import json
import os
import random
import secrets
import struct
import zlib

BASE_URL = os.getenv("V2_APP_BASE_URL", "http://localhost:80")
LOGIN_PATH = os.getenv("V2_APP_LOGIN_PATH", "/api/v1/auth/login")
LOGIN_ID = os.getenv("V2_APP_LOGIN_ID", "")            # 전용 테스트 계정(실사용자 금지)
PASSWORD_FILE = os.getenv("V2_APP_PASSWORD_FILE", "")  # 비밀번호 한 줄짜리 파일(저장소 밖)
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def small_png(seed: int = 0) -> bytes:
    """64x64 단색 PNG(사진 업로드 대용). seed 마다 색이 달라 같은 파일이 반복되지 않는다."""
    rng = random.Random(seed)
    w = h = 64
    px = bytes(rng.randrange(256) for _ in range(3))
    raw = b"".join(b"\x00" + px * w for _ in range(h))

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def multipart(field: str, filename: str, content: bytes, ctype: str = "image/png") -> tuple[bytes, str]:
    b = "----form" + secrets.token_hex(8)
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: {ctype}\r\n\r\n").encode() + content + f"\r\n--{b}--\r\n".encode()
    return body, f"multipart/form-data; boundary={b}"


def find_token(d):
    """로그인 응답에서 액세스 토큰(traffic_gen 과 같은 규칙)."""
    if isinstance(d, dict):
        for k in ("accessToken", "access_token", "token"):
            if isinstance(d.get(k), str):
                return d[k]
        for v in d.values():
            t = find_token(v)
            if t:
                return t
    return None


def request_offsets(duration_seconds: int, interval_seconds: float) -> list[float]:
    """duration 동안 interval 간격 요청 시각(초). 첫 요청은 0초."""
    if duration_seconds < 1 or interval_seconds <= 0:
        raise ValueError("duration_seconds >= 1, interval_seconds > 0")
    n = max(1, int(duration_seconds // interval_seconds))
    return [i * interval_seconds for i in range(n)]


def require_credentials(login_id: str | None = None, password_file: str | None = None) -> None:
    login_id = LOGIN_ID if login_id is None else login_id
    password_file = PASSWORD_FILE if password_file is None else password_file
    if not login_id or not password_file:
        raise ValueError("V2_APP_LOGIN_ID·V2_APP_PASSWORD_FILE(전용 테스트 계정) 필요")


# --------------------------------------------------------------------------- #
# HTTP 런타임 (측정 PC — UNVERIFIED)
# --------------------------------------------------------------------------- #

def _post(url: str, data: bytes, ctype: str, token: str | None = None, timeout: float = 30.0):
    import urllib.error
    import urllib.request
    h = {"User-Agent": UA, "Accept": "*/*", "Content-Type": ctype}
    if token:
        h["Authorization"] = "Bearer " + token
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method="POST"),
                                    timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception:  # noqa: BLE001 — 연결 실패·타임아웃은 상태 0
        return 0, b""


def login(base_url: str = BASE_URL, login_id: str | None = None,
          password_file: str | None = None) -> str:
    login_id = LOGIN_ID if login_id is None else login_id
    password_file = PASSWORD_FILE if password_file is None else password_file
    require_credentials(login_id, password_file)
    with open(password_file, encoding="utf-8") as fh:
        password = fh.readline().strip()
    st, payload = _post(base_url + LOGIN_PATH,
                        json.dumps({"login_id": login_id, "password": password}).encode(),
                        "application/json")
    try:
        tok = find_token(json.loads(payload)) if 200 <= st < 300 else None
    except ValueError:
        tok = None
    if not tok:
        raise RuntimeError(f"테스트 계정 로그인 실패(status={st})")  # 비밀번호·응답 본문은 출력하지 않는다
    return tok


def drive_uploads(path: str, field: str, duration_seconds: int, interval_seconds: float,
                  token: str, base_url: str = BASE_URL, seed: int = 0) -> list[int]:
    """duration 동안 interval 마다 PNG 1장을 multipart 로 올리고 상태 코드 목록을 돌려준다."""
    import time
    t0 = time.monotonic()
    statuses = []
    for i, off in enumerate(request_offsets(duration_seconds, interval_seconds)):
        time.sleep(max(0.0, t0 + off - time.monotonic()))
        body, ct = multipart(field, f"IMG_{random.Random(seed + i).randrange(1000, 9999)}.png",
                             small_png(seed + i))
        st, _ = _post(base_url + path, body, ct, token)
        statuses.append(st)
    return statuses
