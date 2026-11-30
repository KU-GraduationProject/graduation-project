"""
LLM 출력 허용 값의 단일 정의.

출력 스키마(schemas/llm_output.py), Ollama format 스키마, v2 프롬프트, 주기 스캔 프롬프트,
수동 승인 제안(schemas/remediation_plan.py)이 모두 여기서 가져간다. Remediation 정책 파일
(aiops/policy/remediation_policy.yml)에 같은 이름이 정의돼 있는지는 tests/test_action_types.py
가 확인한다 — 두 서비스는 빌드 컨텍스트가 달라 같은 파일을 import 할 수 없기 때문이다.

허용 목록은 Notion「remediation 모듈 수정방안」의 action_type별 조치 위험도 표 1차 범위다.
이름을 허용한다고 실행기가 생기지는 않는다 — 실행 여부는 Controller 정책이 정한다.
  - 2차 조치(BLOCK_EGRESS, REVOKE_SESSION, DISABLE_FEATURE 등)는 LLM 이 고를 수 없다.
  - 정책 선행 단계(CAPTURE, BACKUP_DB)와 사람 요청(UNLOCK_ACCOUNT, ENABLE_FEATURE)도 고를 수 없다.
  - SCALE 은 실행기가 없어(remediation_policy.yml unsupported) 고를 수 없다.
"""

# 1차 조치 10개. 순서는 프롬프트 표기 순서다.
ACTION_TYPES = ("NONE", "NOTIFY", "THROTTLE", "RESTART", "PAUSE", "ISOLATE",
                "KILL_SESSIONS", "LOCK_ACCOUNT", "RECREATE", "ROLLBACK")

# 시스템을 바꾸지 않는 조치 — 대상이 없어야 한다.
NO_TARGET_ACTIONS = ("NONE", "NOTIFY")

# 조치 대상은 고정 목록이 아니다. Remediation 실행기는 경보의 관측 identity target 하나만 받으므로
# (docs/llm/REMEDIATION_INTERFACE.md §3) 프롬프트마다 "관측 target + 증거에 있는 계정" 을 후보로 만든다.
# 어느 서비스에 어떤 조치가 허용되는지는 Remediation 이 정한다 — 여기서 다시 정의하지 않는다.
TARGET_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"

# 계정 대상(LOCK_ACCOUNT)은 "account:<관측된 계정 ID>" 로 쓴다. 실제 잠글 수 있는 계정은
# Controller 의 운영자 allowlist(remediation-app-api account_allowlist)가 다시 제한한다.
# 로그에서 온 값이라 신뢰하지 않는다 — 이 형식이 아니면 후보로 쓰지 않는다.
ACCOUNT_TARGET_PREFIX = "account:"
ACCOUNT_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"
# 출력 스키마의 대상 형식: 관측 target 이름 또는 account:<id>. 이 밖의 문자열(공백·경로·제어문자)은 분석 무효다.
TARGET_PATTERN = r"^(?:account:[A-Za-z0-9][A-Za-z0-9_-]{0,127}|[A-Za-z0-9][A-Za-z0-9_.-]{0,127})$"

INCIDENT_CLASSES = ("attack", "failure", "benign")

THREAT_LEVELS = ("low", "medium", "high", "critical")

# ─── 2차 조치: 권장 전용 (#109) ───────────────────────────────────────────────
# 설계안 2차 action_type. LLM 이 고를 수 있지만 Remediation /action 으로 보내지 않는다 — 분리 환경에서
# 대상 쪽 준비(앱 관리자 API·nginx 관리 include·MinIO 앱 계정·호스트 워커·비공개 대상 설정)가 없어
# 실행할 수 없기 때문이다. 파서가 검증한 뒤 NOTIFY 로 보내고 권장 조치·파라미터를 기록한다
# (평가의 이상 조치 채점용). #89 활성화가 끝나면 준비된 조치부터 실행 제안으로 다시 연결한다.
# 정책 선행 단계(CAPTURE·BACKUP_DB)·정책 조사형(SET_LOG_LEVEL·PACKET_CAPTURE·SILENCE_ALERT)·
# 사건 기록(RECORD_INCIDENT)·사람 요청과 복구 조치는 설계상 LLM 이 고르지 않는다.
RECOMMEND_ACTIONS = ("BLOCK_EGRESS", "BLOCK_PATH", "RATE_LIMIT", "MAINTENANCE_MODE", "REVOKE_SESSION",
                     "DISABLE_FEATURE", "DISABLE_DB_ROLE", "RESTRICT_BUCKET", "DISABLE_KEY",
                     "RESTART_HOST_SVC", "CLEAN_DISK")
LLM_ACTION_TYPES = ACTION_TYPES + RECOMMEND_ACTIONS

# 관측 identity (service, runtime) 별로 의미 있는 2차 조치. 설계안 실행기 표의 대상 기준이다.
# runtime 만 맞으면 되는 조치는 service 를 "*" 로 둔다.
RECOMMEND_SCOPE = {
    ("frontend", "container"): ("BLOCK_PATH", "RATE_LIMIT", "MAINTENANCE_MODE"),
    ("backend", "container"): ("BLOCK_EGRESS", "REVOKE_SESSION", "DISABLE_FEATURE"),
    ("minio", "container"): ("RESTRICT_BUCKET", "DISABLE_KEY"),
    ("db", "container"): ("DISABLE_DB_ROLE",),
    ("db", "host"): ("DISABLE_DB_ROLE", "RESTART_HOST_SVC"),
    ("*", "host"): ("CLEAN_DISK",),
}

# 조치별 action_parameters 허용 키와 타입 (Remediation 실행기 validate_parameters 의 이름과 같다).
# 키가 모두 있어야 하고 값은 프롬프트 후보 중 하나여야 한다. 1차 조치의 실행 세부값은 정책이 정하므로
# LLM 이 보내지 않는다. BLOCK_EGRESS 의 flow_id 는 사건 fingerprint 라 실행 연결 때 Pipeline 이 채운다.
# DISABLE_FEATURE·RESTRICT_BUCKET·DISABLE_KEY 는 현재 관측에서 값을 얻을 출처가 없어 후보가 생기지 않는다.
ACTION_PARAMETERS = {
    "BLOCK_EGRESS": {"destination_ip": str, "destination_port": int, "protocol": str},
    "BLOCK_PATH": {"path": str},
    "RATE_LIMIT": {"path": str, "burst": int},
    "MAINTENANCE_MODE": {},
    "REVOKE_SESSION": {"account_id": str},
    "DISABLE_FEATURE": {"feature_id": str},
    "DISABLE_DB_ROLE": {"role_id": str},
    "RESTRICT_BUCKET": {"bucket": str},
    "DISABLE_KEY": {"resource": str},
    "RESTART_HOST_SVC": {},
    "CLEAN_DISK": {},
}
# 정책이 정한 RATE_LIMIT burst 후보 (Remediation 범위 1~100). 관측 값이 아니라 근거 ID 가 필요 없다.
RATE_LIMIT_BURSTS = (10, 20, 50)
# nginx 실행기의 경로 형식 (edge_storage_host.ROUTE 와 같다)
ROUTE_PATTERN = r"^/[A-Za-z0-9/_-]{0,200}$"
