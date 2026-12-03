"""
대상별 실행 가능 1차 조치 (#123).

"어느 대상에 어떤 조치가 가능한가" 의 단일 소스는 Controller 의 target bindings
(REMEDIATION_TARGET_BINDINGS_PATH, aiops/remediation/executor/identity.py 가 읽는 파일)다. pipeline 은 같은 파일을
읽기 전용으로 읽어 identity 별 허용 조치만 꺼낸다 — container_id·image_id·agent_url 등 다른 필드는 읽지 않는다.
코드에 서비스별 조치 표를 다시 쓰지 않는다 (schemas/actions.py 의 원칙).

- 경로가 비어 있으면 None 을 돌려준다 = 기능 꺼짐 (프롬프트·출력 스키마는 지금처럼 1차 조치 전부).
- 파일이 있으면 바인딩에 없는 대상은 Docker 조치가 전부 빠진다 (fail closed). 파일이 깨졌으면 바인딩 0개로 본다.
- 허용 조치 = {NONE, NOTIFY}
            + container: bindings[identity].container.actions ∩ DOCKER_ACTIONS
            + host:      KILL_SESSIONS (HOST_NOTE 와 같다; 호스트 DB 연결 정리)
            + LOCK_ACCOUNT 는 계정 후보가 있을 때만 (호출자가 target_values 로 판단)
  복구용(UNPAUSE·RECONNECT·UNTHROTTLE)은 LLM 조치가 아니라 빠진다.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from identity import FIELDS, UNKNOWN
from schemas.actions import ACTION_TYPES, NO_TARGET_ACTIONS

logger = logging.getLogger("pipeline.executable")

# 바인딩이 줄 수 있는 1차 조치 (Docker 실행기). 나머지 1차 조치는 대상 종류로 정해진다.
DOCKER_ACTIONS = ("THROTTLE", "RESTART", "PAUSE", "ISOLATE", "RECREATE", "ROLLBACK")
HOST_ACTIONS = ("KILL_SESSIONS",)
IDENTITY_KEYS = FIELDS[:5]   # site, service, runtime, target, source — Controller 가 대조하는 다섯 필드


def _identity_key(identity: dict) -> tuple | None:
    values = tuple(identity.get(k) for k in IDENTITY_KEYS)
    if any(not isinstance(v, str) or not v or v == UNKNOWN for v in values):
        return None
    return values


def load_bindings(path: str | None) -> dict | None:
    """
    바인딩 파일 -> {identity 5-tuple: frozenset(허용 Docker 조치)}. 경로가 비면 None (기능 꺼짐).
    JSON 또는 YAML(JSON 은 YAML 의 부분집합이라 yaml 로 읽는다). 깨진 파일·형식은 빈 dict (fail closed).
    """
    if not path:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8")
        try:
            doc = json.loads(text)
        except ValueError:
            import yaml
            doc = yaml.safe_load(text)
    except Exception as e:
        logger.warning("[Executable] 대상 바인딩을 읽지 못함(%r) — 실행 가능 조치 없음으로 본다", e)
        return {}
    out = {}
    for binding in (doc or {}).get("bindings") or [] if isinstance(doc, dict) else []:
        if not isinstance(binding, dict):
            continue
        key = _identity_key(binding.get("identity") or {})
        actions = (binding.get("container") or {}).get("actions") or []
        if key is None or key in out:   # 모호한 중복 바인딩은 Controller 가 거부한다 — 여기서도 믿지 않는다
            if key is not None:
                out[key] = frozenset()
            continue
        out[key] = frozenset(a for a in actions if a in DOCKER_ACTIONS)
    return out


def allowed_actions(identity, bindings: dict | None, account_candidates: bool = False) -> tuple | None:
    """
    identity(ObservationIdentity | dict | None) 에 허용되는 1차 조치. bindings 가 None 이면 None (제한 없음).
    순서는 ACTION_TYPES 의 표기 순서를 따른다 (프롬프트 ACTION GUIDE 순서).
    """
    if bindings is None:
        return None
    ident = identity.to_dict() if hasattr(identity, "to_dict") else dict(identity or {})
    allowed = set(NO_TARGET_ACTIONS)
    if ident.get("runtime") == "host":
        allowed.update(HOST_ACTIONS)
    else:
        key = _identity_key(ident)
        allowed.update(bindings.get(key, frozenset()) if key else ())
    if account_candidates:
        allowed.add("LOCK_ACCOUNT")
    return tuple(a for a in ACTION_TYPES if a in allowed)


def apply_executable(result, allowed_actions):
    """
    허용 밖 1차 조치를 NOTIFY 로 낮춘다 (파서의 이중 안전장치 — 스키마 enum 이 먼저 막는다).
    allowed_actions 가 None 이면 그대로. 낮추면 proposed_action 과 cap_reason="action_not_executable:<조치>" 를 남긴다.
    """
    if allowed_actions is None or result.action_type in allowed_actions or result.action_type in NO_TARGET_ACTIONS:
        return result
    return result.model_copy(update={
        "proposed_action": result.action_type, "action_type": "NOTIFY", "action_targets": [],
        "target_evidence": [], "cap_reason": f"action_not_executable:{result.action_type}"})
