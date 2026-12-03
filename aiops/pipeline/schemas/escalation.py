"""
조치 상한 정책 (escalation policy, #122).

LLM 이 저위협·비파괴 상황에서 ISOLATE·RESTART·RECREATE 같은 고위험 조치를 고르는 과잉대응을 파서 단계에서
막는다. 상한의 근거는 LLM 이 쓴 값이 아니라 pipeline 이 관측 입력에서 결정적으로 계산한 신호
(prompt/builder_v2.evidence_profile)다 — LLM 의 threat_level 정확도(0.2)로는 LLM 자신의 위협도를 상한 근거로
쓸 수 없기 때문이다. 시나리오 이름·정답은 모른다.

걸리면 NOTIFY 로 낮추고 사람에게 넘긴다. NONE 으로 바꾸지 않는다(판단을 지운 것이 아니라 보류한 것).
낮추기 전 조치는 proposed_action 에, 사유는 cap_reason 에 남긴다. 분석 자체는 유효하다.

규칙 (차례로 검사, 하나라도 걸리면 끝):
  1 benign_class_caps_action           incident_class=benign 인데 NONE·NOTIFY 밖의 조치
  2 low_threat_caps_action             threat_level=low 인데 NONE·NOTIFY 밖의 조치
  3 isolate_requires_outbound_evidence ISOLATE·PAUSE 인데 컨테이너 자신의 수상한 outbound 증거가 없음
  4 restart_requires_degradation_evidence RESTART·RECREATE·ROLLBACK 인데 서비스 실패·저하 증거가 없음
1·2 는 LLM 출력만 보므로 항상 적용한다. 3·4 는 evidence_profile 이 있을 때만(legacy 프롬프트·옛 픽스처는 None).
신호가 "모름"(수집 실패)이면 거짓이라 고위험 조치는 NOTIFY 로 떨어진다 — 증거가 없을 때 사람에게 넘기는 것이 맞고,
과소대응 지표로 드러나므로 숨겨지지 않는다.

THROTTLE·LOCK_ACCOUNT·KILL_SESSIONS 는 이번에 상한을 두지 않는다 (되돌릴 수 있거나 시간 제한이 있고,
측정에서 과잉대응의 주범은 RESTART·RECREATE·ISOLATE 였다).
"""

from __future__ import annotations

from schemas.actions import NO_TARGET_ACTIONS

# builder 가 계산해 넘기는 관측 신호 이름. 전부 bool.
EVIDENCE_SIGNALS = ("service_degraded", "outbound_suspicious", "resource_pressure")

ISOLATING_ACTIONS = ("ISOLATE", "PAUSE")
RESTARTING_ACTIONS = ("RESTART", "RECREATE", "ROLLBACK")

CAP_REASONS = ("benign_class_caps_action", "low_threat_caps_action",
               "isolate_requires_outbound_evidence", "restart_requires_degradation_evidence")


def cap_reason(action: str, incident_class: str, threat_level: str, evidence_profile: dict | None) -> str | None:
    """상한에 걸리는 사유 코드. 걸리지 않으면 None."""
    if action in NO_TARGET_ACTIONS:
        return None
    if incident_class == "benign":
        return "benign_class_caps_action"
    if threat_level == "low":
        return "low_threat_caps_action"
    if evidence_profile is None:
        return None
    if action in ISOLATING_ACTIONS and not evidence_profile.get("outbound_suspicious"):
        return "isolate_requires_outbound_evidence"
    if action in RESTARTING_ACTIONS and not evidence_profile.get("service_degraded"):
        return "restart_requires_degradation_evidence"
    return None


def apply_cap(result, evidence_profile: dict | None):
    """
    대상 검증을 통과한 1차 조치 LLMAnalysisResult -> 상한이 반영된 결과 (예외 없음).
    NOTIFY 는 대상을 갖지 않으므로 action_targets·target_evidence 를 비운다. target_validation 은 대상 검증
    결과 그대로 둔다(대상은 맞았고 조치만 보류한 것이라, 채점의 대상 지표가 계속 계산된다).
    """
    reason = cap_reason(result.action_type, result.incident_class, result.threat_level, evidence_profile)
    if reason is None:
        return result
    return result.model_copy(update={
        "proposed_action": result.action_type, "action_type": "NOTIFY",
        "action_targets": [], "target_evidence": [], "cap_reason": reason,
    })
