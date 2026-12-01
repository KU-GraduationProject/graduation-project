"""
2차 조치(권장 전용) 후처리 검증 (#109).

프롬프트 조립(prompt/builder_v2.py)이 관측 identity 와 현재 증거로 action_candidates
({조치: {파라미터: {값: [근거 증거 ID]}}})를 만들고, LLM 은 그중 하나를 action_parameters 와 함께 고른다.
여기서는 다음을 모두 만족해야 권장으로 인정한다:
  - 조치가 이번 프롬프트에 제공된 후보다
  - 파라미터 키가 조치 정의(schemas/actions.ACTION_PARAMETERS)와 정확히 같고, 타입이 맞고,
    값이 제공된 후보 중 하나다
  - 값에 근거 증거 ID 가 있으면 그중 하나를 LLM 이 evidence 에 인용했다
  - 대상이 관측 target 이다 (schemas/targets 와 같은 규칙)
통과해도 실행하지 않는다 — NOTIFY 로 보내고 recommended_action·action_parameters 를 남긴다.
실패하면 NOTIFY 로 보내고 파라미터를 비운 뒤 recommendation_reason 을 남긴다. 분석 자체는 유효하다.
(프롬프트에 없는 증거 ID 인용은 이 단계 전에 분석 무효 unknown_evidence:<id> 다.)

사유 코드: action_not_offered, parameter_keys, parameter_type:<k>, parameter_not_offered:<k>,
parameter_evidence_not_cited:<k>, target:<schemas/targets 사유>
"""

from __future__ import annotations

from schemas.actions import ACTION_PARAMETERS
from schemas.targets import _check as target_problem


def _parameter_problem(action: str, parameters, evidence: list, offered: dict | None) -> str | None:
    if offered is None:
        return "action_not_offered"
    spec = ACTION_PARAMETERS[action]
    if not isinstance(parameters, dict) or set(parameters) != set(spec) or set(offered) != set(spec):
        return "parameter_keys"
    cited = set(evidence)
    for key, kind in spec.items():
        value = parameters[key]
        if type(value) is not kind:          # bool 은 int 로 치지 않는다
            return f"parameter_type:{key}"
        if value not in offered[key]:
            return f"parameter_not_offered:{key}"
        ids = offered[key][value]
        if ids and not cited & set(ids):
            return f"parameter_evidence_not_cited:{key}"
    return None


def validate_recommendation(result, target_values: dict | None, action_candidates: dict | None):
    """2차 조치를 고른 LLMAnalysisResult -> NOTIFY 결과 (예외 없음)."""
    action = result.action_type
    reason = _parameter_problem(action, result.action_parameters, result.evidence,
                                (action_candidates or {}).get(action))
    if reason is None:
        problem = target_problem(action, result.action_targets,
                                 list(dict.fromkeys(result.target_evidence)), target_values or {})
        reason = f"target:{problem}" if problem else None
    update = {"proposed_action": action, "action_type": "NOTIFY", "action_targets": [], "target_evidence": [],
              "target_validation": "not_applicable"}
    if reason:
        update.update(action_parameters={}, recommendation_reason=reason)
    else:
        update.update(recommended_action=action)
    return result.model_copy(update=update)
