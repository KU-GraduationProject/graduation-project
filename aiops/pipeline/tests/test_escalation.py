"""
조치 상한 정책 (schemas/escalation.py, prompt/builder_v2.evidence_profile, #122).

- 관측 신호는 입력(로그·메트릭·네트워크·룰 식·경보 라벨)에서만 계산되고, 수집 실패는 거짓이다.
- 상한에 걸리면 NOTIFY + proposed_action + cap_reason. 분석은 유효하다. NONE 으로 바꾸지 않는다.
- evidence_profile 이 없으면(legacy·옛 픽스처) benign·low 규칙만 적용된다.
- LLM 이 cap_reason 을 보내도 버린다. 2차 권장 조치 경로는 건드리지 않는다.

실행 (pipeline 디렉터리에서):
    python -m unittest discover -s tests -v
"""

import json
import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from collector.network import NetworkContext  # noqa: E402
from collector.rules import RuleContext  # noqa: E402
from prompt.builder_v2 import (DEGRADED_LINES_MIN, ESCALATION_RULES, PromptBuilderV2,  # noqa: E402
                               evidence_profile)
from schemas.escalation import CAP_REASONS, apply_cap, cap_reason  # noqa: E402
from schemas.llm_output import LLMAnalysisResult, parse_analysis  # noqa: E402

T0 = 1795996800.0   # 2026-11-30T00:00:00Z
START = datetime(2026, 11, 30, tzinfo=timezone.utc)


def log(i, **rec):
    return {"ts": T0 + i, "labels": {"service": "backend", "log_format": "json"}, "line": json.dumps(rec)}


def series(name, values):
    return {name: [{"metric": {"name": "leafy-backend"},
                    "values": [{"t": T0 + 10 * i, "v": v} for i, v in enumerate(values)]}]}


def rule(expr):
    return RuleContext(name="X", source="prometheus", expr=expr)


class FakePolicy:
    def evaluate(self, event):
        ok = event.get("dst_service") == "db"
        return SimpleNamespace(authorized=ok, applicable=True)


def network(events):
    return NetworkContext(service="backend", start=START, end=START, events=tuple(events))


def profile(**kw):
    args = {"alert_labels": {}, "rule": None, "metrics": {}, "logs": [], "network": None, "policy": None}
    args.update(kw)
    return evidence_profile(**args)


class EvidenceProfileTest(unittest.TestCase):
    def test_empty_input_is_all_false(self):
        p = profile()
        self.assertEqual({k: p[k] for k in ("service_degraded", "outbound_suspicious", "resource_pressure")},
                         {"service_degraded": False, "outbound_suspicious": False, "resource_pressure": False})
        self.assertEqual(p["basis"], [])

    def test_5xx_lines_need_minimum_count(self):
        few = [log(i, status="503") for i in range(DEGRADED_LINES_MIN - 1)]
        self.assertFalse(profile(logs=few)["service_degraded"])
        enough = [log(i, status="503") for i in range(DEGRADED_LINES_MIN)]
        p = profile(logs=enough)
        self.assertTrue(p["service_degraded"])
        self.assertIn(f"logs:5xx={DEGRADED_LINES_MIN}", p["basis"])

    def test_4xx_attack_lines_are_not_degradation(self):
        logs = [log(i, status="401", level="WARN", message="[BLOCKED] POST /api/v1/auth/login") for i in range(60)]
        self.assertFalse(profile(logs=logs)["service_degraded"])

    def test_error_with_exception_and_crash_text(self):
        logs = [log(i, level="ERROR", exception_class="java.io.IOException", message="boom")
                for i in range(DEGRADED_LINES_MIN)]
        self.assertTrue(profile(logs=logs)["service_degraded"])
        text = {"ts": T0, "labels": {"service": "backend", "log_format": "text"},
                "line": "java.lang.OutOfMemoryError: Java heap space"}
        self.assertIn("logs:crash_text", profile(logs=[text])["basis"])

    def test_dependency_failure_logs_are_not_degradation(self):
        # 외부 API 로의 connection refused: 이 컨테이너를 재시작해도 안 고쳐지는 의존 장애
        logs = [log(i, level="WARN", message="external api call failed: connection refused") for i in range(10)]
        self.assertFalse(profile(logs=logs)["service_degraded"])

    def test_restart_count_increase_and_memory_ratio(self):
        self.assertTrue(profile(metrics=series("restart_count", [0, 0, 2]))["service_degraded"])
        self.assertFalse(profile(metrics=series("restart_count", [2, 2, 2]))["service_degraded"])
        m = {**series("memory_working_set", [400e6, 490e6]), **series("memory_limit", [512e6, 512e6])}
        p = profile(metrics=m)
        self.assertTrue(p["service_degraded"])
        self.assertTrue(p["resource_pressure"])
        m = {**series("memory_working_set", [380e6]), **series("memory_limit", [512e6])}
        self.assertFalse(profile(metrics=m)["service_degraded"])

    def test_rule_expression_channels(self):
        restarted = rule('max by (name) (changes(aiops_docker_container_restarts_total{name="x"}[10m])) >= 2')
        self.assertTrue(profile(rule=restarted)["service_degraded"])
        scan = rule('count(sum by (v2_dst_ip) (count_over_time({event_type="connection"}[2m]))) > 20')
        p = profile(rule=scan)
        self.assertTrue(p["outbound_suspicious"])
        self.assertFalse(p["service_degraded"])
        cpu = rule('sum(irate(container_cpu_usage_seconds_total{id=~"/docker/.+"}[30s])) > 0.8')
        p = profile(rule=cpu)
        self.assertTrue(p["resource_pressure"])
        self.assertFalse(p["service_degraded"])
        self.assertFalse(p["outbound_suspicious"])
        login = rule('sum(count_over_time({service="backend"} |= "[AUTH] 로그인 실패"[2m])) >= 6')
        self.assertEqual(profile(rule=login)["basis"], [])
        down = rule('up{job="minio"} == 0')
        self.assertTrue(profile(rule=down)["service_degraded"])
        self.assertFalse(profile(rule=rule('sum(up{job="minio"}) > 0'))["service_degraded"])

    def test_alert_dst_label_marks_outbound(self):
        self.assertTrue(profile(alert_labels={"v2_dst_ip": "203.0.113.9"})["outbound_suspicious"])
        self.assertFalse(profile(alert_labels={"category": "security"})["outbound_suspicious"])

    def test_network_violation_from_alert_service_only(self):
        bad = {"src_service": "backend", "dst_service": "unknown", "dst_ip": "203.0.113.9", "dst_port": 4444}
        ok = {"src_service": "backend", "dst_service": "db", "dst_ip": "10.0.0.3", "dst_port": 5432}
        other = {"src_service": "frontend", "dst_service": "unknown", "dst_ip": "203.0.113.9", "dst_port": 4444}
        self.assertTrue(profile(network=network([ok, bad]), policy=FakePolicy())["outbound_suspicious"])
        self.assertFalse(profile(network=network([ok]), policy=FakePolicy())["outbound_suspicious"])
        self.assertFalse(profile(network=network([other]), policy=FakePolicy())["outbound_suspicious"])
        # 정책을 못 읽으면 위반을 판정할 수 없다 → 거짓
        self.assertFalse(profile(network=network([bad]), policy=None)["outbound_suspicious"])

    def test_cpu_peak_is_pressure_only(self):
        p = profile(metrics=series("cpu_usage", [0.1, 2.9]))
        self.assertTrue(p["resource_pressure"])
        self.assertFalse(p["service_degraded"])


def result(action="RESTART", incident_class="failure", threat_level="high", targets=("leafy-backend",)):
    return LLMAnalysisResult(root_cause="x", incident_class=incident_class, action_type=action,
                             action_targets=list(targets), target_evidence=["A1"], threat_level=threat_level,
                             evidence=["A1"], confidence=0.8, target_validation="validated")


DEGRADED = {"service_degraded": True, "outbound_suspicious": False, "resource_pressure": False, "basis": []}
OUTBOUND = {"service_degraded": False, "outbound_suspicious": True, "resource_pressure": False, "basis": []}
NOTHING = {"service_degraded": False, "outbound_suspicious": False, "resource_pressure": False, "basis": []}


class CapRulesTest(unittest.TestCase):
    def test_benign_and_low_cap_regardless_of_profile(self):
        self.assertEqual(cap_reason("ISOLATE", "benign", "high", None), "benign_class_caps_action")
        self.assertEqual(cap_reason("RESTART", "failure", "low", DEGRADED), "low_threat_caps_action")
        self.assertEqual(cap_reason("THROTTLE", "benign", "medium", None), "benign_class_caps_action")
        for action in ("NONE", "NOTIFY"):
            self.assertIsNone(cap_reason(action, "benign", "low", NOTHING))

    def test_isolate_and_pause_need_outbound_evidence(self):
        for action in ("ISOLATE", "PAUSE"):
            self.assertEqual(cap_reason(action, "attack", "high", NOTHING), "isolate_requires_outbound_evidence")
            self.assertEqual(cap_reason(action, "attack", "high", DEGRADED), "isolate_requires_outbound_evidence")
            self.assertIsNone(cap_reason(action, "attack", "high", OUTBOUND))

    def test_restart_family_needs_degradation_evidence(self):
        for action in ("RESTART", "RECREATE", "ROLLBACK"):
            self.assertEqual(cap_reason(action, "failure", "high", NOTHING), "restart_requires_degradation_evidence")
            self.assertIsNone(cap_reason(action, "failure", "medium", DEGRADED))

    def test_rank2_actions_are_not_capped_by_profile(self):
        for action in ("THROTTLE", "LOCK_ACCOUNT", "KILL_SESSIONS"):
            self.assertIsNone(cap_reason(action, "attack", "medium", NOTHING))

    def test_profile_none_skips_evidence_rules(self):
        self.assertIsNone(cap_reason("ISOLATE", "attack", "high", None))
        self.assertIsNone(cap_reason("RESTART", "failure", "high", None))

    def test_apply_cap_downgrades_to_notify_and_keeps_proposal(self):
        r = apply_cap(result("ISOLATE", "attack", "high"), NOTHING)
        self.assertEqual((r.action_type, r.proposed_action, r.cap_reason),
                         ("NOTIFY", "ISOLATE", "isolate_requires_outbound_evidence"))
        self.assertEqual((r.action_targets, r.target_evidence), ([], []))
        self.assertEqual(r.target_validation, "validated")   # 대상은 맞았고 조치만 보류
        self.assertEqual(r.analysis_status, "valid")
        self.assertIn(r.cap_reason, CAP_REASONS)
        kept = apply_cap(result("RESTART", "failure", "medium"), DEGRADED)
        self.assertEqual((kept.action_type, kept.cap_reason, kept.action_targets), ("RESTART", None, ["leafy-backend"]))


GOOD = {"root_cause": "x", "incident_class": "attack", "action_type": "ISOLATE",
        "action_targets": ["leafy-backend"], "target_evidence": ["A1"], "threat_level": "high",
        "evidence": ["A1", "L1"], "confidence": 0.8}
TARGETS = {"A1": ["leafy-backend"]}


def parse(obj, **kw):
    kw.setdefault("evidence_ids", ["A1", "L1"])
    kw.setdefault("target_values", TARGETS)
    return parse_analysis(json.dumps(obj), **kw)


class ParserIntegrationTest(unittest.TestCase):
    def test_cap_runs_after_target_validation(self):
        r = parse(GOOD, evidence_profile=NOTHING)
        self.assertEqual((r.action_type, r.proposed_action, r.cap_reason),
                         ("NOTIFY", "ISOLATE", "isolate_requires_outbound_evidence"))
        r = parse(GOOD, evidence_profile=OUTBOUND)
        self.assertEqual((r.action_type, r.cap_reason), ("ISOLATE", None))

    def test_target_downgrade_wins_over_cap(self):
        # 대상이 증거에 없으면 대상 검증이 먼저 NOTIFY 로 낮춘다 — 상한 사유는 붙지 않는다
        r = parse(dict(GOOD, action_targets=["leafy-frontend"]), target_values={"A1": ["leafy-backend"]},
                  evidence_profile=NOTHING)
        self.assertEqual((r.action_type, r.target_reason, r.cap_reason), ("NOTIFY", "target_not_in_evidence", None))

    def test_escalation_off_keeps_llm_action(self):
        r = parse(GOOD, evidence_profile=NOTHING, escalation=False)
        self.assertEqual((r.action_type, r.cap_reason), ("ISOLATE", None))

    def test_legacy_prompt_applies_only_output_rules(self):
        r = parse(dict(GOOD, incident_class="benign"), evidence_ids=None, target_values=None)
        self.assertEqual((r.action_type, r.cap_reason), ("NOTIFY", "benign_class_caps_action"))
        r = parse(GOOD, evidence_ids=None, target_values=None)
        self.assertEqual((r.action_type, r.cap_reason), ("ISOLATE", None))

    def test_llm_cannot_set_cap_reason(self):
        r = parse(dict(GOOD, cap_reason="x"), evidence_profile=OUTBOUND)
        self.assertIsNone(r.cap_reason)
        self.assertEqual(r.action_type, "ISOLATE")

    def test_invalid_result_has_no_cap(self):
        r = parse("{broken", evidence_profile=NOTHING)
        self.assertEqual((r.analysis_status, r.cap_reason), ("invalid", None))

    def test_notify_and_none_pass_through(self):
        r = parse(dict(GOOD, action_type="NOTIFY", action_targets=[], target_evidence=[], incident_class="benign",
                       threat_level="low"), evidence_profile=NOTHING)
        self.assertEqual((r.action_type, r.cap_reason), ("NOTIFY", None))


class PromptTest(unittest.TestCase):
    def build(self, **kw):
        alert = SimpleNamespace(labels={"alertname": "X", "severity": "warning"},
                                startsAt="2026-11-30T00:00:00Z", annotations={})
        return PromptBuilderV2().build(alert, kw.pop("metrics", {}), kw.pop("logs", []),
                                       container_name="leafy-backend", policy=object(), **kw)

    def test_rules_in_system_prompt_and_profile_in_output(self):
        p = self.build(metrics=series("restart_count", [0, 1]), escalation_rules=True)
        self.assertIn("ESCALATION RULES", p["system"])
        self.assertTrue(p["system"].endswith(ESCALATION_RULES))
        self.assertTrue(p["evidence_profile"]["service_degraded"])
        self.assertNotIn("service_degraded", p["user"])   # 신호는 파서용이다. 프롬프트에는 넣지 않는다

    def test_rules_are_off_by_default(self):
        # 12-03 측정 뒤 pipeline 기본 동작 = 상한만. 지침은 하네스 arm prompt|both 가 켠다.
        for p in (self.build(), self.build(escalation_rules=False)):
            self.assertNotIn("ESCALATION RULES", p["system"])
            self.assertEqual(p["evidence_profile"]["service_degraded"], False)   # 신호는 지침과 무관하게 계산된다

    def test_rules_mention_no_scenario_names(self):
        # 시나리오 id·대상 이름이 지침에 들어가면 하네스의 prompt_leaks 에 걸린다
        for needle in ("s1_", "s2_", "s3_", "f1_", "f2_", "f3_", "c_", "leafy"):
            self.assertNotIn(needle, ESCALATION_RULES.lower(), needle)


if __name__ == "__main__":
    unittest.main()
