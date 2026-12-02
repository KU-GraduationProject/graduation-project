"""
2차 조치(권장 전용) 후보·파라미터 검증 (#109).

- prompt/builder_v2.py 가 관측 identity 와 현재 증거로만 2차 조치·파라미터 후보를 만든다.
- schemas/recommend.py 가 후보 밖 조치·파라미터, 근거 미인용, 대상 불일치를 거부한다.
- 통과해도 실행하지 않는다: 항상 NOTIFY 이고 /action 제안(build_proposal)으로 가지 않는다.

실행 (pipeline 디렉터리에서):
    python -m unittest discover -s tests -v
"""

import json
import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from identity import ObservationIdentity  # noqa: E402
from prompt.builder_v2 import PromptBuilderV2  # noqa: E402
from schemas.actions import ACTION_TYPES  # noqa: E402
from schemas.llm_output import output_schema, parse_analysis  # noqa: E402
from schemas.remediation_plan import PlanError, build_egress_proposal, build_proposal  # noqa: E402
from main import Alert, AlertLabel  # noqa: E402

T0 = 1795996800.0   # 2026-11-30T00:00:00Z


def ident(service, runtime="container", target=None):
    return ObservationIdentity(site="s", service=service, runtime=runtime,
                               target=target or f"leafy-{service}", source="src")


def log(i, service, **rec):
    return {"ts": T0 + i, "labels": {"service": service, "log_format": "json"}, "line": json.dumps(rec)}


def build(identity, logs=(), labels=None):
    alert = SimpleNamespace(labels={"alertname": "X", "severity": "warning", **(labels or {})},
                            startsAt="2026-11-30T00:00:00Z", annotations={})
    target = identity.target if identity else "leafy-frontend"
    return PromptBuilderV2().build(alert, {}, list(logs), container_name=target, identity=identity,
                                   policy=object())


FRONTEND_LOGS = [log(i, "frontend", request_method="GET", request_uri="/api/files/download?id=%d" % i,
                     status="404") for i in range(3)]


def answer(action, params, evidence=("A1", "L1"), target="leafy-frontend", **kw):
    base = {"root_cause": "x", "incident_class": "attack", "action_type": action,
            "action_targets": [target], "target_evidence": ["A1"], "threat_level": "medium",
            "evidence": list(evidence), "confidence": 0.9, "action_parameters": params}
    base.update(kw)
    return base


def parse(prompt, obj):
    return parse_analysis(json.dumps(obj), evidence_ids=prompt["evidence_ids"],
                          target_values=prompt["target_values"], action_candidates=prompt["action_candidates"])


class CandidateTest(unittest.TestCase):
    def test_frontend_offers_path_actions_from_observed_logs(self):
        p = build(ident("frontend"), FRONTEND_LOGS)
        cands = p["action_candidates"]
        self.assertEqual(set(cands), {"BLOCK_PATH", "RATE_LIMIT", "MAINTENANCE_MODE"})
        self.assertEqual(cands["BLOCK_PATH"], {"path": {"/api/files/download": ["L1"]}})
        self.assertEqual(cands["RATE_LIMIT"]["burst"], {10: [], 20: [], 50: []})
        self.assertIn("RECOMMEND-ONLY ACTIONS", p["user"])
        self.assertIn('path: "/api/files/download" (L1)', p["user"])

    def test_unsafe_path_is_not_a_candidate(self):
        logs = [log(0, "frontend", request_method="GET", request_uri="/api/../etc/passwd", status="400")]
        cands = build(ident("frontend"), logs)["action_candidates"]
        self.assertNotIn("BLOCK_PATH", cands)
        self.assertNotIn("RATE_LIMIT", cands)
        self.assertIn("MAINTENANCE_MODE", cands)      # 파라미터 없는 조치

    def test_backend_offers_session_and_egress_from_evidence(self):
        logs = [log(0, "backend", message="login ok", user="mallory")]
        labels = {"v2_dst_ip": "203.0.113.7", "v2_dst_port": "4444", "v2_protocol": "tcp"}
        cands = build(ident("backend"), logs, labels)["action_candidates"]
        self.assertEqual(cands["REVOKE_SESSION"], {"account_id": {"mallory": ["L1"]}})
        self.assertEqual(cands["BLOCK_EGRESS"], {"destination_ip": {"203.0.113.7": ["A1"]},
                                                 "destination_port": {4444: ["A1"]}, "protocol": {"tcp": ["A1"]}})
        self.assertNotIn("DISABLE_FEATURE", cands)     # feature_id 출처가 없다

    def test_invalid_egress_labels_are_not_candidates(self):
        for labels in ({"dst_ip": "127.0.0.1", "dst_port": "80", "protocol": "tcp"},
                       {"dst_ip": "203.0.113.7", "dst_port": "0", "protocol": "tcp"},
                       {"dst_ip": "203.0.113.7", "dst_port": "80", "protocol": "icmp"}):
            self.assertNotIn("BLOCK_EGRESS", build(ident("backend"), (), labels)["action_candidates"])

    def test_host_db_offers_host_actions(self):
        logs = [log(0, "db", error_severity="FATAL", message="auth failed", user="app_rw")]
        cands = build(ident("db", "host", "host-postgresql"), logs)["action_candidates"]
        self.assertEqual(set(cands), {"DISABLE_DB_ROLE", "RESTART_HOST_SVC", "CLEAN_DISK"})
        self.assertEqual(cands["DISABLE_DB_ROLE"], {"role_id": {"app_rw": ["L1"]}})

    def test_unknown_identity_offers_nothing(self):
        p = build(None, FRONTEND_LOGS)
        self.assertEqual(p["action_candidates"], {})
        self.assertNotIn("RECOMMEND-ONLY ACTIONS", p["user"])
        self.assertEqual(build(ident("minio"))["action_candidates"], {})   # bucket·key 출처 없음

    def test_output_schema_limits_actions_and_parameters(self):
        p = build(ident("frontend"), FRONTEND_LOGS)
        schema = output_schema(p["evidence_ids"], p["target_values"], p["action_candidates"])
        self.assertEqual(schema["properties"]["action_type"]["enum"],
                         list(ACTION_TYPES) + ["BLOCK_PATH", "RATE_LIMIT", "MAINTENANCE_MODE"])
        self.assertIn("action_parameters", schema["required"])
        self.assertEqual(schema["properties"]["action_parameters"]["properties"]["path"]["enum"],
                         ["/api/files/download"])
        legacy = output_schema(p["evidence_ids"], p["target_values"])
        self.assertNotIn("action_parameters", legacy["properties"])
        self.assertEqual(legacy["properties"]["action_type"]["enum"], list(ACTION_TYPES))


class ParseTest(unittest.TestCase):
    def setUp(self):
        self.p = build(ident("frontend"), FRONTEND_LOGS)

    def test_supported_recommendation_is_recorded_but_notified(self):
        r = parse(self.p, answer("RATE_LIMIT", {"path": "/api/files/download", "burst": 20}))
        self.assertEqual(r.analysis_status, "valid")
        self.assertEqual((r.action_type, r.action_targets), ("NOTIFY", []))
        self.assertEqual((r.recommended_action, r.proposed_action), ("RATE_LIMIT", "RATE_LIMIT"))
        self.assertEqual(r.action_parameters, {"path": "/api/files/download", "burst": 20})
        self.assertIsNone(r.recommendation_reason)

    def test_parameterless_recommendation(self):
        r = parse(self.p, answer("MAINTENANCE_MODE", {}, evidence=("A1",)))
        self.assertEqual((r.action_type, r.recommended_action), ("NOTIFY", "MAINTENANCE_MODE"))

    def assertRejected(self, obj, reason):
        r = parse(self.p, obj)
        self.assertEqual(r.analysis_status, "valid")
        self.assertEqual((r.action_type, r.action_targets, r.action_parameters), ("NOTIFY", [], {}))
        self.assertIsNone(r.recommended_action)
        self.assertEqual(r.recommendation_reason, reason)
        self.assertEqual(r.proposed_action, obj["action_type"])

    def test_action_outside_candidates_is_rejected(self):
        self.assertRejected(answer("BLOCK_EGRESS", {"destination_ip": "203.0.113.7", "destination_port": 4444,
                                                    "protocol": "tcp"}), "action_not_offered")
        self.assertRejected(answer("DISABLE_FEATURE", {"feature_id": "upload"}), "action_not_offered")

    def test_parameter_outside_candidates_is_rejected(self):
        self.assertRejected(answer("BLOCK_PATH", {"path": "/api/admin"}), "parameter_not_offered:path")
        self.assertRejected(answer("RATE_LIMIT", {"path": "/api/files/download", "burst": 99}),
                            "parameter_not_offered:burst")

    def test_parameter_keys_and_types_are_exact(self):
        self.assertRejected(answer("BLOCK_PATH", {"path": "/api/files/download", "extra": "x"}), "parameter_keys")
        self.assertRejected(answer("RATE_LIMIT", {"path": "/api/files/download"}), "parameter_keys")
        self.assertRejected(answer("RATE_LIMIT", {"path": "/api/files/download", "burst": "20"}),
                            "parameter_type:burst")
        self.assertRejected(answer("MAINTENANCE_MODE", {"path": "/api/files/download"}), "parameter_keys")

    def test_parameter_evidence_must_be_cited(self):
        self.assertRejected(answer("BLOCK_PATH", {"path": "/api/files/download"}, evidence=("A1",)),
                            "parameter_evidence_not_cited:path")

    def test_target_must_be_observed_target(self):
        self.assertRejected(answer("BLOCK_PATH", {"path": "/api/files/download"}, target="leafy-backend"),
                            "target:target_not_in_evidence")
        self.assertRejected(answer("BLOCK_PATH", {"path": "/api/files/download"}, target_evidence=[]),
                            "target:target_evidence_missing")

    def test_evidence_not_in_observation_invalidates_analysis(self):
        r = parse(self.p, answer("BLOCK_PATH", {"path": "/api/files/download"}, evidence=("A1", "L9")))
        self.assertEqual(r.analysis_status, "invalid")
        self.assertIn("unknown_evidence:L9", r.invalid_reasons)
        self.assertEqual(r.action_type, "NOTIFY")

    def test_without_candidates_recommendation_falls_back_to_notify(self):
        obj = answer("BLOCK_PATH", {"path": "/api/files/download"})
        r = parse_analysis(json.dumps(obj), evidence_ids=self.p["evidence_ids"], target_values=self.p["target_values"])
        self.assertEqual((r.action_type, r.recommendation_reason), ("NOTIFY", "action_not_offered"))

    def test_first_stage_action_ignores_parameters(self):
        r = parse(self.p, answer("RESTART", {"path": "/api/files/download"}))
        self.assertEqual((r.action_type, r.target_validation, r.action_parameters), ("RESTART", "validated", {}))
        self.assertIsNone(r.recommended_action)

    def test_parser_metadata_from_llm_is_ignored(self):
        r = parse(self.p, answer("RESTART", {}, recommended_action="BLOCK_PATH", recommendation_reason="x"))
        self.assertIsNone(r.recommended_action)
        self.assertIsNone(r.recommendation_reason)

    def test_recommendation_is_never_sent_as_a_proposal(self):
        r = parse(self.p, answer("BLOCK_PATH", {"path": "/api/files/download"}))
        alert = SimpleNamespace(fingerprint="fp1", startsAt="2026-11-30T00:00:00Z")
        with self.assertRaises(PlanError) as ctx:
            build_proposal(alert, r, ident("frontend"), "resolved")
        self.assertEqual(str(ctx.exception), "unsupported_forward_action")



class EgressProposalTest(unittest.TestCase):
    """검증된 BLOCK_EGRESS 권장만 수동 승인 제안이 된다 (#89). flow_id 는 사건 fingerprint."""
    LABELS = {"v2_dst_ip": "203.0.113.7", "v2_dst_port": "4444", "v2_protocol": "tcp"}
    TUPLE = {"destination_ip": "203.0.113.7", "destination_port": 4444, "protocol": "tcp"}

    def setUp(self):
        self.p = build(ident("backend"), (), self.LABELS)
        self.alert = Alert(status="firing", startsAt="2026-11-30T00:00:00Z", fingerprint="fp-egress-1",
                           labels=AlertLabel(alertname="V2RepeatedExternalConnections", **self.LABELS))

    def recommended(self, **kw):
        return parse(self.p, answer("BLOCK_EGRESS", dict(self.TUPLE), evidence=("A1",), target="leafy-backend", **kw))

    def test_validated_recommendation_becomes_bound_manual_proposal(self):
        proposal = build_egress_proposal(self.alert, self.recommended(), ident("backend"), "resolved")
        parameters = {**self.TUPLE, "flow_id": "fp-egress-1"}
        self.assertEqual(proposal["plan"]["action_type"], "BLOCK_EGRESS")
        self.assertEqual(proposal["plan"]["targets"], ["leafy-backend"])
        self.assertEqual(proposal["plan"]["parameters"], parameters)
        self.assertEqual(proposal["analysis"]["action_parameters"], parameters)
        self.assertEqual(proposal["plan"]["incident"]["fingerprint"], "fp-egress-1")

    def test_rejections(self):
        cases = {
            "egress_recommendation_required": (parse(self.p, answer("REVOKE_SESSION", {}, target="leafy-backend")), self.alert, ident("backend")),
            "low_confidence": (self.recommended(confidence=0.7), self.alert, ident("backend")),
            "observation_identity_not_verified": (self.recommended(), self.alert, None),
            "unsupported_action_runtime": (self.recommended(), self.alert, ident("backend", runtime="host")),
            "egress_destination_must_match_current_alert": (self.recommended(), self.alert.model_copy(update={
                "labels": AlertLabel(alertname="V2RepeatedExternalConnections", **{**self.LABELS, "v2_dst_port": "4445"})}),
                ident("backend")),
        }
        for reason, (result, alert, identity) in cases.items():
            with self.subTest(reason), self.assertRaises(PlanError) as ctx:
                build_egress_proposal(alert, result, identity, "resolved" if identity else "unresolved")
            self.assertEqual(str(ctx.exception), reason)


if __name__ == "__main__":
    unittest.main()
