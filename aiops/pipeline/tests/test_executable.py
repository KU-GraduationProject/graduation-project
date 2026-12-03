"""
대상별 실행 가능 1차 조치 (schemas/executable.py, #123).

Controller 와 같은 target bindings 파일에서 identity 별 허용 조치만 읽는다. 경로가 없으면 제한 없음,
파일이 있으면 바인딩에 없는 대상은 Docker 조치 없음 (fail closed).

실행 (pipeline 디렉터리에서):
    python -m unittest discover -s tests -v
"""

import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from identity import ObservationIdentity  # noqa: E402
from prompt.builder_v2 import ACTION_GUIDE, NOT_EXECUTABLE_NOTE, PromptBuilderV2, SYSTEM_PROMPT_V2  # noqa: E402
from schemas.actions import ACTION_TYPES  # noqa: E402
from schemas.executable import DOCKER_ACTIONS, allowed_actions, apply_executable, load_bindings  # noqa: E402
from schemas.llm_output import output_schema, parse_analysis  # noqa: E402

BACKEND = {"site": "s", "service": "backend", "runtime": "container", "target": "leafy-backend", "source": "src"}
FRONTEND = dict(BACKEND, service="frontend", target="leafy-frontend")
DB_HOST = dict(BACKEND, service="db", runtime="host", target="leafy-host-pg")


def binding(identity, actions):
    # Controller 바인딩 모양. ID·URL 은 pipeline 이 읽지 않는 필드다 (가짜 값)
    return {"identity": identity, "executor": "remote", "agent_id": "a", "agent_url": "https://x.ts.net",
            "container": {"container_id": "c" * 64, "image_id": "sha256:" + "d" * 64, "labels": {},
                          "actions": actions, "isolate_networks": [], "preserve_networks": []}}


DOC = {"version": 1, "bindings": [
    binding(BACKEND, ["RESTART", "PAUSE", "UNPAUSE", "THROTTLE", "UNTHROTTLE", "ISOLATE", "RECONNECT"]),
    binding(FRONTEND, ["RESTART", "PAUSE", "UNPAUSE", "THROTTLE", "UNTHROTTLE"]),
]}


class LoadTest(unittest.TestCase):
    def write(self, doc, name="b.json"):
        self.dir = getattr(self, "dir", None) or tempfile.mkdtemp()
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(doc if isinstance(doc, str) else json.dumps(doc))
        return path

    def test_unset_path_disables_feature(self):
        self.assertIsNone(load_bindings(""))
        self.assertIsNone(load_bindings(None))
        self.assertIsNone(allowed_actions(ObservationIdentity(**BACKEND), None))

    def test_reads_only_docker_actions_per_identity(self):
        b = load_bindings(self.write(DOC))
        key = tuple(BACKEND[k] for k in ("site", "service", "runtime", "target", "source"))
        self.assertEqual(b[key], frozenset({"RESTART", "PAUSE", "THROTTLE", "ISOLATE"}))   # 복구용 조치 제외
        self.assertTrue(all(a in DOCKER_ACTIONS for v in b.values() for a in v))

    def test_yaml_and_broken_files(self):
        b = load_bindings(self.write("version: 1\nbindings:\n  - identity: {site: s, service: backend, runtime: container,"
                                     " target: leafy-backend, source: src}\n    container: {actions: [RESTART]}\n", "b.yml"))
        self.assertEqual(list(b.values()), [frozenset({"RESTART"})])
        self.assertEqual(load_bindings(self.write("{not json", "x.json")), {})     # 깨진 파일 → 바인딩 0개
        self.assertEqual(load_bindings(os.path.join(self.dir, "missing.json")), {})
        self.assertEqual(load_bindings(self.write({"version": 1, "bindings": []})), {})

    def test_ambiguous_or_unknown_identity_gets_nothing(self):
        dup = {"version": 1, "bindings": [binding(BACKEND, ["RESTART"]), binding(BACKEND, ["ISOLATE"])]}
        b = load_bindings(self.write(dup))
        self.assertEqual(list(b.values()), [frozenset()])
        unknown = {"version": 1, "bindings": [binding(dict(BACKEND, source="UNKNOWN"), ["RESTART"])]}
        self.assertEqual(load_bindings(self.write(unknown)), {})


class AllowedTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        path = os.path.join(self.dir, "b.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(DOC, fh)
        self.bindings = load_bindings(path)

    def test_container_targets_follow_binding(self):
        self.assertEqual(allowed_actions(ObservationIdentity(**BACKEND), self.bindings),
                         ("NONE", "NOTIFY", "THROTTLE", "RESTART", "PAUSE", "ISOLATE"))
        self.assertEqual(allowed_actions(ObservationIdentity(**FRONTEND), self.bindings),
                         ("NONE", "NOTIFY", "THROTTLE", "RESTART", "PAUSE"))       # frontend 에는 ISOLATE 없음

    def test_unbound_container_and_unknown_identity_fail_closed(self):
        minio = dict(BACKEND, service="minio", target="leafy-minio")
        self.assertEqual(allowed_actions(ObservationIdentity(**minio), self.bindings), ("NONE", "NOTIFY"))
        self.assertEqual(allowed_actions(ObservationIdentity(site="s", service="backend"), self.bindings), ("NONE", "NOTIFY"))
        self.assertEqual(allowed_actions(None, self.bindings), ("NONE", "NOTIFY"))
        self.assertEqual(allowed_actions(ObservationIdentity(**BACKEND), {}), ("NONE", "NOTIFY"))

    def test_host_target_and_account_candidates(self):
        self.assertEqual(allowed_actions(ObservationIdentity(**DB_HOST), self.bindings), ("NONE", "NOTIFY", "KILL_SESSIONS"))
        self.assertEqual(allowed_actions(ObservationIdentity(**FRONTEND), self.bindings, account_candidates=True),
                         ("NONE", "NOTIFY", "THROTTLE", "RESTART", "PAUSE", "LOCK_ACCOUNT"))
        self.assertEqual(allowed_actions(BACKEND, self.bindings)[-1], "ISOLATE")   # dict identity 도 받는다


def analysis(action="ISOLATE", targets=("leafy-frontend",), **kw):
    body = {"root_cause": "x", "incident_class": "attack", "action_type": action, "action_targets": list(targets),
            "target_evidence": ["A1"] if targets else [], "threat_level": "high", "evidence": ["A1"], "confidence": 0.8}
    body.update(kw)
    return json.dumps(body)


class ApplyTest(unittest.TestCase):
    """파서 이중 안전장치: 허용 밖 조치는 NOTIFY 로 낮추고 사유를 남긴다. 허용 안이면 그대로."""

    def parse(self, content, allowed):
        return parse_analysis(content, evidence_ids=["A1"], target_values={"A1": ["leafy-frontend"]},
                              allowed_actions=allowed, escalation=False)

    def test_not_executable_action_is_downgraded_with_reason(self):
        r = self.parse(analysis("ISOLATE"), ("NONE", "NOTIFY", "RESTART"))
        self.assertEqual((r.analysis_status, r.action_type, r.proposed_action, r.cap_reason, r.action_targets),
                         ("valid", "NOTIFY", "ISOLATE", "action_not_executable:ISOLATE", []))

    def test_allowed_or_unrestricted_passes_through(self):
        self.assertEqual(self.parse(analysis("RESTART"), ("NONE", "NOTIFY", "RESTART")).action_type, "RESTART")
        self.assertEqual(self.parse(analysis("ISOLATE"), None).action_type, "ISOLATE")
        self.assertEqual(self.parse(analysis("NOTIFY", targets=()), ("NONE", "NOTIFY")).cap_reason, None)

    def test_apply_keeps_no_target_actions(self):
        r = self.parse(analysis("NONE", targets=()), ("NONE", "NOTIFY"))
        self.assertEqual((r.action_type, r.cap_reason), ("NONE", None))


class PromptAndSchemaTest(unittest.TestCase):
    """실행할 수 없는 조치는 프롬프트 ACTION GUIDE 와 출력 스키마 enum 에서 먼저 사라진다."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        path = os.path.join(self.dir, "b.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(DOC, fh)
        self.bindings = load_bindings(path)
        self.alert = SimpleNamespace(labels=dict(FRONTEND, alertname="X", severity="warning"),
                                     startsAt="2026-11-30T00:00:00Z", annotations={})

    def build(self, identity, bindings):
        return PromptBuilderV2().build(self.alert, {}, [], container_name=identity["target"], policy=object(),
                                       identity=ObservationIdentity(**identity), bindings=bindings)

    def test_guide_lists_only_allowed_actions(self):
        p = self.build(FRONTEND, self.bindings)
        self.assertEqual(p["allowed_actions"], ["NONE", "NOTIFY", "THROTTLE", "RESTART", "PAUSE"])
        guide = p["system"].split("ACTION GUIDE:")[1].split("\n\n")[0]
        self.assertNotIn("ISOLATE", guide)
        self.assertIn("- RESTART: " + ACTION_GUIDE["RESTART"], guide)
        self.assertIn(NOT_EXECUTABLE_NOTE, guide)
        self.assertIn("action_type: one of NONE | NOTIFY | THROTTLE | RESTART | PAUSE.", p["system"])
        self.assertNotIn("ESCALATION RULES", p["system"])  # #122 지침은 기본 꺼짐. 바인딩 필터는 지침과 무관하다

    def test_without_bindings_prompt_is_unchanged(self):
        p = self.build(FRONTEND, None)
        self.assertIsNone(p["allowed_actions"])
        self.assertTrue(p["system"].startswith(SYSTEM_PROMPT_V2))
        self.assertNotIn(NOT_EXECUTABLE_NOTE, p["system"])
        for action in ACTION_TYPES:
            self.assertIn(f"- {action}: ", p["system"])

    def test_unbound_target_fails_closed(self):
        p = self.build(dict(BACKEND, service="minio", target="leafy-minio"), self.bindings)
        self.assertEqual(p["allowed_actions"], ["NONE", "NOTIFY"])
        self.assertNotIn("- RESTART:", p["system"])

    def test_schema_enum_follows_allowed_actions(self):
        schema = output_schema(["A1"], {"A1": ["leafy-frontend"]}, None, ("NONE", "NOTIFY", "RESTART"))
        self.assertEqual(schema["properties"]["action_type"]["enum"], ["NONE", "NOTIFY", "RESTART"])
        schema = output_schema(["A1"], {"A1": ["leafy-frontend"]}, {"RATE_LIMIT": {}}, ("NONE", "NOTIFY"))
        self.assertEqual(schema["properties"]["action_type"]["enum"], ["NONE", "NOTIFY", "RATE_LIMIT"])
        self.assertEqual(output_schema(["A1"])["properties"]["action_type"]["enum"], list(ACTION_TYPES))


if __name__ == "__main__":
    unittest.main()
