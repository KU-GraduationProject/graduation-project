"""
action_type 허용 목록 단일 정의(schemas/actions.py)가 스키마·프롬프트·정책 파일과 일치하는지.

실행 (pipeline 디렉터리에서):
    python -m unittest discover -s tests -v
"""

import os
import re
import sys
import unittest

import yaml

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from prompt.builder import SYSTEM_PROMPT as LEGACY_SYSTEM_PROMPT  # noqa: E402
from prompt.builder_v2 import SYSTEM_PROMPT_V2  # noqa: E402
from schemas.actions import ACTION_PARAMETERS, ACTION_TYPES, RECOMMEND_ACTIONS, RECOMMEND_SCOPE  # noqa: E402
from schemas.llm_output import output_schema, parse_analysis  # noqa: E402

POLICY = os.path.join(os.path.dirname(__file__), "..", "..", "policy", "remediation_policy.yml")


class ActionTypesTest(unittest.TestCase):
    def test_policy_file_defines_exactly_these_actions(self):
        with open(POLICY, encoding="utf-8") as fh:
            policy = yaml.safe_load(fh)
        # LLM 이 고르는 1차 조치는 모두 정책에 있다. 정책에만 있는 것은 2차 조치(REVOKE_SESSION,
        # DISABLE_FEATURE)와 사람 요청 복구(UNLOCK_ACCOUNT, ENABLE_FEATURE)다.
        self.assertLessEqual(set(ACTION_TYPES), set(policy["actions"]))
        # Extending human-approved executors must NOT silently expand the LLM
        # vocabulary. The Controller registry and policy must agree independently.
        import runpy
        from pathlib import Path
        registry = runpy.run_path(str(Path(__file__).resolve().parents[2] / "remediation/executor/managed_registry.py"))
        managed = registry["ACTIONS"]
        self.assertTrue(set(ACTION_TYPES).isdisjoint(managed))
        self.assertEqual(set(policy["actions"]) - set(ACTION_TYPES),
                         {"REVOKE_SESSION", "DISABLE_FEATURE", "UNLOCK_ACCOUNT", "ENABLE_FEATURE"} | managed)
        self.assertIn("SCALE", policy["unsupported"])
        self.assertNotIn("SCALE", ACTION_TYPES)

    def test_recommend_actions_are_policy_actions_outside_llm_execution(self):
        """2차 조치(권장 전용, #109)는 정책·Controller 에 있는 이름이고 1차 실행 어휘와 겹치지 않는다."""
        with open(POLICY, encoding="utf-8") as fh:
            policy = yaml.safe_load(fh)
        import runpy
        from pathlib import Path
        registry = runpy.run_path(str(Path(__file__).resolve().parents[2] / "remediation/executor/managed_registry.py"))
        self.assertLessEqual(set(RECOMMEND_ACTIONS), set(policy["actions"]))
        self.assertLessEqual(set(RECOMMEND_ACTIONS), registry["ACTIONS"] | {"REVOKE_SESSION", "DISABLE_FEATURE"})
        self.assertTrue(set(RECOMMEND_ACTIONS).isdisjoint(registry["RESTORE_ACTIONS"]))
        self.assertTrue(set(RECOMMEND_ACTIONS).isdisjoint(ACTION_TYPES))
        self.assertEqual(set(ACTION_PARAMETERS), set(RECOMMEND_ACTIONS))
        scoped = {a for acts in RECOMMEND_SCOPE.values() for a in acts}
        self.assertEqual(scoped, set(RECOMMEND_ACTIONS))

    def test_output_schema_uses_the_list(self):
        self.assertEqual(output_schema()["properties"]["action_type"]["enum"], list(ACTION_TYPES))

    def test_prompts_list_the_same_actions(self):
        listed = re.search(r"action_type: one of ([A-Z_ |]+)\.", SYSTEM_PROMPT_V2).group(1)
        self.assertEqual([a.strip() for a in listed.split("|")], list(ACTION_TYPES))
        legacy = re.search(r'"action_type": "<([A-Z_|]+)>"', LEGACY_SYSTEM_PROMPT).group(1)
        self.assertEqual(set(legacy.split("|")), set(ACTION_TYPES))
        self.assertNotIn("SCALE", SYSTEM_PROMPT_V2)

    def test_periodic_scan_prompt_excludes_scale(self):
        try:
            import main
        except ImportError:  # fastapi 없는 환경
            self.skipTest("fastapi not installed")
        self.assertNotIn("SCALE", main.PERIODIC_SCAN_SYSTEM_PROMPT)
        for a in ACTION_TYPES:
            self.assertIn(a, main.PERIODIC_SCAN_SYSTEM_PROMPT)

    def test_scale_is_rejected_by_parser(self):
        r = parse_analysis('{"root_cause":"x","incident_class":"failure","action_type":"SCALE",'
                           '"action_targets":[],"target_evidence":[],"threat_level":"low","evidence":[],"confidence":0.5}',
                           evidence_ids=[])
        self.assertEqual(r.analysis_status, "invalid")
        self.assertIn("invalid_enum:action_type", r.invalid_reasons)


if __name__ == "__main__":
    unittest.main()
