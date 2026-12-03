"""
평가 하네스 흐름 검증 (aiops/eval/harness.py). Ollama 는 모의 함수로 대체한다.

tests/fixtures 의 픽스처는 가짜다 — 이 테스트의 수치는 흐름 확인용이며 지표 보고용이 아니다.

실행 (aiops 디렉터리에서):
    python -m unittest discover -s eval/tests -t . -v
"""

import json
import os
import tempfile
import unittest
from unittest import mock

from eval import harness
from v2 import registry

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def answer(**kw):
    base = {"root_cause": "x", "incident_class": "attack", "action_type": "NOTIFY", "action_targets": [],
            "target_evidence": [], "threat_level": "medium", "evidence": ["A1", "L1"], "confidence": 0.8}
    base.update(kw)
    return json.dumps(base)


def fake_chat(body):
    """프롬프트에 찍힌 경보 시각(startsAt, legacy·v2 모두 표기)으로 픽스처를 구분해 정해진 답을 낸다."""
    user, seed = body["messages"][1]["content"], body["options"]["seed"]
    meta = {"prompt_eval_count": len(user) // 3, "eval_count": 60, "total_duration": 2_000_000_000,
            "done_reason": "stop"}
    if "T05:10:00Z" in user:        # 인증 공격형 → 정답
        content = answer()
    elif "T06:00:00Z" in user:      # 대조 → 과잉대응(RESTART), class 오답
        content = answer(incident_class="failure", action_type="RESTART",
                         action_targets=["leafy-frontend"], target_evidence=["A1"], evidence=["A1"], confidence=0.6)
    elif "T08:00:00Z" in user:      # 평가 분할 → 없는 증거 ID
        content = answer(evidence=["L99"])
    elif seed % 2:                  # 장애형, 홀수 seed → 출력 잘림
        return dict(meta, message={"content": '{"root_cause": "S3 fail'}, done_reason="length")
    else:                           # 장애형, 짝수 seed → 정답
        content = answer(incident_class="failure", action_type="RESTART", action_targets=["leafy-minio"],
                         target_evidence=["A1"], evidence=["A1"], confidence=0.9)
    return dict(meta, message={"content": content})


class SplitTest(unittest.TestCase):
    def test_eval_split_excluded_by_default(self):
        fixtures = harness.load_fixtures(FIXTURES)
        self.assertEqual(len(fixtures), 4)
        self.assertEqual({f["_split"] for f in fixtures}, {"tuning", "eval"})
        self.assertEqual(len(harness.select(fixtures)), 3)
        self.assertEqual(len(harness.select(fixtures, include_eval=True)), 4)
        self.assertEqual(harness.split_of("s1_c_login_bruteforce", "single-account"), "tuning")
        self.assertEqual(harness.split_of("s1_c_login_bruteforce", None), "tuning")
        self.assertEqual(harness.split_of("s1_c_login_bruteforce", "not-public"), "eval")


class NoLeakTest(unittest.TestCase):
    """프롬프트에 시나리오 이름·레이블·변형 id·정답이 들어가지 않는다 (legacy·v2 모두)."""

    def test_prompts_carry_no_scenario_metadata_or_answers(self):
        ideal = {r["expected_action_ideal"] for r in registry.SCENARIO_REGISTRY_V2} - set(registry.POLICY_ACTIONS)
        for fx in harness.load_fixtures(FIXTURES):
            row = harness._row(fx["scenario_id"])
            for builder in harness.BUILDERS:
                p = harness.make_builder(builder).build(**harness.build_inputs(fx))
                text = p["system"] + "\n" + p["user"]
                for needle in [fx["scenario_id"], row["label"], fx["variant_id"], "expected_action",
                               "ground_truth", "heldout", *ideal]:
                    self.assertNotIn(needle, text, (fx["_file"], builder, needle))
                self.assertEqual(harness.prompt_leaks(p, fx), [])

    def test_build_inputs_has_no_fixture_metadata(self):
        fx = harness.load_fixtures(FIXTURES)[0]
        dumped = json.dumps(harness.build_inputs(fx), default=lambda o: getattr(o, "__dict__", str(o)))
        for key in ("scenario_id", "variant_id", fx["scenario_id"], fx["variant_id"], "_note"):
            self.assertNotIn(key, dumped)

    def test_leak_detector_catches_leak(self):
        fx = harness.load_fixtures(FIXTURES)[0]
        p = {"system": "s", "user": f"scenario {fx['scenario_id']}"}
        self.assertEqual(harness.prompt_leaks(p, fx), [fx["scenario_id"]])


class RunTest(unittest.TestCase):
    def setUp(self):
        self.fixtures = harness.select(harness.load_fixtures(FIXTURES))
        self.records, self.summary = harness.run(self.fixtures, builders=("legacy", "v2"), reps=3,
                                                 seed_base=1000, chat=fake_chat)

    def test_runs_and_seeds(self):
        self.assertEqual(len(self.records), 3 * 2 * 3)
        for r in self.records:
            self.assertEqual(r["seed"], 1000 + r["rep"])
            self.assertEqual(r["options"]["seed"], r["seed"])
            self.assertEqual(r["options"]["num_ctx"], 4096)
            self.assertEqual(r["options"]["num_predict"], 400)
            self.assertEqual(r["options"]["temperature"], 0.3)
            self.assertEqual("prompt" in r, r["rep"] == 0)

    def test_v2_metrics(self):
        s = self.summary["v2"]
        self.assertEqual(s["runs"], 9)
        self.assertEqual(s["action_accuracy"], round(5 / 9, 4))        # login 3 + minio 2
        self.assertEqual(s["threat_accuracy"], round(5 / 9, 4))         # login medium 3, minio medium 2
        self.assertEqual(s["incident_class_accuracy"], round(5 / 9, 4))
        self.assertEqual(s["evidence_cited_rate"], round(8 / 9, 4))
        self.assertEqual(s["control_over_response_rate"], 1.0)
        self.assertEqual(s["incident_under_response_rate"], 0.0)
        self.assertEqual(s["invalid_rate"], round(1 / 9, 4))
        self.assertEqual(s["invalid_by_reason"], {"parse_error": round(1 / 9, 4), "truncated": round(1 / 9, 4)})
        self.assertEqual(s["prompt_leak_runs"], 0)
        self.assertEqual(s["confidence_when_action_correct"]["n"], 5)
        self.assertEqual(s["confidence_when_action_wrong"]["mean"], 0.6)
        self.assertIsNotNone(s["prompt_tokens"])
        self.assertIsNotNone(s["latency_s"])
        # 두 정답 기준과 대상 지표
        self.assertEqual(s["action_ideal_accuracy"], round(2 / 9, 4))  # minio 2 (login 이상 조치는 LOCK_ACCOUNT)
        self.assertEqual(s["json_valid_rate"], round(8 / 9, 4))
        self.assertEqual(s["target_match_rate"], 1.0)                  # minio 대상 일치 2/2
        self.assertEqual(s["target_hallucination_rate"], 0.0)
        self.assertEqual(s["downgrade_rate"], 0.0)

    def test_eval_requests_pin_ollama_settings(self):
        body = harness.chat_request({"system": "s", "user": "u", "evidence_ids": ["A1"],
                                     "target_values": {"A1": ["leafy-backend"]}}, 7)
        self.assertEqual(body["model"], "llama3.1:8b")
        self.assertEqual(body["options"], {"temperature": 0.3, "num_ctx": 4096, "num_predict": 400, "seed": 7})
        self.assertEqual(body["format"]["properties"]["action_targets"]["items"]["enum"], ["leafy-backend"])

    def test_legacy_has_no_evidence_ids(self):
        self.assertIsNone(self.summary["legacy"]["evidence_cited_rate"])
        legacy = [r for r in self.records if r["builder"] == "legacy" and r["valid"]]
        self.assertTrue(legacy)

    def test_outputs_written(self):
        with tempfile.TemporaryDirectory() as d:
            harness.write_outputs(self.records, self.summary, d)
            with open(os.path.join(d, "runs.jsonl"), encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh]
            self.assertEqual(len(rows), 18)
            with open(os.path.join(d, "summary.md"), encoding="utf-8") as fh:
                table = fh.read()
            self.assertIn("| 지표 | legacy | v2 |", table)
            self.assertIn("evidence 인용 비율", table)
            self.assertIn("invalid: truncated", table)

    def test_unknown_evidence_counted_when_eval_included(self):
        fixtures = harness.select(harness.load_fixtures(FIXTURES), include_eval=True)
        _, summary = harness.run(fixtures, builders=("v2",), reps=1, chat=fake_chat)
        self.assertIn("unknown_evidence", summary["v2"]["invalid_by_reason"])
        self.assertEqual(summary["v2"]["splits"], {"tuning": 3, "eval": 1})

    def test_call_failure_is_recorded_invalid(self):
        def down(body):
            raise ConnectionError("ollama down")
        recs, s = harness.run(self.fixtures[:1], reps=1, chat=down)
        self.assertEqual(recs[0]["result"]["invalid_reasons"], ["llm_call_failed"])
        self.assertIn("ConnectionError", recs[0]["call_error"])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(harness, "ollama_chat", return_value=fake_chat), \
             mock.patch("builtins.print"):
            code = harness.main(["--fixtures", FIXTURES, "--reps", "1", "--builder", "both", "--out", d])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(os.path.join(d, "summary.json")))


class ArmTest(unittest.TestCase):
    """조치 상한 비교(#122): --arm 이 지침(prompt)과 파서 상한(cap)을 따로 켠다. 대조 픽스처의 RESTART(가짜 답)가 상한 대상이다."""

    def setUp(self):
        self.fixtures = harness.select(harness.load_fixtures(FIXTURES))

    def run_arm(self, arm, bindings=None):
        return harness.run(self.fixtures, builders=("v2",), reps=2, chat=fake_chat, arm=arm, bindings=bindings)

    def control(self, records):
        return [r for r in records if r["is_control"] and r["valid"]]

    def test_none_is_the_uncapped_baseline(self):
        records, summary = self.run_arm("none")
        self.assertNotIn("ESCALATION RULES", records[0]["prompt"]["system"])
        self.assertTrue(all(r["result"]["action_type"] == "RESTART" for r in self.control(records)))
        self.assertEqual((summary["v2"]["cap_rate"], summary["v2"]["cap_by_reason"]), (0.0, {}))
        self.assertTrue(all(r["arm"] == "none" for r in records))

    def test_both_caps_restart_without_degradation_evidence(self):
        records, summary = self.run_arm("both")
        self.assertIn("ESCALATION RULES", records[0]["prompt"]["system"])
        for r in self.control(records):     # 대조 픽스처에는 재시작·5xx·OOM 신호가 없다
            self.assertFalse(r["evidence_profile"]["service_degraded"])
            self.assertEqual((r["result"]["action_type"], r["result"]["proposed_action"], r["result"]["cap_reason"]),
                             ("NOTIFY", "RESTART", "restart_requires_degradation_evidence"))
            self.assertTrue(r["over_response"])     # NOTIFY 도 정답 NONE 보다 강하다 — 과잉대응은 남는다
        minio = [r for r in records if r["scenario_id"].startswith("f2_a") and r["valid"]]
        self.assertTrue(minio)
        for r in minio:                     # 룰 식 up==0 → 대상 다운 → RESTART 유지
            self.assertTrue(r["evidence_profile"]["service_degraded"])
            self.assertEqual((r["result"]["action_type"], r["result"]["cap_reason"]), ("RESTART", None))
        s = summary["v2"]
        self.assertEqual(s["cap_rate"], round(2 / 5, 4))        # 유효 5 (대조 2 + 로그인 2 + minio 1) 중 대조 2
        self.assertEqual(s["cap_harm_rate"], 0.0)
        self.assertEqual(s["cap_by_reason"], {"restart_requires_degradation_evidence": 2})
        self.assertIn("조치 상한 적용률", harness.render_table(summary))
        self.assertIn("cap: restart_requires_degradation_evidence", harness.render_table(summary))

    def test_prompt_and_cap_are_independent(self):
        records, summary = self.run_arm("prompt")
        self.assertIn("ESCALATION RULES", records[0]["prompt"]["system"])
        self.assertEqual(summary["v2"]["cap_rate"], 0.0)
        records, summary = self.run_arm("cap")
        self.assertNotIn("ESCALATION RULES", records[0]["prompt"]["system"])
        self.assertEqual(summary["v2"]["cap_by_reason"], {"restart_requires_degradation_evidence": 2})

    def test_legacy_builder_ignores_prompt_arm(self):
        records, _ = harness.run(self.fixtures[:1], builders=("legacy",), reps=1, chat=fake_chat, arm="both")
        self.assertNotIn("ESCALATION RULES", records[0]["prompt"]["system"])

    def test_cli_arm(self):
        with tempfile.TemporaryDirectory() as d, \
             mock.patch.object(harness, "ollama_chat", return_value=fake_chat), \
             mock.patch("builtins.print"):
            self.assertEqual(harness.main(["--fixtures", FIXTURES, "--reps", "1", "--arm", "none", "--out", d]), 0)
            with open(os.path.join(d, "runs.jsonl"), encoding="utf-8") as fh:
                self.assertTrue(all(json.loads(line)["arm"] == "none" for line in fh))


    def test_bindings_arm_downgrades_actions_the_bindings_do_not_allow(self):
        # 바인딩 파일은 있지만 테스트 픽스처의 대상은 어디에도 묶여 있지 않다 → Docker 조치 전부 실행 불가 (fail closed).
        records, summary = self.run_arm("bindings", bindings={})
        self.assertTrue(all(r["arm"] == "bindings" and r["allowed_actions"] == ["NONE", "NOTIFY"] for r in records))
        self.assertIn("cannot be executed on this target", records[0]["prompt"]["system"])
        self.assertNotIn("ESCALATION RULES", records[0]["prompt"]["system"])   # bindings = 상한 + 바인딩, 지침 없음
        for r in self.control(records):
            self.assertEqual((r["result"]["action_type"], r["result"]["proposed_action"], r["result"]["cap_reason"]),
                             ("NOTIFY", "RESTART", "action_not_executable:RESTART"))
        downgraded = [r for r in records if r["valid"] and r["result"]["cap_reason"]]
        self.assertTrue(downgraded)
        self.assertEqual(summary["v2"]["cap_by_reason"], {"action_not_executable:RESTART": len(downgraded)})

    def test_other_arms_ignore_bindings(self):
        records, _ = self.run_arm("both", bindings={})
        self.assertTrue(all(r["allowed_actions"] is None for r in records))
        self.assertNotIn("cannot be executed on this target", records[0]["prompt"]["system"])


class ScoreTest(unittest.TestCase):
    def result(self, **kw):
        base = {"analysis_status": "valid", "action_type": "NOTIFY", "action_targets": [], "threat_level": "medium",
                "incident_class": "attack", "evidence": ["A1"], "target_validation": "not_applicable",
                "target_reason": None, "proposed_action": None, "confidence": 0.8}
        base.update(kw)
        return {"scenario_id": "s1_c_login_bruteforce", "result": base}

    def test_downgraded_hallucination_counts_both_ways(self):
        sc = harness.score(self.result(target_validation="downgraded", target_reason="target_not_in_evidence",
                                       proposed_action="LOCK_ACCOUNT"))
        self.assertTrue(sc["action_correct"])          # 최종 NOTIFY = 현재 대체 조치
        self.assertFalse(sc["action_ideal_correct"])   # 이상 조치는 LOCK_ACCOUNT
        self.assertTrue(sc["downgraded"])
        self.assertTrue(sc["target_hallucinated"])

    def test_ideal_action_hit_with_validated_target(self):
        sc = harness.score(self.result(action_type="LOCK_ACCOUNT", action_targets=["account:s1c_test"],
                                       target_validation="validated"))
        self.assertTrue(sc["action_ideal_correct"])
        self.assertFalse(sc["action_correct"])
        self.assertFalse(sc["target_hallucinated"])
        self.assertIsNone(sc["target_match"])          # 레지스트리 대상이 서술형이라 일치 채점 제외

    def test_validated_recommendation_counts_for_ideal_action(self):
        """2차 권장 조치(실행 안 함, #109): 최종은 NOTIFY(현재 대체 정답), 이상 조치는 권장 조치로 채점."""
        rec = dict(self.result(proposed_action="BLOCK_PATH", recommended_action="BLOCK_PATH",
                               action_parameters={"path": "/api/plants/search"}), scenario_id="s1_a_input_attack")
        sc = harness.score(rec)
        self.assertTrue(sc["action_correct"])
        self.assertTrue(sc["action_ideal_correct"])

    def test_cap_harm_when_llm_was_right(self):
        rec = dict(self.result(action_type="NOTIFY", proposed_action="RESTART",
                               cap_reason="restart_requires_degradation_evidence"),
                   scenario_id="f1_c_oom_restart")                 # 정답 RESTART 였는데 상한으로 깎임
        out = harness.score(rec)
        self.assertEqual((out["capped"], out["cap_harm"], out["action_correct"], out["under_response"]),
                         (True, True, False, True))
        rec = dict(self.result(action_type="NOTIFY", proposed_action="ISOLATE",
                               cap_reason="isolate_requires_outbound_evidence"),
                   scenario_id="s1_c_login_bruteforce")             # 정답 NOTIFY — 상한이 정답을 만들었다
        out = harness.score(rec)
        self.assertEqual((out["capped"], out["cap_harm"], out["action_correct"]), (True, False, True))
        self.assertEqual(harness.score(dict(self.result(), scenario_id="s1_c_login_bruteforce"))["capped"], False)

    def test_rejected_recommendation_does_not_count_for_ideal_action(self):
        rec = dict(self.result(proposed_action="BLOCK_PATH", recommendation_reason="parameter_not_offered:path"),
                   scenario_id="s1_a_input_attack")
        self.assertFalse(harness.score(rec)["action_ideal_correct"])

    def test_multi_step_ideal(self):
        rec = {"scenario_id": "s2_e_db_bulk_read", "result": self.result(action_type="ISOLATE",
               action_targets=["leafy-backend"], target_validation="validated")["result"]}
        sc = harness.score(rec)
        self.assertTrue(sc["action_ideal_correct"])     # ISOLATE+KILL_SESSIONS 중 하나
        self.assertIsNone(sc["target_match"])           # 대상이 서술형('조회 세션' 등)


class E2EScoreTest(unittest.TestCase):
    def setUp(self):
        from eval import e2e_score
        self.e2e = e2e_score
        self.dir = tempfile.mkdtemp()
        self.runs = os.path.join(self.dir, "runs.jsonl")
        with open(self.runs, "w", encoding="utf-8") as fh:
            for sid, variant, start, end in (("f2_a_minio_outage", "full-stop", "10:00", "10:05"),
                                             ("c_e_password_mistype", "occasional", "11:00", "11:05"),
                                             ("c_g_jvm_normal_memory", "unlisted-variant", "12:00", "12:05")):
                fh.write(json.dumps({"scenario_id": sid, "variant_id": variant, "seed": 1, "status": "ok",
                                     "started_at": f"2026-11-20T{start}:00+00:00",
                                     "ended_at": f"2026-11-20T{end}:00+00:00"}) + "\n")

    def entry(self, starts, **result):
        base = {"root_cause": "x", "incident_class": "failure", "action_type": "RESTART",
                "action_targets": ["leafy-minio"], "target_evidence": ["A1"], "threat_level": "medium",
                "evidence": ["A1"], "confidence": 0.9, "analysis_status": "valid", "invalid_reasons": [],
                "target_validation": "validated", "target_reason": None, "proposed_action": None}
        base.update(result)
        return {"schema_version": "2.0", "alert_name": "MinioDown", "alert_fingerprint": "fp" + starts,
                "alert_starts_at": f"2026-11-20T{starts}Z", "result": base}

    def write(self, entries, loki=False):
        path = os.path.join(self.dir, "rca.json" if loki else "rca.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            if loki:   # Loki query_range 응답 형식
                json.dump({"status": "success", "data": {"resultType": "streams", "result": [
                    {"stream": {"job": "aiops-llm"}, "values": [["1", json.dumps(e)] for e in entries]}]}}, fh)
            else:
                fh.write("\n".join(json.dumps(e) for e in entries) + "\n")
        return path

    def test_pairs_scores_and_excludes(self):
        entries = [self.entry("10:02:00"),
                   self.entry("11:03:00", action_type="NOTIFY", action_targets=[], target_evidence=[],
                              incident_class="benign", threat_level="low", target_validation="downgraded",
                              target_reason="target_not_in_evidence", proposed_action="RESTART"),
                   self.entry("12:01:00"),            # 평가 분할 → 기본 제외
                   self.entry("15:00:00")]            # 실행 기록 없음
        for loki in (False, True):
            out = os.path.join(self.dir, f"out{loki}")
            with mock.patch("builtins.print"):
                code = self.e2e.main(["--results", self.write(entries, loki), "--runs", self.runs, "--out", out])
            self.assertEqual(code, 0)
            with open(os.path.join(out, "summary.json"), encoding="utf-8") as fh:
                doc = json.load(fh)
            s = doc["summary"]["e2e"]
            self.assertEqual(s["runs"], 2)
            self.assertEqual(s["action_accuracy"], 0.5)          # minio RESTART 정답, 대조는 NOTIFY(정답 NONE)
            self.assertEqual(s["target_match_rate"], 1.0)
            self.assertEqual(s["target_hallucination_rate"], 0.5)
            self.assertEqual(s["downgrade_rate"], 0.5)
            self.assertEqual(sorted(r["reason"] for r in doc["skipped"]), ["eval_split_excluded", "no_run"])

    def test_include_eval(self):
        path = self.write([self.entry("12:01:00")])
        with mock.patch("builtins.print"):
            self.assertEqual(self.e2e.main(["--results", path, "--runs", self.runs]), 1)
            self.assertEqual(self.e2e.main(["--results", path, "--runs", self.runs, "--include-eval"]), 0)


class LegacyEvalRegressionTest(unittest.TestCase):
    """1학기 eval(8케이스)은 회귀용으로 그대로 import·구성된다."""

    def test_legacy_eval_still_loads(self):
        from eval import run_eval, test_cases
        self.assertEqual(len(test_cases.TEST_CASES), 8)
        self.assertTrue(run_eval.SYSTEM_PROMPT_FEWSHOT)


if __name__ == "__main__":
    unittest.main()
