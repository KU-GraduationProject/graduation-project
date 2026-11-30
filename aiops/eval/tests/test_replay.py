"""
재생 픽스처 도구 (eval/replay.py) — 합성 경보 생성·수집 흐름·픽스처 표시. 수집기는 가짜로 대체한다.

실행 (aiops 디렉터리에서):
    python -m unittest discover -s eval/tests -t . -v
"""
import asyncio
import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

from eval import harness, replay  # harness 가 pipeline·scenarios 경로를 sys.path 에 넣는다
from collector.network import NetworkContext
from identity import LogEvidence, MetricEvidence, parse_bindings
from v2 import fixtures

T0 = datetime(2026, 11, 29, 16, 0, 0, tzinfo=timezone.utc)
BINDINGS = parse_bindings(json.dumps([{
    "identity": {"site": "gc-pc", "service": "backend", "runtime": "container", "target": "leafy-backend",
                 "source": "gc-pc-docker"},
    "match": {"site": "gc-pc", "target": "leafy-backend"},
    "logs": {"site": "gc-pc", "service": "backend", "runtime": "container", "container_name": "leafy-backend"},
    "metrics": {"job": "leafy-telemetry", "instance": "leafy-pc:9108", "id": "/docker/" + "a" * 64, "site": "gc-pc", "service": "backend",
                "runtime": "container", "target": "leafy-backend", "source": "gc-pc-docker"},
}]))
DEFS = {"defaults": {"fire_before_end_seconds": 30, "labels": {"site": "gc-pc", "source": "gc-pc-docker"},
                     "annotations": {"summary": "synthetic"}},
        "scenarios": {"f2_e_app_pool_leak": {
            "alertname": "V2ConnectionPoolExhausted", "window_seconds": 300,
            "labels": {"service": "backend", "runtime": "container", "target": "leafy-backend", "severity": "warning"},
            "annotations": {"container": "leafy-backend"}}}}


def run(sid="f2_e_app_pool_leak", minutes=7, variant="gradual-leak", seed=1, status="ok"):
    return {"scenario_id": sid, "variant_id": variant, "seed": seed, "status": status,
            "started_at": T0.isoformat(), "ended_at": (T0 + timedelta(minutes=minutes)).isoformat()}


class FakeCollectors:
    """수집기 호출 인자를 기록하고 고정 결과를 돌려준다."""
    def __init__(self):
        self.calls = {}

        class _M:
            async def fetch_around(_s, container, alert_time, ctx):
                self.calls["metrics"] = (container, alert_time, ctx)
                return MetricEvidence({"cpu": [{"labels": {}, "values": [{"t": alert_time.timestamp(), "v": 0.4}]}]},
                                      status="ok")

        class _L:
            async def fetch(_s, ctx, limit, direction):
                self.calls["logs"] = (ctx, limit, direction)
                return LogEvidence([{"ts": ctx.end.timestamp(), "labels": {"service": "backend"},
                                     "line": "WARN pool acquire timeout password=hunter2"}], status="ok")

        class _N:
            async def fetch(_s, ctx):
                self.calls["network"] = ctx
                return NetworkContext(service=ctx.service, start=ctx.start, end=ctx.end)

        self.metrics, self.logs, self.network = _M(), _L(), _N()


class TestSyntheticAlert(unittest.TestCase):
    def test_labels_merge_and_timing(self):
        alert, received = replay.synthetic_alert(run(), DEFS["scenarios"]["f2_e_app_pool_leak"], DEFS["defaults"])
        self.assertEqual(received, T0 + timedelta(minutes=7))
        self.assertEqual(alert.startsAt, "2026-11-29T16:06:30Z")           # 종료 30초 전
        self.assertEqual(alert.labels["alertname"], "V2ConnectionPoolExhausted")
        self.assertEqual(alert.labels.model_dump()["site"], "gc-pc")       # defaults 라벨 병합
        self.assertEqual(alert.annotations, {"summary": "synthetic", "container": "leafy-backend"})
        self.assertTrue(alert.fingerprint.startswith("synthetic-"))

    def test_starts_at_not_before_run_start(self):
        alert, _ = replay.synthetic_alert(run(minutes=0.25), DEFS["scenarios"]["f2_e_app_pool_leak"], DEFS["defaults"])
        self.assertEqual(alert.startsAt, "2026-11-29T16:00:00Z")

    def test_rule_window_optional(self):
        self.assertIsNone(replay.synthetic_rule({"alertname": "X"}))
        rule = replay.synthetic_rule({"alertname": "X", "window_seconds": 120})
        self.assertEqual((rule.window_seconds, rule.source, rule.value), (120, "synthetic", None))

    def test_load_alert_defs_requires_alertname(self):
        with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
            fh.write("scenarios:\n  a:\n    labels: {}\n")
        try:
            with self.assertRaises(ValueError):
                replay.load_alert_defs(fh.name)
        finally:
            os.unlink(fh.name)

    def test_example_defs_load_and_cover_rule_less_bgroup(self):
        defs = replay.load_alert_defs(os.path.join(os.path.dirname(replay.__file__), "replay_alerts.example.yml"))
        self.assertTrue({"s1_d_file_scrape", "s3_a_lateral_connect", "s3_b_container_access", "f1_d_disk_full",
                         "f2_b_db_outage", "f2_e_app_pool_leak"} <= set(defs["scenarios"]))
        for sid, d in defs["scenarios"].items():
            self.assertEqual(fixtures.find_answer_label_keys(d), [], sid)   # 정의 파일에도 정답 라벨 금지


class TestReplayFlow(unittest.TestCase):
    def test_collect_mirrors_pipeline_window_and_marks_synthetic(self):
        fake = FakeCollectors()
        alert, received = replay.synthetic_alert(run(), DEFS["scenarios"]["f2_e_app_pool_leak"], DEFS["defaults"])
        rule = replay.synthetic_rule(DEFS["scenarios"]["f2_e_app_pool_leak"])
        ctx = asyncio.run(replay.collect(alert, received, rule, fake, BINDINGS, {}))
        self.assertTrue(ctx["synthetic_alert"])
        self.assertEqual(ctx["identity_status"], "resolved")
        self.assertEqual(ctx["container"], "leafy-backend")
        alert_time = T0 + timedelta(minutes=6, seconds=30)
        log_ctx, limit, direction = fake.calls["logs"]
        self.assertEqual((limit, direction), (replay.LOG_FETCH_LIMIT, "backward"))
        self.assertEqual(log_ctx.start, alert_time - timedelta(seconds=300) - replay.LOG_WINDOW_MARGIN)
        self.assertEqual(log_ctx.end, received)
        self.assertEqual(fake.calls["metrics"][0], "leafy-backend")
        self.assertNotIn("hunter2", json.dumps(ctx))                        # 비밀값 가림

    def test_replay_to_fixture_to_harness_counts_synthetic(self):
        fake = FakeCollectors()
        with tempfile.TemporaryDirectory() as d:
            ctx_dir, out_dir = os.path.join(d, "ctx"), os.path.join(d, "fx")
            runs = [run(), run(sid="s1_b_recon_scan", variant=None, seed=None),      # 정의 없음 → 건너뜀
                    run(status="error")]                                            # 실패 실행 → 건너뜀
            rows = asyncio.run(replay.replay(runs, DEFS, ctx_dir, fake, BINDINGS, {}))
            self.assertEqual([r["alertname"] for r in rows], ["V2ConnectionPoolExhausted"])
            run_log = os.path.join(d, "runs.jsonl")
            with open(run_log, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(run()) + "\n")
            report = fixtures.build_fixtures_from_contexts(ctx_dir, run_log, out_dir)
            self.assertIsNotNone(report[0]["fixture"], report)
            self.assertIn("synthetic", os.path.basename(report[0]["fixture"]))
            [fx] = harness.load_fixtures(out_dir)
        self.assertTrue(fx["synthetic_alert"])
        self.assertEqual(fixtures.find_answer_label_keys(fx), [])
        inputs = harness.build_inputs(fx)
        self.assertEqual(inputs["rule"].source, "synthetic")
        rec = {"fixture": fx["_file"], "split": fx["_split"], "synthetic": True, "builder": "v2", "valid": True,
               "action_correct": False, "action_ideal_correct": False, "target_match": None,
               "target_hallucinated": False, "downgraded": False, "threat_correct": False, "class_correct": False,
               "evidence_cited": True, "over_response": False, "under_response": False, "is_control": False,
               "result": {"invalid_reasons": [], "confidence": 0.5}, "prompt_tokens_est": 10, "prompt_eval_count": None,
               "input_truncated": False, "latency_s": 1.0, "prompt_leaks": [], "target_proposed": False,
               "scenario_id": fx["scenario_id"]}
        summary = harness.summarize([rec])["v2"]
        self.assertEqual((summary["fixtures"], summary["synthetic_fixtures"]), (1, 1))
        self.assertIn("합성 경보 픽스처 수", harness.render_table({"v2": summary}))


if __name__ == "__main__":
    unittest.main()
