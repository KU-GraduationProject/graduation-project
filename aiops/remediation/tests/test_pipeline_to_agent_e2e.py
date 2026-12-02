"""Detection payload -> RCA fixture -> real Pipeline/Controller/Agent -> health -> service recovery time.

LLM/collectors/Slack/health metrics and Docker are fixtures. All application paths,
HMAC checks, HTTP parsing and durable state transitions run in process.
"""
import asyncio
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import runpy
import sys
import time
import unittest
from unittest.mock import AsyncMock, patch

import httpx
import service_verification
from tests import test_remote_deployment_flow as remote_fixture
from tests import test_service_verification as health_fixture


@contextmanager
def pipeline_image():
    # The real services intentionally have separate import roots/images. Isolate
    # those roots temporarily without subprocesses or changing application code.
    roots = {"main", "config", "schemas", "policy", "security", "collector", "prompt", "identity", "correlation"}
    affected = lambda name: name.split(".")[0] in roots
    snapshot = {name:module for name,module in sys.modules.items() if affected(name)}
    path = Path(__file__).resolve().parents[2] / "pipeline"
    for name in snapshot:
        sys.modules.pop(name, None)
    sys.path.insert(0, str(path))
    try:
        yield runpy.run_path(str(path / "main.py"), run_name="pipeline_image_fixture")
    finally:
        sys.path.remove(str(path))
        for name in list(sys.modules):
            if affected(name):
                sys.modules.pop(name, None)
        sys.modules.update(snapshot)


class PipelineAgentEndToEndTests(unittest.TestCase):
    def setUp(self):
        remote_fixture.RemoteDeploymentFlowTests.setUp(self)

    post_action = remote_fixture.RemoteDeploymentFlowTests.post_action
    post_slack = remote_fixture.RemoteDeploymentFlowTests.post_slack
    approve = remote_fixture.RemoteDeploymentFlowTests.approve

    def test_detection_to_rca_manual_approval_remote_recreate_health_and_durable_service_recovery(self):
        identity = self.fixture.identity
        profile = health_fixture.profile()
        profile["profiles"][0]["identity"] = identity
        profile_path = Path(self.fixture.tmp.name) / "health.json"
        profile_path.write_text(json.dumps(profile))
        sent = []
        original_client = httpx.AsyncClient
        async def controller_http(request):
            sent.append(request)
            async with original_client(transport=httpx.ASGITransport(app=self.main.app), base_url="http://controller") as client:
                return await client.post(request.url.path, content=request.content, headers=dict(request.headers))
        with patch.dict("os.environ", {service_verification.CONFIG_ENV:str(profile_path)}), pipeline_image() as pipeline:
            from identity import parse_bindings, LogEvidence, MetricEvidence
            from collector.network import NetworkContext
            binding = parse_bindings(json.dumps([{"identity":identity, "match":{"site":identity["site"], "target":identity["target"]}}]))[0]
            anchor = datetime.now(timezone.utc)
            network = NetworkContext("backend", anchor, anchor, provenance={"status":"empty"})
            result = pipeline["LLMAnalysisResult"](root_cause="Synthetic deployment configuration failure",
                incident_class="failure", action_type="RECREATE", action_targets=[identity["target"]],
                evidence=["fixture app errors"], confidence=.95, threat_level="high")
            self.assertEqual(result.analysis_status, "valid")
            alert = pipeline["Alert"](status="firing", startsAt=datetime.fromtimestamp(time.time()-120, timezone.utc).isoformat(),
                fingerprint="pipeline-agent-fixture", labels=pipeline["AlertLabel"](alertname="UnauthorizedDataTransfer", **identity))
            settings = pipeline["settings"]
            with ExitStack() as stack:
                stack.enter_context(patch.object(settings,"remediation_approval_enabled",True))
                stack.enter_context(patch.object(settings,"remediation_notification_enabled",False))
                stack.enter_context(patch.object(settings,"remediation_api_key",self.main.REMEDIATION_API_KEY))
                # run_path returns a copy; functions retain their original globals.
                globals_ = pipeline["analyze_alerts"].__globals__
                stack.enter_context(patch.dict(globals_, {"_observation_bindings":(binding,),
                    "call_llm":AsyncMock(return_value=result), "push_to_loki":AsyncMock(return_value=True)}))
                stack.enter_context(patch.object(pipeline["metrics_collector"],"fetch_around",AsyncMock(return_value=MetricEvidence(status="empty"))))
                stack.enter_context(patch.object(pipeline["logs_collector"],"fetch",AsyncMock(return_value=LogEvidence([{"line":"fixture"}],status="ok"))))
                stack.enter_context(patch.object(pipeline["network_collector"],"fetch",AsyncMock(return_value=network)))
                stack.enter_context(patch.object(pipeline["prompt_builder"],"build",return_value={"system":"fixture","user":"fixture"}))
                stack.enter_context(patch.object(httpx,"AsyncClient",side_effect=lambda **kw:original_client(transport=httpx.MockTransport(controller_http),**kw)))
                asyncio.run(pipeline["analyze_alerts"]([alert]))
            self.assertEqual(len(sent),1)
            self.assertEqual(json.loads(sent[0].content)["operation"],"propose_manual_action")
            records = self.main.record_store.all()
            self.assertEqual(len(records),1)
            record = records[0]
            self.assertEqual(record.state,"AWAITING_APPROVAL")
            self.assertEqual(self.fixture.fake.calls,[])
            self.assertEqual(record.service_verification["state"],"PENDING")
            response = self.approve("RECREATE",record.remediation_id)
            self.assertEqual(response.json()["record_state"],"VERIFIED",response.text)
            self.assertIsNone(record.time_to_service_recovery())
            verified_at = datetime.fromisoformat(record.action_verified_at).timestamp()
            now = verified_at + 10
            def health_http(request):
                if request.url.host == "health.fixture.invalid":
                    return httpx.Response(200,json={"status":"UP"})
                value = str(now) if request.url.params["query"].startswith("timestamp(") else "1"
                return httpx.Response(200,json={"status":"success","data":{"resultType":"vector",
                    "result":[{"metric":{},"value":[now,value]}]}})
            with httpx.Client(transport=httpx.MockTransport(health_http)) as checks:
                for offset in (10,20,30):
                    now = verified_at + offset
                    service_verification.verify_record(self.main.record_store,record,now=now,client=checks)
            self.assertEqual(record.service_verification["state"],"RECOVERED")
            self.assertGreaterEqual(record.time_to_service_recovery(),120)
            restored = self.main.store_mod.RecordStore(self.main.record_store.path)
            restored.load()
            self.assertEqual(restored.get(record.remediation_id).time_to_service_recovery(),record.time_to_service_recovery())



class StubEgress:
    """Agent 쪽 native egress 실행기 대역. 실제 iptables·helper 는 tests/test_egress.py 가 FakeDocker 로 검사한다."""
    name = "egress"

    def __init__(self, container_id):
        self.container_id, self.dispatched = container_id, []

    def plan_record(self, identity, targets, action, parameters):
        from executor.managed import seal_plan
        return {identity["target"]: seal_plan({"executor": self.name, "identity": identity, "target": identity["target"],
            "action_type": action, "parameters": parameters, "operator_config": {},
            "pre_snapshot": {"container_id": self.container_id}})}

    def validate_record(self, record):
        fresh = self.plan_record(record.identity, record.targets, record.action_type, record.action_parameters)
        return None if fresh == record.target_bindings else "stub_plan_changed"

    def execute_record(self, record, target, approved_by=None):
        from executor.base import succeeded
        from executor.managed import check_record
        check_record(record, self.name)
        self.dispatched.append(dict(record.action_parameters))
        return succeeded(record.action_type, target, "fake_owned_rule_verified", after={"owned_rule_verified": True})


class PipelineEgressProposalTests(unittest.TestCase):
    """검증된 BLOCK_EGRESS 권장(#109) -> 실제 Pipeline 전달 -> Controller 수동 승인 -> Agent 실행 (#89)."""
    post_action = PipelineAgentEndToEndTests.post_action
    post_slack = PipelineAgentEndToEndTests.post_slack

    def approve(self, action, rid):
        from tests.test_phase2_integration import approve_form
        form = approve_form(action, rid, targets=[self.fixture.identity["target"]])
        return self.post_slack(form.replace("UnauthorizedDataTransfer", "V2RepeatedExternalConnections"))

    def setUp(self):
        PipelineAgentEndToEndTests.setUp(self)
        target = self.fixture.identity["target"]
        container = self.agent_config.targets[target]
        container.actions.extend(["BLOCK_EGRESS", "UNBLOCK_EGRESS"])
        path = Path(os.environ["REMEDIATION_TARGET_BINDINGS_PATH"])
        bindings = json.loads(path.read_text())
        bindings["bindings"][0]["container"] = container.model_dump()
        path.write_text(json.dumps(bindings))
        self.native = StubEgress(container.container_id)
        self.service._managed_executors.update(BLOCK_EGRESS=self.native, UNBLOCK_EGRESS=self.native)

    def run_pipeline(self, *, enabled=True, auto=False, label_ip="203.0.113.7"):
        identity = self.fixture.identity
        sent = []
        original_client = httpx.AsyncClient
        async def controller_http(request):
            sent.append(request)
            async with original_client(transport=httpx.ASGITransport(app=self.main.app), base_url="http://controller") as client:
                return await client.post(request.url.path, content=request.content, headers=dict(request.headers))
        with pipeline_image() as pipeline:
            from identity import ObservationIdentity
            # schemas/recommend.validate_recommendation 을 통과한 결과 모양: NOTIFY + recommended_action.
            result = pipeline["LLMAnalysisResult"](root_cause="Repeated small connections to one unlisted destination",
                incident_class="attack", action_type="NOTIFY", action_targets=[], evidence=["A1", "N1"],
                confidence=.9, threat_level="high", proposed_action="BLOCK_EGRESS", recommended_action="BLOCK_EGRESS",
                action_parameters={"destination_ip": "203.0.113.7", "destination_port": 4444, "protocol": "tcp"})
            alert = pipeline["Alert"](status="firing", startsAt=datetime.fromtimestamp(time.time()-60, timezone.utc).isoformat(),
                fingerprint="egress-fixture-1", labels=pipeline["AlertLabel"](alertname="V2RepeatedExternalConnections",
                    v2_dst_ip=label_ip, v2_dst_port="4444", v2_protocol="tcp", **identity))
            settings = pipeline["settings"]
            with ExitStack() as stack:
                stack.enter_context(patch.object(settings, "remediation_approval_enabled", True))
                stack.enter_context(patch.object(settings, "remediation_notification_enabled", False))
                stack.enter_context(patch.object(settings, "remediation_egress_proposal_enabled", enabled))
                stack.enter_context(patch.object(settings, "remediation_auto_execute_enabled", auto))
                stack.enter_context(patch.object(settings, "remediation_api_key", self.main.REMEDIATION_API_KEY))
                stack.enter_context(patch.object(httpx, "AsyncClient", side_effect=lambda **kw: original_client(transport=httpx.MockTransport(controller_http), **kw)))
                status = asyncio.run(pipeline["forward_to_remediation"](alert, result, ObservationIdentity(**identity), "resolved"))
        return sent, status

    def test_recommended_block_egress_needs_slack_approval_then_runs_on_agent(self):
        self.remote.supports_managed = True   # REMEDIATION_REMOTE_MANAGED_ENABLED=true
        sent, status = self.run_pipeline(auto=True)   # 자동 실행 플래그가 켜져 있어도 수동 승인
        self.assertEqual(len(sent), 1)
        body = json.loads(sent[0].content)
        self.assertEqual(body["operation"], "propose_manual_action")
        expected = {"destination_ip": "203.0.113.7", "destination_port": 4444, "protocol": "tcp", "flow_id": "egress-fixture-1"}
        self.assertEqual(body["plan"]["parameters"], expected)
        self.assertEqual(status["handoff_status"], "approval_pending", status)
        record = self.main.record_store.get(status["remediation_id"])
        self.assertEqual((record.action_type, record.state), ("BLOCK_EGRESS", "AWAITING_APPROVAL"))
        self.assertEqual(self.native.dispatched, [])
        response = self.approve("BLOCK_EGRESS", record.remediation_id)
        self.assertEqual(response.json()["record_state"], "VERIFIED", response.text)
        self.assertEqual(self.native.dispatched, [expected])
        self.assertEqual(self.fixture.fake.calls, [])

    def test_remote_managed_actions_stay_fail_closed_until_operator_enables_them(self):
        sent, status = self.run_pipeline()
        self.assertEqual(len(sent), 1)
        self.assertEqual(status["handoff_status"], "approval_proposal_not_accepted")
        self.assertEqual([(r.action_type, r.state) for r in self.main.record_store.all()], [("BLOCK_EGRESS", "BLOCKED")])
        self.assertEqual(self.native.dispatched, [])

    def test_disabled_or_mismatched_destination_is_not_proposed(self):
        self.remote.supports_managed = True
        sent, status = self.run_pipeline(enabled=False)
        self.assertEqual((sent, status["proposal_reason"]), ([], "unsupported_forward_action"))
        sent, status = self.run_pipeline(label_ip="198.51.100.9")
        self.assertEqual((sent, status["proposal_reason"]), ([], "egress_destination_must_match_current_alert"))
        self.assertEqual(self.main.record_store.all(), [])
