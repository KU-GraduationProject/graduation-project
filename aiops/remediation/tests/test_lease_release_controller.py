"""Operator -> signed Controller -> Slack approval -> signed Agent lease release."""
import asyncio
import json
import time
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import urlencode

from executor.base import DisabledExecutor
from security import service_auth, signing
from tests import test_phase2_integration as phase2
from tests import test_remote_agent as agent_tests
from tests import test_remote_controller as controller_tests


class LeaseReleaseControllerTest(unittest.TestCase):
    post_action = phase2.Phase2Base.post_action
    post_slack = phase2.Phase2Base.post_slack
    propose_approve = controller_tests.RemoteControllerTest.propose_approve

    def setUp(self):
        controller_tests.RemoteControllerTest.setUp(self)
        self.main.notifier.send_lease_release_request = AsyncMock(return_value={"sent": True})
        self.record = self.propose_approve()
        self.fake.connect_applies = False
        asyncio.run(self.main._on_ttl_event(self.record, [], "RECOVERY_APPROVAL_REQUIRED"))
        self.main.record_store.update(self.record.remediation_id, state="RECOVERY_APPROVAL_REQUIRED")
        action = phase2.approve_form("ISOLATE", self.record.remediation_id, action_id="approve_recovery")
        response = self.post_slack(action, nonce=1)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn(self.record.state, {"RECOVERY_FAILED", "RECOVERY_UNKNOWN"})

    def operator(self, operation, *, signed=True, **inputs):
        path = "/lease-release/" + operation
        payload = {"operation": operation + "_lease_release", "remediation_id": self.record.remediation_id,
                   "target": agent_tests.TARGET, **inputs}
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if signed:
            ts = str(int(time.time()))
            headers.update({service_auth.TIMESTAMP_HEADER: ts,
                            service_auth.SIGNATURE_HEADER: signing.sign(phase2.API_KEY, ts, body)})
        return self.client.post(path, content=body, headers=headers)

    def propose_release(self):
        preview = self.operator("preview")
        self.assertEqual(preview.status_code, 200, preview.text)
        snapshot_digest = preview.json()["snapshot_digest"]
        proposal = self.operator("request", snapshot_digest=snapshot_digest, reason="Manually verified")
        self.assertEqual(proposal.status_code, 200, proposal.text)
        self.main.notifier.send_lease_release_request.assert_awaited_once()
        return proposal.json()["approval_id"]

    def slack(self, approval_id, *, user="ULEASE", channel="CTEST", nonce=2):
        payload = {"type": "block_actions", "team": {"id": "TTEST"}, "channel": {"id": channel},
                   "user": {"id": user}, "actions": [{"action_id": "approve_lease_release", "value": approval_id}]}
        return self.post_slack(urlencode({"payload": json.dumps(payload)}), nonce)

    def test_operator_observes_and_slack_approves_without_changing_recovery_result(self):
        before = self.record.as_dict()
        calls = list(self.fake.calls)
        approval_id = self.propose_release()
        self.assertEqual(self.fake.calls, calls)
        self.assertEqual(self.slack(approval_id, channel="COTHER").status_code, 403)
        original_request = self.main.executor.request

        def inspect_durable_approval(method, path, payload=None):
            if path == "/v1/lease-releases":
                restored = self.main.store_mod.RecordStore(self.main.record_store.path)
                approved = restored.get_lease_release(approval_id)
                self.assertEqual(approved["state"], "dispatching")
                self.assertEqual(approved["approved_by"], "ULEASE")
            return original_request(method, path, payload)

        with patch.object(self.main.executor, "request", side_effect=inspect_durable_approval) as send:
            response = self.slack(approval_id, nonce=3)
            send.assert_called_once()
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["status"], "lease_released")
        self.assertEqual(response.json()["approved_by"], "ULEASE")
        self.assertEqual(self.fake.calls, calls)
        self.assertEqual(self.main.record_store.get(self.record.remediation_id).as_dict(), before)
        self.assertEqual(self.slack(approval_id, nonce=4).status_code, 409)
        restored = self.main.store_mod.RecordStore(self.main.record_store.path)
        self.assertEqual(restored.get_lease_release(approval_id)["state"], "lease_released")
        fresh = agent_tests.command("RESTART", rid="after-lease-release")
        agent = self.client
        self.client = self.agent_client
        try:
            self.assertEqual(agent_tests.send(self, fresh).status_code, 200)
        finally:
            self.client = agent

    def test_signed_operator_request_cannot_choose_approver_or_stale_state(self):
        self.assertEqual(self.operator("preview", signed=False).status_code, 401)
        preview = self.operator("preview")
        self.assertEqual(preview.status_code, 200, preview.text)
        digest = preview.json()["snapshot_digest"]
        self.assertEqual(self.operator("request", snapshot_digest=digest, reason="Checked", approved_by="spoofed").status_code, 422)
        self.assertEqual(self.operator("request", snapshot_digest="0" * 64, reason="Checked").status_code, 409)
        self.main.notifier.send_lease_release_request.assert_not_awaited()

    def test_expired_and_disabled_approval_do_not_dispatch_to_agent(self):
        approval_id = self.propose_release()
        original = self.main.executor
        with patch.object(self.main, "executor", DisabledExecutor()):
            self.assertEqual(self.slack(approval_id).status_code, 409)
        deadline = self.main.record_store.get_lease_release(approval_id)["expires_at"]
        with patch.object(original, "request", wraps=original.request) as send:
            with patch("time.time", return_value=deadline):
                result = asyncio.run(self.main.handle_socket_action({"type": "block_actions",
                    "team": {"id": "TTEST"}, "channel": {"id": "CTEST"}, "user": {"id": "ULEASE"},
                    "actions": [{"action_id": "approve_lease_release", "value": approval_id}]}))
            self.assertEqual(result.status_code, 409)
            send.assert_not_called()

    def test_snapshot_changes_after_proposal_and_agent_rejects_release(self):
        approval_id = self.propose_release()
        self.doc["State"]["StartedAt"] = "changed-after-review"
        response = self.slack(approval_id)
        self.assertEqual(response.status_code, 409, response.text)
        self.assertEqual(self.main.record_store.get_lease_release(approval_id)["state"], "rejected")
