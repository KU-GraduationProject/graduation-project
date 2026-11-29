"""Operator lease release exercises the signed API and the real SQLite ledger."""
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent.ledger import Ledger
from security.agent_auth import headers
from tests.test_remote_agent import AGENT_ID, KEY, TARGET, command, send, setup_case


RELEASE = "/v1/lease-releases"


class LeaseReleaseTest(unittest.TestCase):
    def setUp(self):
        setup_case(self)

    def preview(self, rid="r1"):
        path = f"/v1/leases/{rid}/{TARGET}"
        return self.client.get(path, headers=headers(KEY, "GET", path, b""))

    def release(self, values):
        body = json.dumps(values).encode()
        return send(self, path=RELEASE, body=body)

    def failed_recovery(self):
        self.assertEqual(send(self).json()["state"], "SUCCESS")
        self.fake.connect_ip = "10.210.0.99"
        result = send(self, command("RECONNECT"), path="/v1/recoveries").json()
        self.assertEqual(result["recovery_state"], "FAILED")
        return result

    def approved(self, rid="r1"):
        preview = self.preview(rid)
        self.assertEqual(preview.status_code, 200, preview.text)
        return {
            "remediation_id": rid, "target": TARGET, "agent_id": AGENT_ID,
            "snapshot_digest": preview.json()["snapshot_digest"],
            "approval_id": "approval1", "approved_by": "operator",
            "reason": "Reviewed network and resource state", "expires_at": int(time.time()) + 90,
        }

    def test_failed_recovery_keeps_lease_until_signed_release_and_audit(self):
        before = self.failed_recovery()
        approved = self.approved()
        calls = list(self.fake.calls)
        self.assertEqual(self.client.get(f"/v1/leases/r1/{TARGET}").status_code, 401)
        self.assertEqual(self.client.post(RELEASE, json=approved).status_code, 401)
        self.assertEqual(send(self, command("RESTART", rid="new")).status_code, 409)
        result = self.release(approved)
        self.assertEqual(result.status_code, 200, result.text)
        audit = result.json()
        self.assertEqual(audit["status"], "lease_released")
        self.assertEqual(audit["approved_by"], approved["approved_by"])
        self.assertEqual(audit["reason"], approved["reason"])
        self.assertEqual(audit["snapshot_digest"], approved["snapshot_digest"])
        self.assertEqual(self.fake.calls, calls)
        persisted = Ledger(self.path).get("r1", TARGET)
        self.assertEqual(persisted["recovery"], before["recovery"])
        self.assertIsNone(persisted["recovery_verified_at"])
        self.assertEqual(persisted["lease_release"], audit)
        self.assertEqual(send(self, command("RESTART", rid="new")).json()["state"], "SUCCESS")

    def test_signature_tamper_transport_replay_and_command_idempotency(self):
        self.failed_recovery()
        approved = self.approved()
        body = json.dumps(approved).encode()
        signed = headers(KEY, "POST", RELEASE, body)
        self.assertEqual(self.client.post(RELEASE, content=body + b" ", headers=signed).status_code, 401)
        success = self.client.post(RELEASE, content=body, headers=signed)
        self.assertEqual(success.status_code, 200)
        self.assertEqual(self.client.post(RELEASE, content=body, headers=signed).status_code, 401)
        self.assertEqual(self.release(approved).json(), success.json())
        self.assertEqual(self.release({**approved, "reason": "another reason"}).status_code, 409)

    def test_expired_or_missing_approval_fails_closed(self):
        self.failed_recovery()
        approved = self.approved()
        self.factory.reset_mock()
        self.assertEqual(self.release({**approved, "expires_at": int(time.time()) - 1}).status_code, 403)
        self.assertEqual(self.release({**approved, "reason": "  "}).status_code, 422)
        del approved["approval_id"]
        self.assertEqual(self.release(approved).status_code, 422)
        self.factory.assert_not_called()
        self.assertEqual(send(self, command("RESTART", rid="new")).status_code, 409)

    def test_expiration_during_snapshot_revalidation_refuses_commit(self):
        self.failed_recovery()
        approved = self.approved()
        inspect = self.service.target_snapshot
        clock = SimpleNamespace(time=time.time)

        def slow_inspect(target):
            snapshot = inspect(target)
            clock.time = lambda: approved["expires_at"]
            return snapshot

        with patch("agent.ledger.time", clock), patch.object(self.service, "target_snapshot", slow_inspect):
            self.assertEqual(self.release(approved).status_code, 403)
        self.assertNotIn("lease_release", self.ledger.get("r1", TARGET))

    def test_runtime_change_or_replacement_rejects_approval(self):
        self.failed_recovery()
        approved = self.approved()
        self.doc["HostConfig"]["Memory"] = 1234
        self.assertEqual(self.release(approved).status_code, 409)
        refreshed = self.approved()
        self.doc["Id"] = "c" * 64
        self.service.config.targets[TARGET].container_id = self.doc["Id"]
        self.assertEqual(self.release(refreshed).status_code, 409)
        self.assertEqual(send(self, command("RESTART", rid="new")).status_code, 403)
        self.assertNotIn("lease_release", self.ledger.get("r1", TARGET))

    def test_pid_and_unrelated_live_fields_do_not_invalidate_approval(self):
        self.failed_recovery()
        approved = self.approved()
        self.doc["State"].update(Pid=832, Health={"Status": "unhealthy", "FailingStreak": 7})
        self.doc["RestartCount"] = 17
        self.assertEqual(self.release(approved).status_code, 200)

    def test_disabled_does_not_inspect_or_release(self):
        self.failed_recovery()
        approved = self.approved()
        self.service.mode = "disabled"
        self.factory.reset_mock()
        self.assertEqual(self.preview().status_code, 403)
        self.assertEqual(self.release(approved).status_code, 403)
        self.factory.assert_not_called()

    def test_record_owner_changes_after_the_approval(self):
        record = self.failed_recovery()
        approved = self.approved()
        self.ledger.save(record, release=True)
        self.ledger.claim(command("RESTART", rid="new-owner"))
        self.assertEqual(self.release(approved).status_code, 409)
        self.assertNotIn("lease_release", self.ledger.get("r1", TARGET))
        self.assertEqual(send(self, command("RESTART", rid="new")).status_code, 409)

    def test_failed_audit_write_rolls_back_release(self):
        self.failed_recovery()
        approved = self.approved()
        with self.ledger.connection() as db:
            db.execute("CREATE TRIGGER deny_audit BEFORE UPDATE ON records "
                       "WHEN NEW.body LIKE '%lease_release%' "
                       "BEGIN SELECT RAISE(ABORT, 'audit disk failure'); END")
        self.assertEqual(self.release(approved).status_code, 503)
        self.assertNotIn("lease_release", self.ledger.get("r1", TARGET))
        self.assertEqual(send(self, command("RESTART", rid="new")).status_code, 409)
        with self.ledger.connection() as db:
            db.execute("DROP TRIGGER deny_audit")
        self.assertEqual(self.release(approved).status_code, 200)

    def test_parallel_releases_return_a_single_audit(self):
        self.failed_recovery()
        approved = self.approved()
        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = list(pool.map(self.release, [approved, approved]))
        self.assertEqual([r.status_code for r in responses], [200, 200])
        self.assertEqual(responses[0].json(), responses[1].json())

    def test_recovery_claim_racing_with_release_wins_before_compare_and_set(self):
        self.fake.disconnect_applies = False
        self.assertEqual(send(self).json()["state"], "FAILED")
        approved = self.approved()
        started, proceed = Event(), Event()
        inspect = self.service.target_snapshot

        def paused_inspect(target):
            snapshot = inspect(target)
            started.set()
            if not proceed.wait(5):
                raise TimeoutError("test release gate")
            return snapshot

        with patch.object(self.service, "target_snapshot", side_effect=paused_inspect):
            with ThreadPoolExecutor(max_workers=1) as pool:
                pending = pool.submit(self.release, approved)
                try:
                    self.assertTrue(started.wait(5))
                    _, claimed = self.ledger.claim_recovery(command("RECONNECT"))
                    self.assertTrue(claimed)
                finally:
                    proceed.set()
                self.assertEqual(pending.result(5).status_code, 409)
        self.assertEqual(self.ledger.get("r1", TARGET)["recovery_state"], "EXECUTING")

    def test_running_work_and_pending_auto_recovery_are_ineligible(self):
        self.ledger.claim(command("RESTART", rid="active"))
        self.assertEqual(self.preview("active").status_code, 409)
        active = self.ledger.get("active", TARGET)
        self.ledger.save(active, release=True)
        self.doc["HostConfig"].update(CpuQuota=120000, CpuPeriod=200000)
        result = self.service.execute(command("THROTTLE"))
        self.assertEqual(result["state"], "SUCCESS")
        result["deadline"] = time.time() - 1
        self.ledger.save(result)
        self.assertEqual(self.preview().status_code, 409)
        _, claimed = self.ledger.claim_recovery(command("UNTHROTTLE"), automatic=True)
        self.assertTrue(claimed)
        self.assertEqual(self.preview().status_code, 409)

    def test_uncertain_dependency_side_effect_is_eligible_without_rewriting_evidence(self):
        record, claimed = self.ledger.claim(command("RESTART"))
        self.assertTrue(claimed)
        record["state"] = "SUCCESS"
        record["evidence"]["dependency_recovery"] = {"status": "UNKNOWN"}
        self.ledger.save(record)
        self.assertEqual(self.release(self.approved()).status_code, 200)
        after = self.ledger.get("r1", TARGET)
        self.assertEqual(after["evidence"], record["evidence"])
        self.assertEqual(after["state"], "SUCCESS")
        self.assertEqual(self.fake.calls, [])
