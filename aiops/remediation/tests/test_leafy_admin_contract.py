"""Leafy 관리 API 계약: 실제 HTTPS 실행기와 Leafy 예제 설정, 백엔드 응답 표본(#110).

fixtures/leafy_app_api/*.json 은 Project-Leafy/api-server 의 RemediationAdminApiTest 가
실제 Spring 응답과 같은 키·JSON 타입인지 검사하는 표본이다. 여기서는 그 모양 그대로 응답하는
서버를 상대로 deploy/aiops-pc/remediation-app-api.leafy.example.yml 설정의 실행기를 돌린다.
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

import httpx
import yaml
import store as states
from executor.app_api import AppApiExecutor

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "leafy_app_api"
EXAMPLE = Path(__file__).resolve().parents[3] / "deploy/aiops-pc/remediation-app-api.leafy.example.yml"
API_KEY = "fixture-remediation-api-key"
TARGET = "leafy-backend"


def fixture(name):
    return json.loads((FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def shape(value):
    """키와 JSON 타입만 남긴다(값은 비교하지 않는다)."""
    if isinstance(value, dict):
        return {k: shape(v) for k, v in value.items()}
    return type(value).__name__


def iso(moment):
    return moment.isoformat().replace("+00:00", "Z")


class LeafyBackend:
    """백엔드 RemediationAdminService 의 규칙대로 응답하는 가짜 서버. 응답은 표본 모양을 따른다."""

    def __init__(self, test):
        self.test = test
        self.calls = []
        self.version = 0
        self.locked_until = None
        self.revoked = False
        self.enabled = True
        self.operation = None

    @staticmethod
    def now():
        return datetime.now(timezone.utc).replace(microsecond=0)

    def account(self):
        locked = self.locked_until is not None and self.now() < self.locked_until
        doc = fixture("account_initial")
        doc.update(version=str(self.version), locked=locked, sessions_revoked=self.revoked,
                   lock_expires_at=iso(self.locked_until) if locked else None, last_operation=self.operation)
        return doc

    def feature(self):
        doc = fixture("feature_enabled")
        doc.update(version=str(self.version), enabled=self.enabled, last_operation=self.operation)
        return doc

    def posts(self):
        return [r for r in self.calls if r.method == "POST"]

    def __call__(self, request):
        self.calls.append(request)
        t = self.test
        t.assertEqual(request.headers["X-API-Key"], API_KEY)
        t.assertNotIn("Authorization", request.headers)
        path = request.url.path
        is_account = path.startswith("/api/admin/remediation/accounts/123")
        t.assertTrue(is_account or path.startswith("/api/admin/remediation/features/upload"), path)
        if request.method == "GET":
            t.assertIn(path, {"/api/admin/remediation/accounts/123", "/api/admin/remediation/features/upload"})
        else:
            t.assertEqual(request.method, "POST")
            # 백엔드는 If-Match 가 현재 version 과 다르면 412 를 낸다.
            if request.headers.get("If-Match") != str(self.version):
                return httpx.Response(412, json={"status": 412, "reason": "version_mismatch"})
            key = request.headers["Idempotency-Key"]
            body = json.loads(request.content)
            t.assertEqual(body["target"], TARGET)
            t.assertEqual(body["account_id" if is_account else "feature_id"], "123" if is_account else "upload")
            action = {"lock": "LOCK_ACCOUNT", "unlock": "UNLOCK_ACCOUNT", "revoke-sessions": "REVOKE_SESSION",
                      "disable": "DISABLE_FEATURE", "enable": "ENABLE_FEATURE"}[path.rsplit("/", 1)[1]]
            if action == "LOCK_ACCOUNT":
                t.assertIs(type(body["duration_seconds"]), int)
                self.locked_until = self.now() + timedelta(seconds=body["duration_seconds"])
            elif action == "UNLOCK_ACCOUNT":
                # 백엔드는 잠금 외 조치에 duration_seconds 가 오면 400 이다.
                t.assertNotIn("duration_seconds", body)
                self.locked_until = None
            elif action == "REVOKE_SESSION":
                t.assertNotIn("duration_seconds", body)
                self.revoked = True
            else:
                self.enabled = action == "ENABLE_FEATURE"
            self.version += 1
            self.operation = {"action": action, "idempotency_key": key, "at": iso(self.now())}
        return httpx.Response(200, json=self.account() if is_account else self.feature())


class LeafyAdminContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "leafy-admin.yml"
        self.config = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))
        row = self.config["targets"][TARGET]
        key_file = Path(self.tmp.name) / "leafy_remediation_api_key"
        key_file.write_text(API_KEY + "\n", encoding="utf-8")
        row["token_file"] = str(key_file)
        row["base_url"] = "https://backend.fixture.invalid:8443"
        self.identity = row["identity"]
        self.path.write_text(yaml.safe_dump(self.config), encoding="utf-8")
        self.backend = LeafyBackend(self)
        self.client = httpx.Client(transport=httpx.MockTransport(self.backend))
        self.addCleanup(self.client.close)
        self.executor = AppApiExecutor(client=self.client, config_path=str(self.path))

    def record(self, action, parameters, plans):
        now = datetime.now(timezone.utc)
        record = SimpleNamespace(remediation_id="leafy-contract-record", action_type=action,
            action_parameters=parameters, identity=deepcopy(self.identity), targets=[TARGET],
            executor_name="app_api", requires_approval=True, state="EXECUTING", approved_by="UTEST",
            incident_key="a" * 64, ttl_seconds=None, recovery_mode="none",
            action_hash=states.action_hash(action, [TARGET], None, "none", parameters),
            approval_requested_at=(now - timedelta(seconds=2)).isoformat(),
            approved_at=(now - timedelta(seconds=1)).isoformat(), action_started_at=now.isoformat(),
            approval_expires_at=(now + timedelta(seconds=60)).isoformat(),
            target_bindings=plans, evidence={"targets": deepcopy(plans)})
        if action in {"UNLOCK_ACCOUNT", "ENABLE_FEATURE"}:
            record.recovery_of = "verified-parent-fixture"
        return record

    def execute(self, action, parameters):
        plans = self.executor.plan_record(self.identity, [TARGET], action, parameters)
        posts_before = len(self.backend.posts())
        result = self.executor.execute_record(self.record(action, parameters, plans), TARGET, "UTEST")
        self.assertTrue(result.ok, result)
        self.assertEqual(len(self.backend.posts()), posts_before + 1)
        return result

    def test_example_config_uses_service_key_header(self):
        row = yaml.safe_load(EXAMPLE.read_text(encoding="utf-8"))["targets"][TARGET]
        self.assertEqual((row["token_header"], row["token_scheme"]), ("X-API-Key", "raw"))
        self.assertNotIn("token_env", row)
        self.assertEqual(set(row["actions"]), {"LOCK_ACCOUNT", "REVOKE_SESSION", "DISABLE_FEATURE",
                                               "UNLOCK_ACCOUNT", "ENABLE_FEATURE"})
        self.assertNotIn("ADMIN", row["allowed_account_roles"])

    def test_fake_backend_answers_in_the_recorded_backend_shapes(self):
        self.assertEqual(shape(self.backend.account()), shape(fixture("account_initial")))
        self.assertEqual(shape(self.backend.feature()), shape(fixture("feature_enabled")))
        self.execute("LOCK_ACCOUNT", {"account_id": "123", "duration_seconds": 300})
        self.assertEqual(shape(self.backend.account()), shape(fixture("account_locked")))
        self.backend.locked_until = None
        self.execute("REVOKE_SESSION", {"account_id": "123"})
        self.assertEqual(shape(self.backend.account()), shape(fixture("account_revoked")))
        self.execute("DISABLE_FEATURE", {"feature_id": "upload"})
        self.assertEqual(shape(self.backend.feature()), shape(fixture("feature_disabled")))

    def test_leafy_bounded_account_lock_contract(self):
        result = self.execute("LOCK_ACCOUNT", {"account_id": "123", "duration_seconds": 300})
        self.assertTrue(self.backend.account()["locked"])
        self.assertIn("lock_expires_at", result.after)
        self.assertNotIn(API_KEY, json.dumps(result.as_dict()))

    def test_leafy_session_revocation_contract(self):
        self.execute("REVOKE_SESSION", {"account_id": "123"})
        self.assertTrue(self.backend.revoked)

    def test_leafy_feature_gate_contract(self):
        self.execute("DISABLE_FEATURE", {"feature_id": "upload"})
        self.assertFalse(self.backend.enabled)

    def test_leafy_explicit_unlock_contract(self):
        self.backend.locked_until = self.backend.now() + timedelta(seconds=600)
        self.execute("UNLOCK_ACCOUNT", {"account_id": "123", "reason": "reviewed recovery"})
        self.assertFalse(self.backend.account()["locked"])

    def test_leafy_explicit_enable_feature_contract(self):
        self.backend.enabled = False
        self.execute("ENABLE_FEATURE", {"feature_id": "upload", "reason": "reviewed recovery"})
        self.assertTrue(self.backend.enabled)

    def test_resource_version_change_after_approval_blocks_mutation(self):
        parameters = {"feature_id": "upload"}
        plans = self.executor.plan_record(self.identity, [TARGET], "DISABLE_FEATURE", parameters)
        self.backend.version += 1  # 승인 뒤 다른 조치가 상태를 바꿨다
        result = self.executor.execute_record(self.record("DISABLE_FEATURE", parameters, plans), TARGET, "UTEST")
        self.assertFalse(result.ok)
        self.assertEqual(self.backend.posts(), [])


if __name__ == "__main__":
    unittest.main()
