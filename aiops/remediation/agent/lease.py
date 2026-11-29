"""Operator reconciliation through a signed, snapshot-bound approval."""
import time

from pydantic import Field, field_validator

from agent.contract import StrictModel
from agent.ledger import Conflict, payload_digest
from agent.service import Denied


class LeaseReleaseCommand(StrictModel):
    remediation_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    target: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    snapshot_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    approval_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    approved_by: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)
    expires_at: int

    @field_validator("approved_by", "reason")
    @classmethod
    def nonblank(cls, value):
        if not value.strip():
            raise ValueError("nonblank_approval_fields_required")
        return value


def _require_live(service):
    if service.mode != "live":
        raise Denied("lease_release_requires_live_agent")


def _quote(service, record):
    target = record["target"]
    try:
        live = service.target_snapshot(target)
    except Denied:
        raise
    except Exception:
        raise Conflict("lease_target_snapshot_unavailable") from None
    request = record["request"]
    if (not live["available"] or live["agent_id"] != request.get("agent_id")
            or live["identity"] != request.get("identity")):
        raise Conflict("lease_target_identity_changed")

    # The pinned snapshot already verified the container name, ID, image and
    # labels. Keep only state relevant to intervention and no unrelated labels.
    snapshot = {key: live[key] for key in ("identity", "container_id", "image_id", "networks", "resources")}
    snapshot["labels"] = {key: live["labels"][key] for key in service.config.targets[target].labels}
    snapshot["state"] = {key: live["state"][key] for key in ("status", "running", "paused", "started_at")}
    original = request.get("approved_target") or request.get("expected_target") or {}
    return {"remediation_id": record["remediation_id"], "target": target, "agent_id": live["agent_id"],
            "action_type": request["action_type"], "original_container_id": original.get("container_id"),
            "state": record["state"], "recovery_state": record["recovery_state"], "snapshot": snapshot,
            "snapshot_digest": payload_digest({"record": record, "snapshot": snapshot})}


def preview_lease(service, rid, target):
    _require_live(service)
    record, _ = service.ledger.lease_release_candidate(rid, target)
    return _quote(service, record)


def release_lease(service, command):
    _require_live(service)
    if command.agent_id != service.config.agent_id:
        raise Denied("lease_release_agent_mismatch")
    now = time.time()
    if not now < command.expires_at <= now + 300:
        raise Denied("lease_release_approval_expired_or_lifetime_too_long")
    record, replay = service.ledger.lease_release_candidate(command.remediation_id, command.target, command)
    if replay is not None:
        return replay
    quote = _quote(service, record)
    if quote["snapshot_digest"] != command.snapshot_digest:
        raise Conflict("lease_snapshot_changed_reapproval_required")
    return service.ledger.release_lease(command, record, quote["snapshot"])
