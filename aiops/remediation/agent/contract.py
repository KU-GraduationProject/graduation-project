"""Versioned, narrow wire contract; no arbitrary Docker options or recovery evidence."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Authorization(StrictModel):
    # Attested by the authenticated Controller, not supplied by an LLM.
    decision_id: str = Field(min_length=1, max_length=128)
    approval_id: str = Field(min_length=1, max_length=128)
    kind: Literal["manual", "policy"]
    approved_by: str = Field(min_length=1, max_length=128)


class ObservationIdentity(StrictModel):
    site: str = Field(min_length=1, max_length=128)
    service: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    runtime: Literal["container", "host"]
    target: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class ApprovedTarget(StrictModel):
    container_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    image_id: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    labels: dict[str, str] = Field(min_length=1)


class Command(StrictModel):
    remediation_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    action_type: Literal["RESTART", "PAUSE", "ISOLATE", "THROTTLE",
                         "UNPAUSE", "RECONNECT", "UNTHROTTLE"]
    target: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    authorization: Authorization
    identity: ObservationIdentity
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    approved_target: ApprovedTarget
    expires_at: int
    ttl_seconds: int | None = Field(default=None, ge=1, le=86400)
    recovery_mode: Literal["none", "auto", "require_approval"] = "none"
    resource: Literal["cpu", "memory"] = "cpu"
    expected_memory_limit_bytes: int | None = Field(default=None, ge=67108864, le=68719476736)


class Target(ApprovedTarget):
    actions: list[Literal["RESTART", "PAUSE", "ISOLATE", "THROTTLE",
                          "UNPAUSE", "RECONNECT", "UNTHROTTLE", "RECREATE", "ROLLBACK", "BLOCK_EGRESS", "UNBLOCK_EGRESS", "SET_LOG_LEVEL", "RESTORE_LOG_LEVEL", "PACKET_CAPTURE", "SILENCE_ALERT", "EXPIRE_SILENCE", "BLOCK_PATH", "RATE_LIMIT", "MAINTENANCE_MODE", "RESTORE_NGINX", "RESTRICT_BUCKET", "RESTORE_BUCKET", "DISABLE_KEY", "ENABLE_KEY"]]
    memory_limit_bytes: int | None = Field(default=None, ge=67108864, le=68719476736)
    isolate_networks: list[str] = Field(default_factory=list)
    preserve_networks: list[str] = Field(default_factory=list)


class Dependency(StrictModel):
    name: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    image_id: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    labels: dict[str, str] = Field(min_length=2)
    shares_parent_network: bool = False
    on_restart: Literal["verify", "restart"]
    on_recreate: Literal["recreate", "restart"]
    verify_timeout_seconds: int = Field(default=30, ge=1, le=90)

    @model_validator(mode="after")
    def validate_dependency(self):
        if any(not self.labels.get(key, "").strip() for key in
               ("com.docker.compose.project", "com.docker.compose.service")):
            raise ValueError("dependency requires exact Compose project and service labels")
        expected = ("verify", "recreate") if self.shares_parent_network else ("restart", "restart")
        if (self.on_restart, self.on_recreate) != expected:
            raise ValueError("shared network dependencies verify on restart and recreate on ID change")
        return self


class AgentConfig(StrictModel):
    controller_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    agent_id: str = Field(default="unconfigured", pattern=r"^[A-Za-z0-9_-]{1,64}$")
    site: str = ""
    source: str = ""
    targets: dict[str, Target] = Field(default_factory=dict)
    dependencies: dict[str, list[Dependency]] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_dependency_targets(self):
        names = {name.casefold() for name in self.targets}
        for parent, dependencies in self.dependencies.items():
            rule = self.targets.get(parent)
            if (rule is None or rule.labels.get("com.docker.compose.service") != "backend"
                    or not {"RESTART", "RECREATE"}.intersection(rule.actions)):
                raise ValueError("dependencies require an allowlisted backend RESTART or RECREATE target")
            for dependency in dependencies:
                name = dependency.name.casefold()
                if name in names:
                    raise ValueError("dependency names must be unique and separate from direct targets")
                names.add(name)
        return self


class DeploymentPlanRequest(StrictModel):
    action_type: Literal["RECREATE", "ROLLBACK"]
    target: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
    identity: ObservationIdentity
    agent_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    expected_target: ApprovedTarget
    parameters: dict = Field(default_factory=dict)


class DeploymentApproval(StrictModel):
    incident_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    action_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    approval_requested_at: str
    approval_expires_at: str
    approved_at: str
    action_started_at: str
    approved_by: str = Field(min_length=1, max_length=128)


class DeploymentCommand(DeploymentPlanRequest):
    remediation_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    authorization: Authorization
    approval: DeploymentApproval
    plan: dict
    expires_at: int


class ManagedPlanRequest(DeploymentPlanRequest):
    action_type: str = Field(min_length=3, max_length=64)

    @field_validator("action_type")
    @classmethod
    def supported(cls, value):
        from executor.managed_registry import REMOTE_ACTIONS
        if value not in REMOTE_ACTIONS:
            raise ValueError("unsupported_remote_managed_action")
        return value


class ManagedCommand(ManagedPlanRequest):
    remediation_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,128}$")
    authorization: Authorization
    approval: DeploymentApproval
    plan: dict
    expires_at: int
