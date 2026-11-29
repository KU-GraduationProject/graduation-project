"""Execution boundary. Auth is checked by API; authorization is checked here too."""
from copy import deepcopy
from dataclasses import replace
import hashlib
import logging
import os
import time
from datetime import datetime, timezone
from types import SimpleNamespace

from agent.contract import Authorization, Command
from agent.dependencies import apply_dependencies, capture_dependencies
from executor import managed_registry
from agent.ledger import Conflict
import evidence as evidence_mod
from executor.base import RECOVERY_ACTION, ExecutorError, blocked, skipped, ExecutionResult
from executor.local_docker import LocalDockerExecutor, select_isolation_networks

PROTECTED = {"aiops-pipeline", "aiops-remediation", "remediation-agent", "leafy-db",
             "postgres", "postgresql", "loki", "grafana", "alertmanager", "prometheus",
             "ollama", "zeek", "enricher", "fluent-bit", "pipeline", "remediation",
             "remediation_agent", "network-observer"}
FORWARD = {"RESTART", "PAUSE", "ISOLATE", "THROTTLE"}


class Denied(ValueError):
    pass


class PinnedDockerExecutor(LocalDockerExecutor):
    """Use immutable ID for every Docker operation; recheck identity on each inspect."""
    def __init__(self, target, rule, client):
        self.target_name, self.rule = target, rule
        super().__init__(client=client, isolate_networks=rule.isolate_networks,
                         preserve_networks=rule.preserve_networks)
        self.memory_limit_bytes = rule.memory_limit_bytes or 0

    def _container(self, target):
        if target not in (self.target_name, self.rule.container_id):
            raise ExecutorError("target_identity_mismatch")
        obj = self.client.containers.get(self.rule.container_id)
        obj.reload()
        doc = obj.attrs
        labels = (doc.get("Config") or {}).get("Labels") or {}
        host = doc.get("HostConfig") or {}
        name = (doc.get("Name") or "").lstrip("/")
        if (doc.get("Id") != self.rule.container_id or name != self.target_name
                or doc.get("Image") != self.rule.image_id
                or any(labels.get(k) != v for k, v in self.rule.labels.items())
                or labels.get("io.leafy.remediation") != "workload"
                or host.get("Privileged") or host.get("NetworkMode") == "host"
                or host.get("PidMode") == "host"
                or any("docker.sock" in str(m) or "docker_engine" in str(m)
                       for m in doc.get("Mounts", []))):
            raise ExecutorError("runtime_identity_or_privilege_mismatch")
        return obj


class AgentService:
    def __init__(self, config, ledger, mode="disabled", client_factory=None, deployment_executor=None, managed_executors=None):
        if mode not in ("disabled", "live"):
            raise ValueError("AGENT_MODE must be disabled or live")
        self.config, self.ledger, self.mode = config, ledger, mode
        self.client_factory = client_factory or self._docker
        self._deployment_executor = deployment_executor
        self._managed_executors = dict(managed_executors or {})

    def managed(self, action):
        if action not in managed_registry.REMOTE_ACTIONS:
            raise Denied("managed_action_not_supported_by_docker_agent")
        if action not in self._managed_executors:
            self._managed_executors[action] = managed_registry.create_executor(action)
        return self._managed_executors[action]

    def authorize_managed(self, request):
        from executor.identity import normalized_identity
        identity = normalized_identity(request.identity.model_dump())
        rule = self._readable_rule(request.target)
        if (request.agent_id != self.config.agent_id or self.config.agent_id == "unconfigured"
                or identity["site"] != self.config.site or identity["source"] != self.config.source
                or identity["target"] != request.target or identity["service"] != rule.labels.get("com.docker.compose.service")
                or request.action_type not in rule.actions
                or request.expected_target.model_dump() != {k: getattr(rule, k) for k in ("container_id", "image_id", "labels")}):
            raise Denied("managed_identity_or_allowlist_mismatch")
        # This Agent controls Linux containers only; host-service actions require
        # the separately configured native host execution boundary.
        if request.action_type not in managed_registry.REMOTE_ACTIONS or request.identity.runtime != "container":
            raise Denied("managed_container_runtime_required")
        if self.mode != "live":
            raise Denied("agent_managed_disabled")
        executor = self.executor(request.target, rule)
        try:
            executor.snapshot(rule.container_id)
        except ExecutorError:
            raise Denied("managed_target_identity_changed") from None
        finally:
            close = getattr(executor.client, "close", None)
            if close: close()
        return rule

    def plan_managed(self, request):
        from executor.managed import valid_plan_digest
        self.authorize_managed(request)
        plan = self.managed(request.action_type).plan_record(request.identity.model_dump(), [request.target], request.action_type, request.parameters)[request.target]
        if not valid_plan_digest(plan):
            raise Denied("invalid_native_managed_plan")
        return {"agent_id": self.config.agent_id, "identity": request.identity.model_dump(), "target": request.target,
                "expected_target": request.expected_target.model_dump(), "plan": plan}

    def execute_managed(self, command):
        from executor.managed import valid_plan_digest, check_record
        from executor.deployment import deadline
        self.authorize_managed(command)
        now = time.time()
        if (command.authorization.kind != "manual" or command.authorization.decision_id != command.remediation_id
                or command.authorization.approval_id != hashlib.sha256(("execute:" + command.remediation_id).encode()).hexdigest()
                or command.authorization.approved_by != command.approval.approved_by
                or command.expires_at <= now or command.expires_at > now + 300
                or not valid_plan_digest(command.plan) or command.plan["identity"] != command.identity.model_dump()
                or command.plan["target"] != command.target or command.plan["action_type"] != command.action_type
                or command.plan["parameters"] != command.parameters):
            raise Denied("invalid_managed_approval_or_plan")
        approval = command.approval.model_dump()
        approval["approval_expires_at"] = datetime.fromtimestamp(min(command.expires_at, deadline(approval["approval_expires_at"])), timezone.utc).isoformat()
        native = self.managed(command.action_type)
        local_record = SimpleNamespace(remediation_id=command.remediation_id, action_type=command.action_type,
            identity=command.identity.model_dump(), targets=[command.target], action_parameters=command.parameters,
            target_bindings={command.target: command.plan}, evidence={"targets": {command.target: command.plan}},
            state="EXECUTING", requires_approval=True, executor_name=native.name, ttl_seconds=None, recovery_mode="none", **approval)
        check_record(local_record, native.name)
        record, claimed = self.ledger.claim(command)
        if not claimed: return record
        dispatched = False
        try:
            if native.validate_record(local_record):
                raise Denied("managed_native_plan_changed")
            record["evidence"] = command.plan
            self.ledger.save(record)
            # Revalidate the pinned Agent allowlist after planning/journaling.
            self.authorize_managed(command)
            dispatched = True
            result = native.execute_record(local_record, command.target, command.approval.approved_by)
        except (ValueError, Denied):
            result = (ExecutionResult(command.action_type, command.target, "UNKNOWN", detail="managed_agent_effect_unconfirmed_no_retry")
                      if dispatched else blocked(command.action_type, command.target, "managed_agent_preflight_rejected"))
        except Exception:
            result = ExecutionResult(command.action_type, command.target, "UNKNOWN", detail="managed_agent_effect_unconfirmed_no_retry")
        record.update(execution=result.as_dict(), state=result.status, verified_at=time.time() if result.ok else None)
        self.ledger.save(record, release=result.ok or result.status in {"BLOCKED", "SKIPPED"})
        return record

    def deployment(self):
        if self._deployment_executor is None:
            from executor.deployment import DeploymentExecutor
            path = os.getenv("AGENT_DEPLOYMENT_CONFIG_PATH")
            if not path:
                raise Denied("agent_deployment_not_configured")
            self._deployment_executor = DeploymentExecutor(config_path=path, durable_lease=True)
        return self._deployment_executor

    def authorize_deployment(self, request):
        from executor.identity import normalized_identity
        identity = normalized_identity(request.identity.model_dump())
        rule = self.config.targets.get(request.target)
        if (rule is None or request.target not in ("leafy-backend", "leafy-frontend")
                or request.action_type not in rule.actions
                or request.agent_id != self.config.agent_id
                or self.config.agent_id == "unconfigured"
                or identity["site"] != self.config.site or identity["source"] != self.config.source
                or identity["target"] != request.target
                or identity["service"] != rule.labels.get("com.docker.compose.service")
                or request.expected_target.model_dump() != {k: getattr(rule, k) for k in ("container_id", "image_id", "labels")}
                or rule.labels.get("io.leafy.remediation") != "workload"):
            raise Denied("remote_deployment_identity_or_allowlist_mismatch")
        return rule

    def plan_deployment(self, request):
        rule = self.authorize_deployment(request)
        if self.mode != "live":
            raise Denied("agent_deployment_disabled")
        plan = self.deployment().plan_record(request.identity.model_dump(), [request.target],
                                             request.action_type, request.parameters)[request.target]
        if (plan["pre_snapshot"]["container_id"] != rule.container_id
                or plan["pre_snapshot"]["image_id"] != rule.image_id
                or plan["operator_config"]["labels"] != rule.labels):
            raise Denied("agent_deployment_config_differs_from_allowlist")
        return {"agent_id": self.config.agent_id, "identity": request.identity.model_dump(),
                "target": request.target, "plan": plan}

    def execute_deployment(self, command):
        from executor.deployment import valid_plan_digest, deadline
        rule = self.authorize_deployment(command)
        now = time.time()
        if (command.authorization.kind != "manual"
                or command.authorization.decision_id != command.remediation_id
                or command.authorization.approval_id != hashlib.sha256(("execute:" + command.remediation_id).encode()).hexdigest()
                or command.authorization.approved_by != command.approval.approved_by
                or command.expires_at <= now or command.expires_at > now + 300
                or not valid_plan_digest(command.plan)
                or command.plan["identity"] != command.identity.model_dump()
                or command.plan["target"] != command.target
                or command.plan["action_type"] != command.action_type
                or command.plan["parameters"] != command.parameters):
            raise Denied("remote_deployment_approval_or_plan_invalid")
        approval = command.approval.model_dump()
        # An outbound transport TTL can shorten, never extend, the human approval.
        approval["approval_expires_at"] = datetime.fromtimestamp(
            min(command.expires_at, deadline(approval["approval_expires_at"])), timezone.utc).isoformat()
        local_record = SimpleNamespace(
            remediation_id=command.remediation_id, action_type=command.action_type,
            identity=command.identity.model_dump(), targets=[command.target],
            action_parameters=command.parameters, target_bindings={command.target: command.plan},
            evidence={"targets": {command.target: command.plan}}, state="EXECUTING", requires_approval=True,
            executor_name="deployment", ttl_seconds=None, recovery_mode="none", **approval)
        native = self.deployment()
        native._check(local_record)  # Timestamp ordering and canonical action hash, no IO.
        record, claimed = self.ledger.claim(command)
        if not claimed:
            return record
        dependency_client = None
        try:
            if self.mode != "live":
                result = skipped(command.action_type, command.target, "AGENT_MODE=disabled")
            else:
                reason = native.validate_record(local_record)
                if reason:
                    raise Denied(reason)
                record["evidence"] = dict(command.plan)
                if command.action_type == "RECREATE" and self.config.dependencies.get(command.target):
                    try:
                        dependency_client = self.client_factory()
                    except Exception:
                        # Observer inspection can fail independently of the approved backend action.
                        pass
                    self._prepare_dependencies(record, rule.container_id, dependency_client)
                self.ledger.save(record)  # Full immutable plan durable before any deployment mutation.
                result = native.execute_record(local_record, command.target, command.approval.approved_by)
        except (Denied, ValueError) as exc:
            result = blocked(command.action_type, command.target, "agent_deployment_preflight_rejected")
        except Exception:
            result = ExecutionResult(command.action_type, command.target, "UNKNOWN",
                                     detail="agent_deployment_result_unconfirmed_no_retry")
        record.update(execution=result.as_dict(), verified_at=time.time() if result.ok else None)
        try:
            if result.ok:
                record["observation"] = "awaiting_new_container_binding"
            settled = self._finish_dependencies(
                record, result, result.after.get("container_id"), dependency_client,
                min(command.expires_at, deadline(approval["approval_expires_at"])))
            record["state"] = result.status
            self.ledger.save(record, release=settled and (result.ok or result.status in ("BLOCKED", "SKIPPED")))
            return record
        finally:
            close = getattr(dependency_client, "close", None)
            if close:
                close()

    @staticmethod
    def _docker():
        import docker
        # A fixed local Unix socket. Never respect remote DOCKER_HOST / TLS env.
        return docker.DockerClient(base_url="unix:///var/run/docker.sock", timeout=15)

    def authorize(self, command, recovery=False, automatic=False):
        rule = self.config.targets.get(command.target)
        protected = command.target.lower()
        if (rule is None or protected in PROTECTED or protected.startswith("aiops-")
                or protected == os.getenv("HOSTNAME", "")
                or rule.labels.get("io.leafy.remediation") != "workload"
                or not rule.labels.get("com.docker.compose.project")
                or rule.labels.get("com.docker.compose.service") not in ("backend", "frontend", "minio")
                or rule.labels.get("com.docker.compose.service", "").lower() in PROTECTED):
            raise Denied("target_not_allowed")
        identity = command.identity
        expected = command.approved_target
        unknown = {"", "unknown", "none", "n/a", "stdout", "stderr"}
        if (not self.config.site or not self.config.source or self.config.agent_id == "unconfigured"
                or any(value != value.strip() or value.lower() in unknown
                       for value in identity.model_dump().values())
                or command.agent_id != self.config.agent_id
                or identity.site != self.config.site or identity.source != self.config.source
                or identity.runtime != "container" or identity.target != command.target
                or identity.service != rule.labels.get("com.docker.compose.service")
                or expected.container_id != rule.container_id or expected.image_id != rule.image_id
                or expected.labels != rule.labels):
            raise Denied("approved_identity_mismatch_reapproval_required")
        if command.action_type not in rule.actions:
            raise Denied("action_not_allowed")
        if not recovery and command.action_type in RECOVERY_ACTION and RECOVERY_ACTION[command.action_type] not in rule.actions:
            raise Denied("recovery_action_not_allowed")
        if recovery != (command.action_type not in FORWARD):
            raise Denied("wrong_operation_endpoint")
        if not automatic and command.authorization.kind != "manual":
            # Remote auto THROTTLE remains closed until Phase 4 outage validation.
            raise Denied("manual_approval_required_remote_auto_disabled")
        if not command.authorization.approved_by.strip():
            raise Denied("missing_approval_identity")
        if command.resource == "memory" and (command.action_type not in {"THROTTLE", "UNTHROTTLE"} or not rule.memory_limit_bytes or command.expected_memory_limit_bytes != rule.memory_limit_bytes):
            raise Denied("memory_resource_not_allowlisted")
        now = time.time()
        if command.expires_at <= now or command.expires_at > now + 300:
            raise Denied("request_expired_or_lifetime_too_long")
        if recovery and (command.ttl_seconds is not None or command.recovery_mode != "none"):
            raise Denied("recovery_request_cannot_change_original_schedule")
        if not recovery:
            required = {"RESTART": "none", "PAUSE": "require_approval",
                        "ISOLATE": "require_approval", "THROTTLE": "auto"}[command.action_type]
            if command.recovery_mode != required:
                raise Denied("unsafe_recovery_mode")
            if (command.action_type == "RESTART") != (command.ttl_seconds is None):
                raise Denied("invalid_ttl")
            if command.action_type == "THROTTLE" and command.ttl_seconds > 1800:
                raise Denied("throttle_ttl_too_long")
        return rule

    def _readable_rule(self, target):
        rule = self.config.targets.get(target)
        if (rule is None or target.lower() in PROTECTED or target.startswith("aiops-")
                or not self.config.site or not self.config.source
                or self.config.agent_id == "unconfigured"
                or rule.labels.get("io.leafy.remediation") != "workload"
                or rule.labels.get("com.docker.compose.service") not in ("backend", "frontend", "minio")):
            raise Denied("target_not_allowed")
        return rule

    def target_capture(self, target):
        """Authenticated, read-only evidence capture (logs/processes) of the pinned allowlisted container."""
        rule = self._readable_rule(target)
        if self.mode != "live":
            raise Denied("capture_requires_live_agent")
        executor = self.executor(target, rule)
        try:
            return {**executor.capture(rule.container_id), "target": target, "agent_id": self.config.agent_id}
        finally:
            close = getattr(executor.client, "close", None)
            if close:
                close()

    def target_snapshot(self, target):
        """Authenticated, read-only preapproval check, independent of Controller labels."""
        rule = self._readable_rule(target)
        document = {"target": target, "available": False,
                    "agent_id": self.config.agent_id,
                    "identity": {"site": self.config.site, "source": self.config.source,
                                 "runtime": "container", "target": target,
                                 "service": rule.labels["com.docker.compose.service"]}}
        if self.mode != "live":
            return document
        executor = self.executor(target, rule)
        try:
            return {**executor.snapshot(rule.container_id), **document, "available": True}
        finally:
            close = getattr(executor.client, "close", None)
            if close:
                close()

    def executor(self, target, rule):
        return PinnedDockerExecutor(target, rule, self.client_factory())

    def _prepare_dependencies(self, record, parent_id, client):
        rules = self.config.dependencies[record["target"]]
        progress = {"status": "PENDING", "parent_container_id": parent_id, "results": []}
        try:
            progress["before"] = capture_dependencies(client, rules, parent_id)
        except Exception:
            progress["before"] = None
        record["evidence"]["dependency_recovery"] = progress

    def _finish_dependencies(self, record, primary, parent_id, client, expires_at):
        progress = record["evidence"].get("dependency_recovery")
        if progress is None:
            return True
        if not primary.ok:
            progress["status"] = "NOT_RUN"
            return True
        if primary.action == "RECREATE" and (not parent_id or parent_id == progress["parent_container_id"]):
            progress.update(status="UNKNOWN", detail="dependency_new_backend_identity_unconfirmed")
            return False
        if progress["before"] is None:
            progress.update(status="FAILED", detail="dependency_pre_action_snapshot_unavailable")
            return True

        def persist_result(item):
            results = progress["results"]
            evidence = deepcopy(item)
            for index, entry in enumerate(results):
                if entry["name"] == evidence["name"]:
                    results[index] = evidence
                    break
            else:
                results.append(evidence)
            self.ledger.save(record)

        progress["status"] = "EXECUTING"
        self.ledger.save(record)  # Primary result and dependency intent are durable before observer writes.
        rules = self.config.dependencies[record["target"]]
        try:
            apply_dependencies(
                client, rules, progress["before"], primary.action, parent_id, expires_at,
                primary_verified_at=record["verified_at"],
                on_checkpoint=persist_result, on_result=persist_result)
        except Exception:
            progress.update(status="UNKNOWN", detail="dependency_recovery_interrupted")
            return False
        statuses = [entry["status"] for entry in progress["results"]]
        if "UNKNOWN" in statuses:
            progress["status"] = "UNKNOWN"
        elif len(statuses) != len(rules) or any(status != "SUCCESS" for status in statuses):
            progress["status"] = "FAILED"
        else:
            progress["status"] = "SUCCESS"
        return progress["status"] != "UNKNOWN"

    def execute(self, command):
        rule = self.authorize(command)
        record, claimed = self.ledger.claim(command)
        if not claimed:
            return record
        executor = None
        may_have_mutated = False
        try:
            if self.mode != "live":
                result = skipped(command.action_type, command.target, "AGENT_MODE=disabled")
            else:
                executor = self.executor(command.target, rule)
                snapshot = executor.snapshot(rule.container_id)
                snapshot["target"] = command.target
                ok, reason = evidence_mod.verify_usable({"targets": {command.target: snapshot}},
                                                        command.action_type)
                if not ok:
                    raise Denied(reason)
                if command.action_type == "PAUSE" and snapshot["state"].get("paused"):
                    raise Denied("already_paused_not_owned_by_this_remediation")
                if command.action_type == "ISOLATE":
                    _, preserved, reason = select_isolation_networks(
                        snapshot["networks"], rule.isolate_networks, rule.preserve_networks)
                    if reason or not preserved:
                        raise Denied(reason or "management_network_not_preserved")
                # NanoCPUs / shares cannot be safely converted by the quota executor.
                # Fail closed rather than clobbering a different CPU control mode.
                if command.action_type == "THROTTLE" and command.resource == "cpu" and snapshot["resources"].get("nano_cpus"):
                    raise Denied("nanocpu_throttle_unsupported")
                if command.action_type == "THROTTLE" and command.resource == "cpu":
                    quota, period = (snapshot["resources"].get(k) for k in ("cpu_quota", "cpu_period"))
                    if not isinstance(quota, int) or not isinstance(period, int):
                        raise Denied("original_cpu_limits_unknown")
                    if quota > 0 and quota / (period or 100000) <= executor.cpu_quota / executor.cpu_period:
                        raise Denied("throttle_would_not_reduce_cpu_limit")
                snapshot["action_parameters"] = {"resource": "memory"} if command.resource == "memory" else {}
                record["evidence"] = dict(snapshot)
                if command.action_type == "RESTART" and self.config.dependencies.get(command.target):
                    self._prepare_dependencies(record, rule.container_id, executor.client)
                if command.ttl_seconds:
                    record["deadline"] = time.time() + command.ttl_seconds
                self.ledger.save(record)  # Durable evidence and deadline BEFORE mutation.
                if command.expires_at <= time.time():
                    raise Denied("request_expired_before_mutation")
                executor.approval_deadline = command.expires_at
                may_have_mutated = True
                result = executor.execute(command.action_type, rule.container_id, snapshot)
                result = replace(result, target=command.target)
        except (Denied, ExecutorError) as exc:
            result = blocked(command.action_type, command.target, str(exc))
        except Exception:
            # SDK/transport failure could happen after a mutation. Never infer success/failure.
            result = ExecutionResult(command.action_type, command.target, "UNKNOWN",
                                     detail="execution_interrupted_inspect_before_manual_recovery")
        try:
            if command.action_type == "THROTTLE" and result.ok and result.after.get("resource") == "memory":
                record["evidence"]["memory_throttle"] = result.after
            record.update(execution=result.as_dict(), verified_at=time.time() if result.ok else None)
            settled = self._finish_dependencies(
                record, result, rule.container_id, executor.client if executor is not None else None,
                command.expires_at)
            record["state"] = result.status
            # Unconfirmed effects retain the lease for an operator to reconcile.
            release = not may_have_mutated or (command.action_type == "RESTART" and result.ok and settled)
            self.ledger.save(record, release=release)
            return record
        finally:
            if executor is not None:
                close = getattr(executor.client, "close", None)
                if close:
                    close()

    def recover(self, command, automatic=False):
        rule = self.authorize(command, recovery=True, automatic=automatic)
        original = self.ledger.get(command.remediation_id, command.target)
        if original is None or RECOVERY_ACTION.get(original["request"]["action_type"]) != command.action_type:
            raise Conflict("recovery_action_does_not_match_original")
        if any(original["request"].get(k) != command.model_dump().get(k)
               for k in ("identity", "agent_id", "approved_target")):
            raise Denied("recovery_approval_does_not_match_original_target")
        if (original["request"].get("resource", "cpu") != command.resource
                or original["request"].get("expected_memory_limit_bytes") != command.expected_memory_limit_bytes):
            raise Denied("recovery_resource_does_not_match_original")
        if automatic and original["request"]["action_type"] != "THROTTLE":
            raise Denied("automatic_reconnect_or_unpause_forbidden")
        if self.mode != "live":
            # Do not consume pending recovery while disabled.
            return {**original, "recovery": skipped(command.action_type, command.target,
                                                    "AGENT_MODE=disabled").as_dict()}
        record, claimed = self.ledger.claim_recovery(command, automatic=automatic)
        if not claimed:
            return record
        executor = None
        try:
            evidence = record["evidence"]
            if evidence.get("container_id") != rule.container_id:
                raise Denied("recovery_container_replaced")
            executor = self.executor(command.target, rule)
            if command.expires_at <= time.time():
                raise Denied("recovery_request_expired_before_mutation")
            executor.approval_deadline = command.expires_at
            result = executor.execute(command.action_type, rule.container_id, evidence)
            result = replace(result, target=command.target)
        except (Denied, ExecutorError) as exc:
            result = blocked(command.action_type, command.target, str(exc))
        except Exception:
            result = ExecutionResult(command.action_type, command.target, "UNKNOWN",
                                     detail="recovery_interrupted_manual_reconciliation_required")
        finally:
            if executor is not None:
                close = getattr(executor.client, "close", None)
                if close:
                    close()
        record["recovery"] = result.as_dict()
        record["recovery_state"] = result.status
        record["recovery_verified_at"] = time.time() if result.ok else None
        # Docker network verification is separate from real Zeek capture verification.
        if command.action_type == "RECONNECT" and result.ok:
            record["observation"] = "awaiting_zeek_subnet_rediscovery"
        self.ledger.save(record, release=result.ok)
        return record

    def reconcile_interrupted(self):
        # Called only after obtaining the process lifetime lock at startup.
        for record in self.ledger.all():
            changed = False
            for key in ("state", "recovery_state"):
                if record[key] == "EXECUTING":
                    record[key] = "UNKNOWN"
                    changed = True
            progress = record["evidence"].get("dependency_recovery")
            if progress and progress["status"] in ("PENDING", "EXECUTING"):
                progress.update(status="UNKNOWN", detail="dependency_recovery_interrupted")
                changed = True
            if changed:
                self.ledger.save(record)

    def tick(self):
        if self.mode != "live":
            return
        if os.getenv("REMEDIATION_OBSERVABILITY_CONFIG_PATH"):
            self.managed("SET_LOG_LEVEL").run_due()
        for record in self.ledger.all():
            if (record["request"]["action_type"] != "THROTTLE" or record["state"] != "SUCCESS"
                    or record["recovery_state"] or not record["deadline"]
                    or record["deadline"] > time.time()):
                continue
            command = Command(remediation_id=record["remediation_id"], target=record["target"],
                              action_type="UNTHROTTLE", expires_at=int(time.time()) + 60,
                              identity=record["request"]["identity"],
                              agent_id=record["request"]["agent_id"],
                              approved_target=record["request"]["approved_target"],
                              resource=record["request"].get("resource", "cpu"),
                              expected_memory_limit_bytes=record["request"].get("expected_memory_limit_bytes"),
                              authorization=Authorization(kind="policy", approved_by="agent-ttl",
                                  decision_id=record["remediation_id"],
                                  approval_id=hashlib.sha256(("ttl:" + record["remediation_id"]).encode()).hexdigest()))
            try:
                self.recover(command, automatic=True)
            except Exception:
                logging.getLogger(__name__).exception("TTL recovery deferred: %s", record["remediation_id"])
