"""
로컬 Docker 실행기 (Phase 2).

기존 ContainerActions 를 대체한다. 바뀐 점:
  - 모든 조치가 실행 뒤 docker inspect 로 상태를 다시 확인한다. 확인되지 않으면
    SUCCESS 를 쓰지 않는다 (이전 isolate 는 네트워크를 못 찾아도 성공이었다).
  - 네트워크 이름을 하드코딩하지 않는다. inspect 로 실제 연결을 읽고, 정책이 정한
    업무 네트워크만 끊고 관리 네트워크는 보존한다. 대상이 불명확하면 실행하지 않는다.
  - 가역 조치마다 복구 조치가 있다 (UNPAUSE/RECONNECT/UNTHROTTLE). 복구는 보존한
    증거(IP·alias·쿼터)로 원래 상태를 되돌린다.

Docker 데몬이 필요한 부분은 docker SDK 호출뿐이고, 판정 로직은 순수 함수로 분리해
Mock 으로 검증한다.
"""

from __future__ import annotations

import logging
import os
import time
from datetime import datetime

from executor.base import (
    ISOLATE,
    PAUSE,
    RECONNECT,
    RESTART,
    THROTTLE,
    UNPAUSE,
    UNTHROTTLE,
    ExecutionResult,
    Executor,
    ExecutorError,
    blocked,
    failed,
    succeeded,
)

logger = logging.getLogger(__name__)

# THROTTLE 기본값: cpu_period 100ms 중 50ms -> 코어 0.5개
DEFAULT_CPU_PERIOD = 100_000
DEFAULT_CPU_QUOTA = 50_000


class ApprovalExpired(ExecutorError):
    pass


# ────────────────────────────────────────────────────────────────────────────── #
# 순수 로직 (Docker 불필요 — 단위 테스트 대상)
# ────────────────────────────────────────────────────────────────────────────── #

def parse_networks(inspect: dict) -> dict:
    """
    docker inspect 결과에서 네트워크 연결 정보를 뽑는다.
    복구에 필요한 것만 남긴다: 네트워크 ID·IP·alias.
    """
    nets = (inspect.get("NetworkSettings") or {}).get("Networks") or {}
    out = {}
    for name, cfg in nets.items():
        cfg = cfg or {}
        out[name] = {
            "network_id": cfg.get("NetworkID"),
            "ip_address": cfg.get("IPAddress") or (cfg.get("IPAMConfig") or {}).get("IPv4Address"),
            "ipam_ipv4": (cfg.get("IPAMConfig") or {}).get("IPv4Address"),
            "aliases": sorted(a for a in (cfg.get("Aliases") or []) if a),
            "mac_address": cfg.get("MacAddress"),
        }
    return out


def parse_resources(inspect: dict) -> dict:
    host = inspect.get("HostConfig") or {}
    return {
        "cpu_quota": host.get("CpuQuota"),
        "cpu_period": host.get("CpuPeriod"),
        "cpu_shares": host.get("CpuShares"),
        "memory": host.get("Memory"),
        "memory_swap": host.get("MemorySwap"),
        "nano_cpus": host.get("NanoCpus"),
    }


def parse_state(inspect: dict) -> dict:
    state = inspect.get("State") or {}
    return {
        "status": state.get("Status"),
        "running": bool(state.get("Running")),
        "paused": bool(state.get("Paused")),
        "started_at": state.get("StartedAt"),
        "pid": state.get("Pid"),
    }


def matches(network_name: str, patterns) -> bool:
    """
    네트워크 이름 매칭. compose 프로젝트 이름이 붙으므로 접미사로도 맞춘다
    (`graduation-project_leafy-net` 은 `leafy-net` 과 일치).
    """
    name = (network_name or "").lower()
    for raw in patterns or ():
        p = str(raw).lower()
        if not p:
            continue
        if name == p or name.endswith("_" + p) or name.endswith("-" + p):
            return True
    return False


def select_isolation_networks(networks: dict, isolate_patterns, preserve_patterns):
    """
    끊을 네트워크를 고른다. 반환: (대상 목록, 보존 목록, 거부 사유 또는 None).

    규칙:
      - 정책이 격리 대상으로 지정한 네트워크만 끊는다.
      - 보존 목록(관리 네트워크)은 절대 끊지 않는다. 관리 통신 경로를 통째로
        막으면 복구 지시조차 닿지 않는다.
      - 양쪽에 모두 걸리면 불명확 -> 실행하지 않는다.
      - 끊을 대상이 없으면 실행하지 않는다 ("아무것도 안 끊고 성공" 금지).
    """
    targets, preserved, ambiguous = [], [], []
    for name in sorted(networks):
        is_target = matches(name, isolate_patterns)
        is_preserved = matches(name, preserve_patterns)
        if is_target and is_preserved:
            ambiguous.append(name)
        elif is_preserved:
            preserved.append(name)
        elif is_target:
            targets.append(name)
    if ambiguous:
        return [], preserved, f"ambiguous_network_classification:{','.join(ambiguous)}"
    if not targets:
        attached = ",".join(sorted(networks)) or "none"
        return [], preserved, f"no_isolatable_network:attached={attached}"
    return targets, preserved, None


def verify_isolated(networks_after: dict, isolated, preserved) -> tuple[bool, str]:
    """격리 후 상태 검증: 대상은 떨어졌고 보존 대상은 남아 있어야 한다."""
    still = [n for n in isolated if n in networks_after]
    if still:
        return False, f"still_attached:{','.join(still)}"
    lost = [n for n in preserved if n not in networks_after]
    if lost:
        return False, f"preserved_network_lost:{','.join(lost)}"
    return True, "disconnected:" + ",".join(isolated)


def verify_reconnected(networks_after: dict, expected: dict) -> tuple[bool, str]:
    """
    복구 후 검증: 원래 네트워크에 다시 붙었고 IP·alias 가 복원됐는지.
    IP 가 다르면 allowlist·Zeek 관측 기준이 바뀌므로 실패로 본다.
    """
    problems = []
    for name, want in expected.items():
        got = networks_after.get(name)
        if not got:
            problems.append(f"{name}:not_attached")
            continue
        if want.get("network_id") and got.get("network_id") != want["network_id"]:
            problems.append(f"{name}:network_identity_changed")
        want_ip = want.get("ipam_ipv4") or want.get("ip_address")
        if want_ip and got.get("ip_address") != want_ip:
            problems.append(f"{name}:ip {got.get('ip_address')}!={want_ip}")
        want_aliases = set(want.get("aliases") or ())
        if want_aliases and not want_aliases.issubset(set(got.get("aliases") or ())):
            problems.append(f"{name}:aliases_missing")
    if problems:
        return False, "; ".join(problems)
    return True, "reconnected:" + ",".join(sorted(expected))


def restorable(evidence: dict) -> tuple[bool, str]:
    """
    격리를 되돌릴 수 있는 증거가 있는지. IP 를 모르면 재연결 시 주소가 바뀌어
    기존 정책·관측 기준이 깨진다 — 그런 격리는 하지 않는다.
    """
    nets = (evidence or {}).get("networks") or {}
    if not nets:
        return False, "evidence_missing_networks"
    for name, cfg in nets.items():
        if not (cfg.get("ipam_ipv4") or cfg.get("ip_address")):
            return False, f"evidence_missing_ip:{name}"
    return True, "ok"


# ────────────────────────────────────────────────────────────────────────────── #
# Docker 실행기 (런타임)
# ────────────────────────────────────────────────────────────────────────────── #

class LocalDockerExecutor(Executor):
    name = "local_docker"

    def __init__(self, client=None, isolate_networks=(), preserve_networks=(),
                 cpu_quota: int = DEFAULT_CPU_QUOTA, cpu_period: int = DEFAULT_CPU_PERIOD,
                 memory_limit_bytes: int | None = None):
        # Docker 클라이언트는 생성 시점에 만든다 (지연 생성 금지).
        #
        # 지연 생성은 위험하다: 테스트가 docker.from_env 를 import 시점에만 patch 하면,
        # 나중에 처음 접근할 때 patch 가 풀려 있어 실제 Docker 데몬에 붙는다. 그러면
        # Mock 으로 검증한다고 믿는 테스트가 실제 컨테이너를 재시작·격리한다
        # (개발 중 실제로 leafy-backend 가 격리됐다). 생성 시점에 묶어 두면 주입한
        # 클라이언트나 patch 된 from_env 가 그대로 유지된다.
        self._client = client if client is not None else self._connect()
        self.isolate_networks = tuple(isolate_networks)
        self.preserve_networks = tuple(preserve_networks)
        self.cpu_quota = cpu_quota
        self.cpu_period = cpu_period
        # Memory throttling is an explicit operator opt-in. Invalid/missing
        # values disable only this path; existing CPU behavior stays intact.
        raw_memory = os.getenv("REMEDIATION_MEMORY_LIMIT_BYTES", "")
        self.memory_limit_bytes = (memory_limit_bytes if memory_limit_bytes is not None else
                                   int(raw_memory) if raw_memory.isdecimal() else None)
        self.approval_deadline = None
        self._mutation_started = False

    @staticmethod
    def _connect():
        import docker
        return docker.from_env()

    # ── Docker 접근 ───────────────────────────────────────────────────────────
    @property
    def client(self):
        return self._client

    def _container(self, target: str):
        try:
            return self.client.containers.get(target)
        except Exception as exc:
            raise ExecutorError(f"container_not_found:{target} ({exc})") from exc

    def _inspect(self, target: str) -> dict:
        container = self._container(target)
        attrs = getattr(container, "attrs", None)
        if attrs is None:
            raise ExecutorError(f"inspect_failed:{target}")
        # SDK 는 attrs 를 캐시하므로 조치 후 재조회 시 reload 가 필요하다.
        return attrs

    def _reload_inspect(self, target: str) -> dict:
        container = self._container(target)
        try:
            container.reload()
        except Exception as exc:
            raise ExecutorError(f"reload_failed:{target} ({exc})") from exc
        return container.attrs or {}

    # ── 증거 수집 ─────────────────────────────────────────────────────────────
    def snapshot(self, target: str) -> dict:
        inspect = self._reload_inspect(target)
        return {
            "target": target,
            "container_id": inspect.get("Id"),
            "container_name": (inspect.get("Name") or "").lstrip("/"),
            "image": (inspect.get("Config") or {}).get("Image"),
            "image_id": inspect.get("Image"),
            "labels": dict((inspect.get("Config") or {}).get("Labels") or {}),
            "state": parse_state(inspect),
            "networks": parse_networks(inspect),
            "resources": parse_resources(inspect),
            "executor": self.name,
            "available": True,
        }

    def capture(self, target: str) -> dict:
        """증거 보존용 읽기 전용 수집 (로그·프로세스). 하위 클래스의 고정 ID 검사를 그대로 거친다."""
        from evidence_capture import container_capture
        container = self._container(target)
        return {**container_capture(container), "container_id": (getattr(container, "attrs", None) or {}).get("Id")}

    def _before_mutation(self):
        # A slow inspect must not turn a valid dispatch into an expired approval
        # at the actual Docker boundary. Recheck for each network operation too.
        if self.approval_deadline is not None and time.time() >= self.approval_deadline:
            raise ApprovalExpired("approval_expired_before_mutation")
        self._mutation_started = True

    def _mutation_container(self, target):
        container = self._container(target)
        self._before_mutation()
        return container

    # ── 조치 ──────────────────────────────────────────────────────────────────
    def execute(self, action: str, target: str, evidence: dict) -> ExecutionResult:
        if (evidence or {}).get("target_binding"):
            from dataclasses import replace
            binding = evidence["target_binding"]
            if (binding.get("identity", {}).get("target") != target
                    or binding.get("executor") != self.name
                    or action not in binding.get("container", {}).get("actions", [])):
                return blocked(action, target, "approved_target_binding_mismatch")
            try:
                pinned = BoundDockerExecutor(self, binding, evidence.get("approval_expires_at"))
                pinned._container(target)  # Revalidate before entering a mutating handler.
            except ApprovalExpired:
                return blocked(action, target, "approval_expired_before_mutation")
            except ExecutorError:
                return blocked(action, target, "target_replaced_or_identity_changed_reapproval_required")
            clean = {k: v for k, v in evidence.items() if k != "target_binding"}
            return replace(pinned.execute(action, binding["container"]["container_id"], clean), target=target)
        handler = {
            RESTART: self._restart,
            PAUSE: self._pause,
            UNPAUSE: self._unpause,
            ISOLATE: self._isolate,
            RECONNECT: self._reconnect,
            THROTTLE: self._throttle,
            UNTHROTTLE: self._unthrottle,
        }.get(action)
        if handler is None:
            return blocked(action, target, f"no_executor_for_action:{action}")
        try:
            return handler(target, evidence or {})
        except ApprovalExpired:
            if self._mutation_started:
                return ExecutionResult(action, target, "UNKNOWN", detail="approval_expired_during_partial_mutation")
            return blocked(action, target, "approval_expired_before_mutation")
        except ExecutorError as exc:
            if self._mutation_started:
                return ExecutionResult(action, target, "UNKNOWN", detail="mutation_verification_unavailable")
            return failed(action, target, str(exc))
        except Exception as exc:   # Docker API 오류 등
            logger.error("[Executor] %s %s result uncertain (%s)", action, target, type(exc).__name__)
            return ExecutionResult(action, target, "UNKNOWN", detail="mutation_result_uncertain_manual_reconciliation_required")

    # RESTART — 비가역. 사후 상태만 확인한다.
    def _restart(self, target: str, evidence: dict) -> ExecutionResult:
        before = evidence.get("state") or parse_state(self._inspect(target))
        self._mutation_container(target).restart()
        after = parse_state(self._reload_inspect(target))
        if not after.get("running"):
            return failed(RESTART, target, f"not_running_after_restart:{after.get('status')}",
                          before=before, after=after)
        if before.get("started_at") and after.get("started_at") == before.get("started_at"):
            # 재시작했는데 기동 시각이 그대로면 실제로 재시작되지 않았다.
            return failed(RESTART, target, "started_at_unchanged",
                          before=before, after=after)
        return succeeded(RESTART, target, f"restarted (pid {after.get('pid')})",
                         before=before, after=after)

    def _pause(self, target: str, evidence: dict) -> ExecutionResult:
        before = parse_state(self._inspect(target))
        if before.get("paused"):
            return succeeded(PAUSE, target, "already_paused", before=before, after=before)
        if not before.get("running"):
            return blocked(PAUSE, target, f"not_running:{before.get('status')}", before=before)
        self._mutation_container(target).pause()
        after = parse_state(self._reload_inspect(target))
        if not after.get("paused"):
            return failed(PAUSE, target, f"not_paused_after_call:{after.get('status')}",
                          before=before, after=after)
        return succeeded(PAUSE, target, "paused (forensic freeze)", before=before, after=after)

    def _unpause(self, target: str, evidence: dict) -> ExecutionResult:
        before = parse_state(self._inspect(target))
        if not before.get("paused"):
            return succeeded(UNPAUSE, target, "not_paused_nothing_to_do",
                             before=before, after=before)
        self._mutation_container(target).unpause()
        after = parse_state(self._reload_inspect(target))
        if after.get("paused"):
            return failed(UNPAUSE, target, "still_paused", before=before, after=after)
        return succeeded(UNPAUSE, target, "unpaused", before=before, after=after)

    # ISOLATE — 업무 네트워크만 끊고 관리 네트워크는 보존한다.
    def _isolate(self, target: str, evidence: dict) -> ExecutionResult:
        networks = (evidence.get("networks")
                    or parse_networks(self._inspect(target)))
        ok, why = restorable({"networks": networks})
        if not ok:
            return blocked(ISOLATE, target, why, before={"networks": networks})

        targets, preserved, reason = select_isolation_networks(
            networks, self.isolate_networks, self.preserve_networks)
        if reason:
            return blocked(ISOLATE, target, reason, before={"networks": networks})

        disconnected = []
        # Validate every network before changing any of them.
        resolved = {}
        for name in targets:
            try:
                net = self.client.networks.get(name)
            except Exception:
                raise ExecutorError("network_not_found_before_mutation") from None
            if getattr(net, "id", None) != networks[name].get("network_id"):
                return blocked(ISOLATE, target, f"network_identity_changed:{name}")
            resolved[name] = net
        for name in targets:
            net = resolved[name]
            self._before_mutation()
            net.disconnect(target)
            disconnected.append(name)

        after = parse_networks(self._reload_inspect(target))
        verified, detail = verify_isolated(after, disconnected, preserved)
        if not verified:
            return failed(ISOLATE, target, detail,
                          before={"networks": networks}, after={"networks": after})
        return succeeded(ISOLATE, target,
                         f"{detail} (preserved: {','.join(preserved) or 'none'})",
                         before={"networks": networks}, after={"networks": after})

    # RECONNECT — 보존한 IP·alias 로 원래 상태를 되돌린다.
    def _reconnect(self, target: str, evidence: dict) -> ExecutionResult:
        expected = (evidence.get("networks") or {})
        if not expected:
            return blocked(RECONNECT, target, "evidence_missing_networks")

        current = parse_networks(self._inspect(target))
        todo = {n: cfg for n, cfg in expected.items() if n not in current}
        resolved = {}
        for name, cfg in todo.items():
            try:
                net = self.client.networks.get(name)
            except Exception:
                raise ExecutorError("network_not_found_before_mutation") from None
            if not cfg.get("network_id") or getattr(net, "id", None) != cfg["network_id"]:
                return blocked(RECONNECT, target, f"network_identity_changed:{name}")
            resolved[name] = net
        for name, cfg in todo.items():
            ip = cfg.get("ipam_ipv4") or cfg.get("ip_address")
            if not ip:
                return blocked(RECONNECT, target, f"evidence_missing_ip:{name}")
            net = resolved[name]
            self._before_mutation()
            net.connect(target, ipv4_address=ip, aliases=list(cfg.get("aliases") or ()))

        after = parse_networks(self._reload_inspect(target))
        verified, detail = verify_reconnected(after, expected)
        if not verified:
            return failed(RECONNECT, target, detail,
                          before={"networks": current}, after={"networks": after})
        return succeeded(RECONNECT, target, detail,
                         before={"networks": current}, after={"networks": after})

    def _throttle(self, target: str, evidence: dict) -> ExecutionResult:
        parameters = evidence.get("action_parameters") or {}
        if not isinstance(parameters, dict) or parameters.get("resource", "cpu") not in {"cpu", "memory"}:
            return blocked(THROTTLE, target, "unsupported_throttle_resource")
        if parameters.get("resource") == "memory":
            from executor.memory_limit import apply_memory_limit
            return apply_memory_limit(self, target, evidence, self.memory_limit_bytes)
        before = evidence.get("resources") or parse_resources(self._inspect(target))
        self._mutation_container(target).update(cpu_quota=self.cpu_quota, cpu_period=self.cpu_period)
        after = parse_resources(self._reload_inspect(target))
        if after.get("cpu_quota") != self.cpu_quota or after.get("cpu_period") != self.cpu_period:
            return failed(THROTTLE, target,
                          f"cpu_quota_not_applied:{after.get('cpu_quota')}!={self.cpu_quota}",
                          before=before, after=after)
        return succeeded(THROTTLE, target,
                         f"cpu_quota={self.cpu_quota}/{self.cpu_period}",
                         before=before, after=after)

    def _unthrottle(self, target: str, evidence: dict) -> ExecutionResult:
        """보존한 원래 쿼터로 되돌린다. 증거가 없으면 임의 값으로 덮지 않는다."""
        parameters = evidence.get("action_parameters") or {}
        if evidence.get("memory_throttle") or isinstance(parameters, dict) and parameters.get("resource") == "memory":
            from executor.memory_limit import restore_memory_limit
            return restore_memory_limit(self, target, evidence)
        want = (evidence.get("resources") or {})
        if "cpu_quota" not in want:
            return blocked(UNTHROTTLE, target, "evidence_missing_resources")
        original_quota = want.get("cpu_quota") or 0
        if want.get("nano_cpus"):
            return blocked(UNTHROTTLE, target, "nanocpu_restore_unsupported")
        original_period = want.get("cpu_period")
        if original_period is None:
            return blocked(UNTHROTTLE, target, "evidence_missing_cpu_period")
        before = parse_resources(self._inspect(target))
        if original_quota <= 0:
            # 원래 제한 없음. Docker update 는 0 을 "바꾸지 않음"으로 처리하므로 -1 로 풀어야 한다.
            # 제한 없음은 inspect 에서 0 또는 -1 로 보이고, period 는 쿼터가 없으면 효과가 없어 비교하지 않는다.
            self._mutation_container(target).update(cpu_quota=-1)
            after = parse_resources(self._reload_inspect(target))
            restored = (after.get("cpu_quota") or 0) <= 0
        else:
            self._mutation_container(target).update(cpu_quota=original_quota, cpu_period=original_period)
            after = parse_resources(self._reload_inspect(target))
            restored = (after.get("cpu_quota") == original_quota
                        and after.get("cpu_period") == original_period)
        if not restored:
            return failed(UNTHROTTLE, target,
                          f"cpu_quota_not_restored:{after.get('cpu_quota')}!={original_quota}",
                          before=before, after=after)
        return succeeded(UNTHROTTLE, target, f"cpu_quota restored to {original_quota}",
                         before=before, after=after)


class BoundDockerExecutor(LocalDockerExecutor):
    """A per-call immutable-ID adapter; never mutate a name-resolved replacement."""
    def __init__(self, source, binding, approval_expires_at=None):
        self.binding = binding
        super().__init__(client=source.client, isolate_networks=source.isolate_networks,
                         preserve_networks=source.preserve_networks,
                         cpu_quota=source.cpu_quota, cpu_period=source.cpu_period,
                         memory_limit_bytes=source.memory_limit_bytes)
        # The immutable operator binding is part of the approved plan. A live
        # environment change may not silently change a pending memory limit.
        # Missing binding opt-in leaves only this resource path disabled.
        self.memory_limit_bytes = binding["container"].get("memory_limit_bytes")
        if approval_expires_at is not None:
            try:
                self.approval_deadline = datetime.fromisoformat(
                    str(approval_expires_at).replace("Z", "+00:00")).timestamp()
            except (TypeError, ValueError):
                raise ApprovalExpired("invalid_approval_deadline") from None

    def _container(self, target):
        rule = self.binding["container"]
        name = self.binding["identity"]["target"]
        if target not in (name, rule["container_id"]):
            raise ExecutorError("target_identity_mismatch")
        try:
            obj = self.client.containers.get(rule["container_id"])
            obj.reload()
            doc = obj.attrs or {}
        except Exception:
            raise ExecutorError("approved_container_unavailable") from None
        labels = (doc.get("Config") or {}).get("Labels") or {}
        host = doc.get("HostConfig") or {}
        if (doc.get("Id") != rule["container_id"] or (doc.get("Name") or "").lstrip("/") != name
                or doc.get("Image") != rule["image_id"]
                or any(labels.get(k) != v for k, v in rule["labels"].items())
                or labels.get("io.leafy.remediation") != "workload"
                or host.get("Privileged") or host.get("NetworkMode") == "host"
                or host.get("PidMode") == "host"
                or any("docker.sock" in str(m) or "docker_engine" in str(m)
                       for m in doc.get("Mounts", []))):
            raise ExecutorError("runtime_identity_or_privilege_mismatch")
        return obj
