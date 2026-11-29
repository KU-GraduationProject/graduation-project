"""Agent-local observer follow-up for a single verified backend operation."""
import re
import time

from docker.types import Mount


_CONTAINER_ID = re.compile(r"[a-f0-9]{64}")
_NETNS = re.compile(rb"net:\[[0-9]+\]")


class DependencyDenied(ValueError):
    pass


def _reload(container):
    container.reload()
    return container.attrs


def _name(doc):
    return (doc.get("Name") or "").lstrip("/")


def _network_mode(doc):
    return (doc.get("HostConfig") or {}).get("NetworkMode")


def _snapshot(doc):
    state = doc.get("State") or {}
    return {"container_id": doc["Id"], "image_id": doc["Image"], "name": _name(doc),
            "network_mode": _network_mode(doc), "running": state.get("Running") is True,
            "restarting": state.get("Restarting") is True, "paused": state.get("Paused") is True,
            "started_at": state.get("StartedAt")}


def _running(snapshot):
    return snapshot["running"] and not (snapshot["restarting"] or snapshot["paused"])


def _dependent(client, rule, name=None):
    expected_name = name or rule.name
    container = client.containers.get(expected_name)
    doc = _reload(container)
    labels = (doc.get("Config") or {}).get("Labels") or {}
    if (_name(doc) != expected_name or not _CONTAINER_ID.fullmatch(doc.get("Id", ""))
            or doc.get("Image") != rule.image_id
            or any(labels.get(key) != value for key, value in rule.labels.items())):
        raise DependencyDenied("dependency_identity_changed")
    return container, doc


def _parent(client, container_id):
    if not _CONTAINER_ID.fullmatch(container_id or ""):
        raise DependencyDenied("backend_id_unavailable")
    container = client.containers.get(container_id)
    doc = _reload(container)
    if doc.get("Id") != container_id or not _running(_snapshot(doc)):
        raise DependencyDenied("backend_running_identity_unconfirmed")
    return container, doc


def capture_dependencies(client, rules, parent_id):
    """Capture exact dependency generations while owning the backend lease."""
    results = []
    for rule in rules:
        try:
            _, doc = _dependent(client, rule)
            if rule.shares_parent_network:
                # A stopped backend can still be the subject of an approved restart.
                parent = _reload(client.containers.get(parent_id))
                if (parent.get("Id") != parent_id or _network_mode(doc) not in
                        ("container:" + parent_id, "container:" + _name(parent))):
                    raise DependencyDenied("original_dependency_backend_binding_unconfirmed")
            results.append({"name": rule.name, "snapshot": _snapshot(doc)})
        except DependencyDenied as exc:
            results.append({"name": rule.name, "detail": str(exc)})
        except Exception:
            results.append({"name": rule.name, "detail": "dependency_snapshot_unavailable"})
    return results


def _netns(container):
    result = container.exec_run(["readlink", "/proc/self/ns/net"])
    output = result.output.strip() if isinstance(result.output, bytes) else b""
    return output.decode("ascii") if result.exit_code == 0 and _NETNS.fullmatch(output) else None


def _verify_attachment(parent, child, before_parent, before_child):
    parent_ns = _netns(parent)
    if not parent_ns or _netns(child) != parent_ns:
        return None
    # Detect a backend restart or dependent churn while reading either process.
    if (_snapshot(_reload(parent)) != before_parent or _snapshot(_reload(child)) != before_child):
        return None
    return parent_ns


def _await_attachment(client, rule, parent_id, child_id, mode, monotonic, sleep):
    deadline = monotonic() + rule.verify_timeout_seconds
    # A bounded observation of #97's independent restart, also safe on a clock jump.
    for _ in range(rule.verify_timeout_seconds + 1):
        parent, parent_doc = _parent(client, parent_id)
        child, doc = _dependent(client, rule)
        snapshot = _snapshot(doc)
        if snapshot["container_id"] != child_id or _network_mode(doc) != mode:
            raise DependencyDenied("dependency_changed_while_verifying_attachment")
        if _running(snapshot):
            try:
                namespace = _verify_attachment(parent, child, _snapshot(parent_doc), snapshot)
            except Exception:
                # A concurrent supervisor restart may stop the process during exec.
                namespace = None
            if namespace:
                return {**snapshot, "network_namespace": namespace, "backend_container_id": parent_id}
        if monotonic() >= deadline:
            break
        sleep(min(1, max(0, deadline - monotonic())))
    raise DependencyDenied("dependency_namespace_unconfirmed")


def _mount_specs(doc):
    specs = []
    for item in doc.get("Mounts") or []:
        kind, destination = item.get("Type"), item.get("Destination", "")
        source = item.get("Name") if kind == "volume" else item.get("Source", "")
        if (kind not in {"bind", "volume"} or not source or not destination.startswith("/")
                or any(forbidden in (source + destination).lower() for forbidden in ("docker.sock", "docker_engine"))
                or kind == "bind" and (item.get("RW") is not False or not source.startswith("/")
                                       or item.get("Propagation") not in (None, "", "rprivate"))):
            raise DependencyDenied("unsupported_dependency_recreate_mount")
        specs.append((kind, source, destination, item.get("RW") is False))
    return sorted(specs)


def _recreate_options(client, doc):
    config, host = doc.get("Config") or {}, doc.get("HostConfig") or {}
    if (any(host.get(key) for key in (
            "Privileged", "AutoRemove", "PublishAllPorts", "PortBindings", "VolumesFrom", "Devices",
            "DeviceRequests", "DeviceCgroupRules", "Links", "ExtraHosts", "SecurityOpt", "Sysctls",
            "CapDrop", "Tmpfs", "OomKillDisable", "PidMode", "UTSMode", "UsernsMode", "CgroupParent",
            "Memory", "MemorySwap", "MemoryReservation", "NanoCpus", "CpuQuota", "CpuPeriod", "CpuShares",
            "CpusetCpus", "CpusetMems", "Dns", "DnsOptions", "DnsSearch", "Ulimits"))
            or host.get("IpcMode") not in (None, "", "private", "shareable")
            or host.get("CgroupnsMode") not in (None, "", "private")
            or set(host.get("CapAdd") or []) - {"NET_ADMIN", "NET_RAW"}
            or (host.get("PidsLimit") or 0) > 0
            or config.get("Healthcheck")):
        raise DependencyDenied("unsupported_dependency_recreate_options")
    mount_specs = _mount_specs(doc)
    for kind, source, _, _ in mount_specs:
        if kind == "volume" and client.volumes.get(source).name != source:
            raise DependencyDenied("dependency_named_volume_unconfirmed")
    mounts = [Mount(destination, source, type=kind, read_only=read_only,
                    no_copy=True if kind == "volume" else None)
              for kind, source, destination, read_only in mount_specs]
    options = {"labels": config.get("Labels"), "command": config.get("Cmd"),
               "entrypoint": config.get("Entrypoint"), "environment": config.get("Env"),
               "user": config.get("User"), "working_dir": config.get("WorkingDir"),
               "cap_add": host.get("CapAdd"), "restart_policy": host.get("RestartPolicy"),
               "read_only": host.get("ReadonlyRootfs"), "init": host.get("Init"),
               "mounts": mounts}
    return {key: value for key, value in options.items() if value is not None}, mount_specs


def _check_deadline(expires_at, clock):
    if expires_at <= clock():
        raise DependencyDenied("approval_expired_before_dependency_mutation")


def _recreate(client, rule, child, doc, parent_id, expires_at, clock, verify, item):
    options, mount_specs = _recreate_options(client, doc)
    retained = rule.name[:101] + "--retained-" + doc["Id"][:12]
    _check_deadline(expires_at, clock)
    # Retire the old generation first so any observer policy must see it under a
    # different name even if cutover is interrupted. Volumes survive both IDs.
    item["status"] = "UNKNOWN"
    child.update(restart_policy={"Name": "no", "MaximumRetryCount": 0})
    _check_deadline(expires_at, clock)
    child.rename(retained)
    _check_deadline(expires_at, clock)
    child.stop()
    _, old_doc = _dependent(client, rule, retained)
    item["retained"] = _snapshot(old_doc)
    state = old_doc.get("State") or {}
    if (old_doc["Id"] != doc["Id"] or state.get("Running") is not False or state.get("Restarting")
            or (old_doc["HostConfig"].get("RestartPolicy") or {}).get("Name") != "no"):
        raise DependencyDenied("retired_dependency_stop_unconfirmed")
    _parent(client, parent_id)
    mode = "container:" + parent_id
    _check_deadline(expires_at, clock)
    created = client.containers.create(rule.image_id, name=rule.name, network_mode=mode, **options)
    _, new_doc = _dependent(client, rule)
    new_id = new_doc["Id"]
    item["after"] = _snapshot(new_doc)
    if (new_id != created.id or new_id == doc["Id"] or _network_mode(new_doc) != mode
            or _mount_specs(new_doc) != mount_specs):
        raise DependencyDenied("new_dependency_config_unconfirmed")
    _check_deadline(expires_at, clock)
    created.start()
    after = verify(new_id, mode)
    item["after"] = after
    _check_deadline(expires_at, clock)
    child.remove(v=False)
    item["retained"]["removed"] = True


def apply_dependencies(client, rules, before, action, new_parent_id, expires_at, *,
                       on_result=None, clock=time.time, monotonic=time.monotonic, sleep=time.sleep):
    """Run an ordered follow-up once; persist each outcome before advancing."""
    if action not in {"RESTART", "RECREATE"}:
        raise ValueError("dependency follow-up requires a verified backend restart or recreate")
    previous = {entry["name"]: entry for entry in before}
    results = []
    for rule in rules:
        operation = rule.on_restart if action == "RESTART" else rule.on_recreate
        saved = previous.get(rule.name) or {}
        original = saved.get("snapshot")
        item = {"name": rule.name, "action": operation.upper(), "status": "BLOCKED", "before": original}
        try:
            if results and results[-1]["status"] != "SUCCESS":
                raise DependencyDenied("preceding_dependency_unconfirmed")
            if original is None:
                raise DependencyDenied(saved.get("detail", "original_dependency_snapshot_missing"))
            _, parent_doc = _parent(client, new_parent_id)
            child, doc = _dependent(client, rule)
            current = _snapshot(doc)
            item["after"] = current
            exact_mode = "container:" + new_parent_id

            def verify(child_id, mode):
                return _await_attachment(client, rule, new_parent_id, child_id, mode, monotonic, sleep)

            if operation == "recreate" and current["container_id"] != original["container_id"]:
                item["after"] = verify(current["container_id"], exact_mode)
                detail = "dependency_already_recreated_and_attached"
            else:
                if current["container_id"] != original["container_id"]:
                    raise DependencyDenied("dependency_generation_changed")
                if operation == "verify":
                    if current["network_mode"] not in (exact_mode, "container:" + _name(parent_doc)):
                        raise DependencyDenied("dependency_backend_binding_changed")
                    item["after"] = verify(current["container_id"], current["network_mode"])
                    detail = "dependency_namespace_verified_without_restart"
                elif operation == "restart":
                    if not (_running(current) and current["started_at"] and
                            current["started_at"] != original["started_at"]):
                        _check_deadline(expires_at, clock)
                        item["status"] = "UNKNOWN"
                        child.restart()
                        _, after_doc = _dependent(client, rule)
                        after = _snapshot(after_doc)
                        item["after"] = after
                        if (after["container_id"] != current["container_id"] or not _running(after)
                                or not after["started_at"] or after["started_at"] == current["started_at"]):
                            raise DependencyDenied("dependency_restart_unconfirmed")
                        detail = "dependency_restarted"
                    else:
                        detail = "dependency_already_restarted"
                else:
                    if current["network_mode"] != original["network_mode"]:
                        raise DependencyDenied("dependency_backend_binding_changed")
                    _check_deadline(expires_at, clock)
                    _recreate(client, rule, child, doc, new_parent_id, expires_at, clock, verify, item)
                    detail = "dependency_recreated_and_attached"
            item.update(status="SUCCESS", detail=detail)
        except DependencyDenied as exc:
            item["detail"] = str(exc)
        except Exception:
            if item["status"] != "UNKNOWN":
                item["status"] = "FAILED"
            item["detail"] = "dependency_docker_result_unavailable"
        results.append(item)
        if on_result is not None:
            on_result(item)
    return results
