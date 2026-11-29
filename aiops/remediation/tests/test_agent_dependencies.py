from copy import deepcopy
from types import SimpleNamespace
import unittest

from pydantic import ValidationError

from agent.contract import AgentConfig
from agent.dependencies import apply_dependencies, capture_dependencies


OLD, NEW, OBSERVER, REPLACEMENT, ENRICHER = (value * 64 for value in "abcde")
IMAGE = "sha256:" + "f" * 64
PROJECT = "com.docker.compose.project"
SERVICE = "com.docker.compose.service"
OBS_LABELS = {PROJECT: "observer-project", SERVICE: "capture"}
ENRICH_LABELS = {PROJECT: "observer-project", SERVICE: "enrich"}
ORIGINAL_START = "1970-01-01T00:00:01.000000000Z"
BEFORE_BACKEND = "1970-01-01T00:00:09.000000000Z"
AFTER_BACKEND = "1970-01-01T00:00:10.000000001Z"
RESTARTED = "1970-01-01T00:00:11.000000000Z"
LOG_CONFIG = {"Type": "json-file", "Config": {"max-size": "32m", "max-file": "3"}}
PARENT_LABELS = {PROJECT: "backend-project", SERVICE: "backend"}
DEPS = [
    {"name": "capture", "image_id": IMAGE, "labels": OBS_LABELS,
     "shares_parent_network": True, "on_restart": "verify", "on_recreate": "recreate"},
    {"name": "enrich", "image_id": IMAGE, "labels": ENRICH_LABELS,
     "on_restart": "restart", "on_recreate": "restart"},
]


def config(deps=None):
    return AgentConfig.model_validate({"controller_id": "pc1", "targets": {
        "backend": {"container_id": OLD, "image_id": IMAGE, "labels": PARENT_LABELS,
                    "actions": ["RESTART", "RECREATE"]}}, "dependencies": deps or {}})


class FakeContainer:
    def __init__(self, docker, name, uid, labels, mode="default", ns=11, running=True):
        self.docker, self.id, self.ns = docker, uid, ns
        self.attrs = {"Id": uid, "Name": "/" + name, "Image": IMAGE,
                      "Config": {"Labels": labels, "Env": ["EXAMPLE=fixture"], "Cmd": ["inspect-only"]},
                      "HostConfig": {"NetworkMode": mode, "CapAdd": ["NET_ADMIN", "NET_RAW"],
                                     "RestartPolicy": {"Name": "unless-stopped", "MaximumRetryCount": 0},
                                     "LogConfig": deepcopy(LOG_CONFIG)},
                      "State": {"Running": running, "StartedAt": ORIGINAL_START}, "Mounts": []}

    def reload(self):
        return None

    def exec_run(self, cmd):
        self.docker.reads.append((self.id, cmd))
        return SimpleNamespace(exit_code=0, output=f"net:[{self.ns}]\n".encode())

    def restart(self):
        self.docker.writes.append(("restart", self.id))
        self.attrs["State"]["StartedAt"] = RESTARTED
        self.attrs["State"]["Running"] = True

    def update(self, restart_policy):
        self.docker.writes.append(("update", self.id))
        self.attrs["HostConfig"]["RestartPolicy"] = deepcopy(restart_policy)

    def rename(self, name):
        self.docker.writes.append(("rename", self.id))
        self.attrs["Name"] = "/" + name

    def stop(self):
        self.docker.writes.append(("stop", self.id))
        self.attrs["State"]["Running"] = False

    def start(self):
        self.docker.writes.append(("start", self.id))
        self.attrs["State"]["Running"] = True
        self.attrs["State"]["StartedAt"] = RESTARTED

    def remove(self, v):
        self.docker.writes.append(("remove", self.id, v))
        self.docker.objects.pop(self.id)


class FakeDocker:
    def __init__(self):
        self.objects, self.reads, self.writes = {}, [], []
        self.containers = self
        self.volumes = SimpleNamespace(get=lambda name: SimpleNamespace(name=name))
        self.add("backend", OLD, PARENT_LABELS)
        self.add("capture", OBSERVER, OBS_LABELS, "container:backend")
        self.add("enrich", ENRICHER, ENRICH_LABELS)
        self.recreated_ns = 22
        self.recreated_log_config = None

    def add(self, *args, **kwargs):
        container = FakeContainer(self, *args, **kwargs)
        self.objects[container.id] = container
        return container

    def get(self, key):
        return next(item for item in self.objects.values()
                    if key == item.id or "/" + key == item.attrs["Name"])

    def create(self, image_id, *, name, labels, network_mode, mounts, **kwargs):
        self.writes.append(("create", name, image_id, network_mode))
        obj = self.add(name, REPLACEMENT, labels, network_mode, self.recreated_ns, running=False)
        obj.attrs["Mounts"] = deepcopy(self.get(OBSERVER).attrs["Mounts"])
        self.created_mounts = mounts
        self.created_log_config = kwargs.get("log_config")
        obj.attrs["HostConfig"]["LogConfig"] = deepcopy(
            self.recreated_log_config or self.created_log_config or LOG_CONFIG)
        return obj

    def replace_parent(self):
        self.get(OLD).attrs["Name"] = "/backend--retained"
        self.get(OLD).attrs["State"]["Running"] = False
        self.add("backend", NEW, PARENT_LABELS, ns=22)


class AgentDependenciesTests(unittest.TestCase):
    def setUp(self):
        self.docker = FakeDocker()
        self.rules = config({"backend": DEPS}).dependencies["backend"]

    def before(self):
        return capture_dependencies(self.docker, self.rules, OLD)

    def apply(self, before, action="RESTART", parent=OLD, expires=100, on_result=None,
              on_checkpoint=None, monotonic=lambda: 20):
        return apply_dependencies(self.docker, self.rules, before, action, parent, expires,
                                  primary_verified_at=10, on_checkpoint=on_checkpoint,
                                  on_result=on_result, clock=lambda: 10,
                                  monotonic=monotonic, sleep=lambda _: None)

    def test_config_empty_by_default_and_rejects_nonunique_targets(self):
        self.assertEqual(AgentConfig(controller_id="pc1").dependencies, {})
        for entries in ([DEPS[0], DEPS[0]], [{**DEPS[0], "name": "backend"}],
                        [{**DEPS[0], "labels": {PROJECT: "value"}}],
                        [{**DEPS[0], "on_recreate": "restart"}],
                        [{**DEPS[0], "command": ["unexpected"]}]):
            with self.subTest(entries=entries), self.assertRaises(ValidationError):
                config({"backend": entries})

    def test_restart_observes_shared_recovery_and_restarts_unshared_once(self):
        before = self.before()
        self.docker.get(OBSERVER).attrs["State"]["StartedAt"] = "auto-restart"
        self.docker.get(OLD).ns = self.docker.get(OBSERVER).ns = 22
        reported = []
        results = self.apply(before, on_result=reported.append)
        self.assertEqual([r["status"] for r in results], ["SUCCESS", "SUCCESS"])
        self.assertEqual(reported, results)
        self.assertEqual(self.docker.writes, [("restart", ENRICHER)])
        self.assertEqual([r["status"] for r in self.apply(before)], ["SUCCESS", "SUCCESS"])
        self.assertEqual(self.docker.writes, [("restart", ENRICHER)])

    def test_recreate_preserves_volume_and_rebinds_exact_parent(self):
        self.docker.get(OBSERVER).attrs["Mounts"] = [
            {"Type": "volume", "Name": "observer_logs", "Destination": "/logs", "RW": True}]
        before = self.before()
        self.docker.replace_parent()
        results = self.apply(before, "RECREATE", NEW)
        self.assertEqual([r["status"] for r in results], ["SUCCESS", "SUCCESS"])
        self.assertEqual(results[0]["before"]["container_id"], OBSERVER)
        self.assertEqual(results[0]["after"]["container_id"], REPLACEMENT)
        self.assertIn(("create", "capture", IMAGE, "container:" + NEW), self.docker.writes)
        self.assertIn(("remove", OBSERVER, False), self.docker.writes)
        self.assertEqual(self.docker.created_mounts[0]["Source"], "observer_logs")
        self.assertIn((NEW, ["readlink", "/proc/self/ns/net"]), self.docker.reads)
        self.assertIn((REPLACEMENT, ["readlink", "/proc/self/ns/net"]), self.docker.reads)
        self.assertNotIn("EXAMPLE=fixture", str(results))
        writes = list(self.docker.writes)
        self.assertEqual([r["status"] for r in self.apply(before, "RECREATE", NEW)], ["SUCCESS", "SUCCESS"])
        self.assertEqual(self.docker.writes, writes)

    def test_wrong_namespace_never_passes_and_keeps_old_volume_owner(self):
        before = self.before()
        self.docker.replace_parent()
        self.docker.recreated_ns = 99
        results = self.apply(before, "RECREATE", NEW)
        self.assertEqual([r["status"] for r in results], ["UNKNOWN", "BLOCKED"])
        self.assertEqual(results[0]["after"]["container_id"], REPLACEMENT)
        self.assertFalse(self.docker.get(OBSERVER).attrs["State"]["Running"])
        self.assertNotIn(("restart", ENRICHER), self.docker.writes)
        self.assertNotIn(("remove", OBSERVER, False), self.docker.writes)

    def test_approval_deadline_and_pin_mismatch_prevent_writes(self):
        before = self.before()
        self.docker.replace_parent()
        results = self.apply(before, "RECREATE", NEW, expires=10)
        self.assertEqual([r["status"] for r in results], ["BLOCKED", "BLOCKED"])
        self.assertFalse(self.docker.writes)
        self.docker.get(OBSERVER).attrs["Image"] = "sha256:" + "0" * 64
        results = self.apply(before, "RECREATE", NEW)
        self.assertEqual([r["status"] for r in results], ["BLOCKED", "BLOCKED"])
        self.assertFalse(self.docker.writes)

    def test_unconfigured_and_disallowed_dependency_options_make_no_changes(self):
        self.assertEqual(capture_dependencies(self.docker, [], OLD), [])
        self.assertEqual(apply_dependencies(self.docker, [], [], "RESTART", OLD, 100, primary_verified_at=10), [])
        self.docker.get(OBSERVER).attrs["HostConfig"]["Privileged"] = True
        before = self.before()
        self.docker.replace_parent()
        self.assertEqual(self.apply(before, "RECREATE", NEW)[0]["status"], "BLOCKED")
        self.assertFalse(self.docker.writes)

    def test_shared_recovery_timeout_is_unverified_without_a_second_restart(self):
        before = self.before()
        self.docker.get(OLD).ns = 22
        results = self.apply(before)
        self.assertEqual([r["status"] for r in results], ["BLOCKED", "BLOCKED"])
        self.assertEqual(results[0]["detail"], "dependency_namespace_unconfirmed")
        self.assertFalse(self.docker.writes)

    def test_namespace_generation_change_during_read_disallows_confirmation(self):
        before = self.before()
        parent = self.docker.get(OLD)
        exec_run = parent.exec_run

        def race(command):
            parent.attrs["State"]["StartedAt"] += "!"
            return exec_run(command)

        parent.exec_run = race
        results = self.apply(before)
        self.assertEqual([r["status"] for r in results], ["BLOCKED", "BLOCKED"])
        self.assertFalse(self.docker.writes)

    def test_generation_change_before_restart_prevents_duplicate_restart(self):
        before = self.before()
        self.docker.get(ENRICHER).attrs["State"]["StartedAt"] = AFTER_BACKEND
        result = self.apply(before)
        self.assertEqual([r["status"] for r in result], ["SUCCESS", "SUCCESS"])
        self.assertFalse(self.docker.writes)

    def test_persistent_result_failure_halts_next_mutation(self):
        before = self.before()
        def unavailable(_):
            raise OSError("ledger unavailable")
        with self.assertRaises(OSError):
            self.apply(before, on_result=unavailable)
        self.assertFalse(self.docker.writes)


    def test_recreation_preserves_nondefault_log_config_without_recording_options(self):
        config = {"Type": "fluentd", "Config": {"fluentd-address": "fixture:24224", "tag": "fixture.observer"}}
        self.docker.get(OBSERVER).attrs["HostConfig"]["LogConfig"] = config
        before = self.before()
        self.docker.replace_parent()
        results = self.apply(before, "RECREATE", NEW)
        self.assertEqual(results[0]["status"], "SUCCESS")
        self.assertEqual(self.docker.created_log_config, config)
        self.assertNotIn("fixture:24224", str(results))

    def test_unsupported_log_config_fails_before_old_container_changes(self):
        for value in (None, {"Type": "custom-plugin", "Config": {}},
                      {"Type": "json-file", "Config": {"max-size": 32}},
                      {"Type": "json-file", "Config": {}, "Unknown": True}):
            with self.subTest(value=value):
                self.docker = FakeDocker()
                self.docker.get(OBSERVER).attrs["HostConfig"]["LogConfig"] = value
                before = self.before()
                self.docker.replace_parent()
                self.assertEqual(self.apply(before, "RECREATE", NEW)[0]["detail"],
                                 "unsupported_dependency_log_config")
                self.assertFalse(self.docker.writes)

    def test_mismatched_logging_after_creation_prevents_start_and_old_removal(self):
        before = self.before()
        self.docker.replace_parent()
        self.docker.recreated_log_config = {"Type": "local", "Config": {}}
        results = self.apply(before, "RECREATE", NEW)
        self.assertEqual(results[0]["status"], "UNKNOWN")
        self.assertEqual(results[0]["detail"], "new_dependency_log_config_unconfirmed")
        self.assertNotIn(("start", REPLACEMENT), self.docker.writes)
        self.assertNotIn(("remove", OBSERVER, False), self.docker.writes)

    def test_retirement_plan_persisted_before_rename_and_stop_failure_keeps_confirmed_rename(self):
        before = self.before()
        self.docker.replace_parent()
        checkpoints = []

        def checkpoint(item):
            checkpoints.append((deepcopy(item["retained"]), list(self.docker.writes)))

        def failed_stop():
            raise OSError("fixture stop failed")

        self.docker.get(OBSERVER).stop = failed_stop
        results = self.apply(before, "RECREATE", NEW, on_checkpoint=checkpoint)
        planned, writes = checkpoints[0]
        self.assertEqual(writes, [])
        self.assertEqual(planned["container_id"], OBSERVER)
        self.assertEqual(planned["planned_name"], "capture--retained-" + OBSERVER[:12])
        self.assertFalse(planned["rename_verified"])
        self.assertFalse(planned["stop_verified"])
        self.assertEqual(results[0]["status"], "UNKNOWN")
        self.assertTrue(results[0]["retained"]["rename_verified"])
        self.assertFalse(results[0]["retained"]["stop_verified"])

    def test_retirement_checkpoint_failure_halts_before_docker_changes(self):
        before = self.before()
        self.docker.replace_parent()

        def unavailable(_):
            raise OSError("ledger unavailable")

        with self.assertRaises(OSError):
            self.apply(before, "RECREATE", NEW, on_checkpoint=unavailable)
        self.assertFalse(self.docker.writes)

    def test_enricher_restart_before_backend_completion_does_not_count(self):
        before = self.before()
        self.docker.get(ENRICHER).attrs["State"]["StartedAt"] = BEFORE_BACKEND
        result = self.apply(before)
        self.assertEqual(result[1]["detail"], "dependency_restarted")
        self.assertEqual(self.docker.writes, [("restart", ENRICHER)])

    def test_enricher_restart_verification_rejects_unproven_generation(self):
        before = self.before()
        enricher = self.docker.get(ENRICHER)

        def unconfirmed():
            self.docker.writes.append(("restart", ENRICHER))
            enricher.attrs["State"]["StartedAt"] = BEFORE_BACKEND

        enricher.restart = unconfirmed
        result = self.apply(before)
        self.assertEqual(result[1]["status"], "UNKNOWN")
        self.assertEqual(result[1]["detail"], "dependency_restart_unconfirmed")

    def test_final_namespace_check_fails_closed_when_enricher_step_races(self):
        before = self.before()
        enricher = self.docker.get(ENRICHER)
        restart = enricher.restart

        def race():
            restart()
            self.docker.get(OLD).ns = 77

        enricher.restart = race
        reported = []
        result = self.apply(before, on_result=lambda item: reported.append(deepcopy(item)))
        self.assertEqual(result[0]["status"], "UNKNOWN")
        self.assertEqual(result[0]["detail"], "dependency_final_namespace_unconfirmed")
        self.assertEqual(reported[-1], result[0])
        self.assertEqual(self.docker.writes, [("restart", ENRICHER)])

    def test_late_successful_docker_response_is_not_accepted(self):
        before = self.before()
        observer = self.docker.get(OBSERVER)
        exec_run = observer.exec_run
        now = [20]

        def late(command):
            now[0] += self.rules[0].verify_timeout_seconds + 1
            return exec_run(command)

        observer.exec_run = late
        result = self.apply(before, monotonic=lambda: now[0])
        self.assertEqual(result[0]["status"], "BLOCKED")
        self.assertEqual(result[0]["detail"], "dependency_namespace_unconfirmed")
        self.assertFalse(self.docker.writes)
