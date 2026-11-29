"""SQLite durable claims, nonces, evidence and per-target leases.

Every mutation claim commits BEFORE touching Docker. An interrupted claim is
uncertain and must never be re-executed. SQLite serializes different workers too.
Keep this DB on a local Docker volume, never OneDrive/NFS or a shared Windows mount.
"""
from contextlib import contextmanager
import hashlib
import json
from pathlib import Path
import sqlite3
import time


class Conflict(ValueError):
    pass


class LeaseApprovalExpired(ValueError):
    pass


def payload_digest(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()


def fingerprint(command):
    body = command.model_dump(exclude={"expires_at"})
    return payload_digest(body)


class Ledger:
    def __init__(self, path):
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connection() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires REAL NOT NULL);
                CREATE TABLE IF NOT EXISTS records (
                    rid TEXT NOT NULL, target TEXT NOT NULL, digest TEXT NOT NULL,
                    body TEXT NOT NULL, PRIMARY KEY(rid,target));
                CREATE TABLE IF NOT EXISTS leases (target TEXT PRIMARY KEY, rid TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS lease_release_approvals (
                    approval_id TEXT PRIMARY KEY, rid TEXT NOT NULL, target TEXT NOT NULL,
                    digest TEXT NOT NULL);
            """)
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise RuntimeError("Agent ledger integrity check failed")

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def remember_nonce(self, nonce, expires, now):
        with self.connection() as db:
            db.execute("DELETE FROM nonces WHERE expires < ?", (now,))
            try:
                db.execute("INSERT INTO nonces VALUES (?,?)", (nonce, expires))
                return True
            except sqlite3.IntegrityError:
                return False

    def get(self, rid, target):
        with self.connection() as db:
            row = db.execute("SELECT body FROM records WHERE rid=? AND target=?", (rid,target)).fetchone()
            return json.loads(row[0]) if row else None

    def all(self):
        with self.connection() as db:
            return [json.loads(row[0]) for row in db.execute("SELECT body FROM records")]

    def claim(self, command):
        rid, target = command.remediation_id, command.target
        digest = fingerprint(command)
        with self.connection() as db:
            row = db.execute("SELECT digest,body FROM records WHERE rid=? AND target=?", (rid,target)).fetchone()
            if row:
                if row[0] != digest:
                    raise Conflict("remediation_id_payload_conflict")
                return json.loads(row[1]), False
            # Busy target is not a new accepted operation. No Docker calls.
            if db.execute("SELECT 1 FROM leases WHERE target=?", (target,)).fetchone():
                raise Conflict("target_has_unresolved_remediation")
            record = {"remediation_id": rid, "target": target, "request": command.model_dump(),
                      "state": "EXECUTING", "execution": None, "evidence": {},
                      "started_at": time.time(), "verified_at": None,
                      "recovery_state": None, "recovery": None, "recovery_verified_at": None,
                      "deadline": None, "observation": "not_verified"}
            db.execute("INSERT INTO records VALUES (?,?,?,?)", (rid,target,digest,json.dumps(record)))
            db.execute("INSERT INTO leases VALUES (?,?)", (target,rid))
            return record, True

    def save(self, record, release=False):
        rid, target = record["remediation_id"], record["target"]
        with self.connection() as db:
            db.execute("UPDATE records SET body=? WHERE rid=? AND target=?", (json.dumps(record),rid,target))
            if release:
                db.execute("DELETE FROM leases WHERE target=? AND rid=?", (target,rid))

    @staticmethod
    def _release_candidate(db, rid, target):
        row = db.execute("""SELECT records.body FROM leases JOIN records
                            ON records.target=leases.target AND records.rid=leases.rid
                            WHERE leases.target=? AND leases.rid=?""", (target, rid)).fetchone()
        if row is None:
            raise Conflict("remediation_does_not_own_target_lease")
        record = json.loads(row[0])
        state, recovery_state = record["state"], record["recovery_state"]
        unresolved = {"FAILED", "BLOCKED", "UNKNOWN", "SKIPPED"}
        dependency_uncertain = (
            state == "SUCCESS" and record["request"].get("action_type") in {"RESTART", "RECREATE"}
            and (record["evidence"].get("dependency_recovery") or {}).get("status") == "UNKNOWN"
        )
        if (state == "EXECUTING" or recovery_state == "EXECUTING"
                or not (state in unresolved or recovery_state in unresolved or dependency_uncertain)):
            raise Conflict("lease_release_requires_unresolved_terminal_state")
        return record

    @staticmethod
    def _release_replay(db, command):
        if command.expires_at <= time.time():
            raise LeaseApprovalExpired("lease_release_approval_expired")
        row = db.execute("SELECT rid,target,digest FROM lease_release_approvals WHERE approval_id=?",
                         (command.approval_id,)).fetchone()
        if row is None:
            return None
        rid, target, digest = row
        if (rid, target, digest) != (command.remediation_id, command.target, payload_digest(command.model_dump())):
            raise Conflict("lease_release_approval_payload_conflict")
        row = db.execute("SELECT body FROM records WHERE rid=? AND target=?", (rid, target)).fetchone()
        audit = json.loads(row[0]).get("lease_release") if row else None
        if audit is None:
            raise sqlite3.DatabaseError("lease_release_audit_missing")
        return audit

    def lease_release_candidate(self, rid, target, command=None):
        with self.connection() as db:
            replay = self._release_replay(db, command) if command is not None else None
            if replay is not None:
                return None, replay
            return self._release_candidate(db, rid, target), None

    def release_lease(self, command, expected_record, snapshot):
        rid, target = command.remediation_id, command.target
        with self.connection() as db:
            replay = self._release_replay(db, command)
            if replay is not None:
                return replay
            record = self._release_candidate(db, rid, target)
            # Docker was inspected outside the SQLite write lock. Reject any
            # execution/recovery claim or lease change since that inspection began.
            if record != expected_record:
                raise Conflict("lease_record_changed_reapproval_required")
            now = time.time()
            if command.expires_at <= now:
                raise LeaseApprovalExpired("lease_release_approval_expired")
            audit = {**command.model_dump(), "status": "lease_released", "released_at": now,
                     "state": record["state"], "recovery_state": record["recovery_state"],
                     "snapshot": snapshot}
            record["lease_release"] = audit
            db.execute("DELETE FROM leases WHERE target=? AND rid=?", (target, rid))
            db.execute("UPDATE records SET body=? WHERE rid=? AND target=?", (json.dumps(record), rid, target))
            db.execute("INSERT INTO lease_release_approvals VALUES (?,?,?,?)",
                       (command.approval_id, rid, target, payload_digest(command.model_dump())))
            return audit

    def claim_recovery(self, command, automatic=False):
        with self.connection() as db:
            row = db.execute("SELECT body FROM records WHERE rid=? AND target=?",
                             (command.remediation_id,command.target)).fetchone()
            if not row:
                raise Conflict("unknown_remediation_id")
            record = json.loads(row[0])
            if record["recovery_state"]:
                return record, False
            lease = db.execute("SELECT rid FROM leases WHERE target=?", (command.target,)).fetchone()
            if lease is None or lease[0] != command.remediation_id:
                raise Conflict("recovery_does_not_own_target_lease")
            if record["state"] == "EXECUTING" or not record["evidence"]:
                raise Conflict("execution_unresolved_or_no_evidence")
            if automatic and (record["state"] != "SUCCESS" or record["deadline"] is None
                              or record["deadline"] > time.time()):
                raise Conflict("automatic_recovery_not_due")
            record["recovery_state"] = "EXECUTING"
            record["recovery_request"] = command.model_dump()
            record["recovery_started_at"] = time.time()
            db.execute("UPDATE records SET body=? WHERE rid=? AND target=?",
                       (json.dumps(record),command.remediation_id,command.target))
            return record, True
