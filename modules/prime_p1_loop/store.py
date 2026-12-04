"""Small durable P1 adapter kept separate from the P0-disabled harness.

P0 remains the default runtime and still stops at ``EVIDENCE_VERIFIED``.
This adapter is an explicit W6/P1 contract: three cards, one active dispatch,
separate review data, and an SQLite AcceptanceTxn.  It never spawns a process
or grants capabilities; the caller must provide an explicit worker ack and a
review object.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterator

from modules.prime_contracts.canonical import canonical_hash, require_hash, require_id, require_string_list
from modules.prime_evidence import AcceptanceTxn, Receipt, Review, accept_receipt
from modules.prime_worker_admission import (
    WorkerAdmission,
    WorkerGrant,
    WorkerGrantTemplate,
    admit_worker,
)


class P1StateError(RuntimeError):
    """The durable P1 state cannot admit the requested transition."""


class P1InjectedCrash(RuntimeError):
    """Test-only crash point; the surrounding SQLite transaction rolls back."""


@dataclass(frozen=True)
class P1CardSpec:
    card_id: str
    priority: float
    input_snapshot_hash: str
    capability_set_hash: str

    def __post_init__(self) -> None:
        require_id(self.card_id, "card_id")
        if isinstance(self.priority, bool) or not isinstance(self.priority, (int, float)) or not 0.0 <= float(self.priority) <= 1.0:
            raise ValueError("priority must be in [0,1]")
        require_hash(self.input_snapshot_hash, "input_snapshot_hash")
        require_hash(self.capability_set_hash, "capability_set_hash")


SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    goal_id TEXT NOT NULL,
    queue_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    context_pack_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    active_card_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cards (
    card_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    ordinal INTEGER NOT NULL,
    priority REAL NOT NULL,
    input_snapshot_hash TEXT NOT NULL,
    capability_set_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    intent_id TEXT,
    attempt_id TEXT,
    receipt_id TEXT,
    review_id TEXT,
    acceptance_txn_id TEXT,
    UNIQUE(run_id, ordinal)
);
CREATE TABLE IF NOT EXISTS intents (
    intent_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    card_id TEXT NOT NULL REFERENCES cards(card_id),
    idempotency_key TEXT NOT NULL UNIQUE,
    grant_template_hash TEXT NOT NULL,
    intent_hash TEXT NOT NULL,
    state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS attempts (
    attempt_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    card_id TEXT NOT NULL REFERENCES cards(card_id),
    intent_id TEXT NOT NULL REFERENCES intents(intent_id),
    worker_id TEXT NOT NULL,
    role TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    grant_hash TEXT NOT NULL,
    grant_json TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    identity_hash TEXT NOT NULL,
    identity_binding_hash TEXT NOT NULL,
    parent_worker_id TEXT,
    admission_hash TEXT NOT NULL,
    admission_json TEXT NOT NULL,
    quarantine_json TEXT,
    state TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    card_id TEXT NOT NULL REFERENCES cards(card_id),
    receipt_hash TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    body_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS reviews (
    review_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    card_id TEXT NOT NULL REFERENCES cards(card_id),
    review_hash TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    body_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS acceptance_txns (
    acceptance_txn_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    card_id TEXT NOT NULL REFERENCES cards(card_id),
    receipt_id TEXT NOT NULL REFERENCES receipts(receipt_id),
    review_id TEXT NOT NULL REFERENCES reviews(review_id),
    idempotency_key TEXT NOT NULL UNIQUE,
    transaction_hash TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL,
    body_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    run_id TEXT NOT NULL REFERENCES runs(run_id),
    event_no INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    from_state TEXT,
    to_state TEXT,
    payload_json TEXT NOT NULL,
    previous_event_hash TEXT,
    event_hash TEXT NOT NULL,
    PRIMARY KEY(run_id, event_no)
);
CREATE TRIGGER IF NOT EXISTS p1_events_immutable_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'P1_EVENT_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_events_immutable_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'P1_EVENT_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_receipts_identity_immutable_update
BEFORE UPDATE OF receipt_id,run_id,card_id,receipt_hash,body_json ON receipts
BEGIN SELECT RAISE(ABORT, 'P1_RECEIPT_IDENTITY_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_receipts_immutable_delete BEFORE DELETE ON receipts
BEGIN SELECT RAISE(ABORT, 'P1_RECEIPT_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_reviews_identity_immutable_update
BEFORE UPDATE OF review_id,run_id,card_id,review_hash,body_json ON reviews
BEGIN SELECT RAISE(ABORT, 'P1_REVIEW_IDENTITY_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_reviews_immutable_delete BEFORE DELETE ON reviews
BEGIN SELECT RAISE(ABORT, 'P1_REVIEW_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_acceptance_immutable_update BEFORE UPDATE ON acceptance_txns
BEGIN SELECT RAISE(ABORT, 'P1_ACCEPTANCE_IMMUTABLE'); END;
CREATE TRIGGER IF NOT EXISTS p1_acceptance_immutable_delete BEFORE DELETE ON acceptance_txns
BEGIN SELECT RAISE(ABORT, 'P1_ACCEPTANCE_IMMUTABLE'); END;
"""


class P1Loop:
    """Durable, serial P1 state machine with explicit review acceptance."""

    _REQUIRED_COLUMNS = {
        "intents": {"grant_template_hash"},
        "attempts": {
            "worker_id", "role", "grant_id", "grant_hash", "grant_json", "capabilities_json",
            "budget_json", "identity_hash", "identity_binding_hash", "parent_worker_id",
            "admission_hash", "admission_json", "quarantine_json",
        },
    }

    def __init__(self, db_path: str | Path, *, now: str = "2026-01-01T00:00:00Z") -> None:
        self.db_path = str(db_path)
        self.now = now
        self.conn = sqlite3.connect(self.db_path, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA busy_timeout = 5000")
        self.conn.executescript(SCHEMA)
        self._assert_schema()
        self.failpoint: str | None = None

    def _assert_schema(self) -> None:
        """Reject pre-L13 databases instead of silently dropping grant data."""

        for table, required in self._REQUIRED_COLUMNS.items():
            columns = {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            missing = required - columns
            if missing:
                raise P1StateError(f"P1 database schema is missing L13 fields in {table}: {sorted(missing)}")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "P1Loop":
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Cursor]:
        self.conn.execute("BEGIN IMMEDIATE")
        cur = self.conn.cursor()
        try:
            yield cur
            self.conn.execute("COMMIT")
        except BaseException:
            self.conn.execute("ROLLBACK")
            raise
        finally:
            cur.close()

    def set_failpoint(self, name: str | None) -> None:
        self.failpoint = name

    def _trip(self, name: str) -> None:
        if self.failpoint == name:
            self.failpoint = None
            raise P1InjectedCrash(name)

    @staticmethod
    def _json(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _load_json(value: str, *, label: str) -> Any:
        def no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError(f"{label} contains duplicate key: {key}")
                result[key] = item
            return result

        try:
            return json.loads(value, object_pairs_hook=no_duplicate_keys)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise P1StateError(f"{label} is not valid canonical JSON") from exc

    @staticmethod
    def _dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
        return None if row is None else dict(row)

    @staticmethod
    def _identity_binding_hash(
        *,
        attempt_id: str,
        run_id: str,
        intent_id: str,
        worker_id: str,
        grant_hash: str,
    ) -> str:
        return canonical_hash({
            "schema": "prime-attempt-identity-binding.v1",
            "attempt_id": attempt_id,
            "run_id": run_id,
            "intent_id": intent_id,
            "worker_id": worker_id,
            "grant_hash": grant_hash,
        })

    def _run(self, cur: sqlite3.Cursor, run_id: str) -> sqlite3.Row:
        row = cur.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise P1StateError(f"run missing: {run_id}")
        return row

    def _event(self, cur: sqlite3.Cursor, run_id: str, event_type: str, from_state: str | None, to_state: str | None, payload: dict[str, Any]) -> str:
        previous = cur.execute("SELECT event_hash FROM events WHERE run_id=? ORDER BY event_no DESC LIMIT 1", (run_id,)).fetchone()
        previous_hash = None if previous is None else previous[0]
        event_no = int(cur.execute("SELECT COALESCE(MAX(event_no),0)+1 FROM events WHERE run_id=?", (run_id,)).fetchone()[0])
        payload_json = self._json(payload)
        core = {
            "schema": "prime-p1-event.v1", "run_id": run_id, "event_no": event_no,
            "event_type": event_type, "from_state": from_state, "to_state": to_state,
            "payload_json": payload_json, "previous_event_hash": previous_hash,
        }
        event_hash = canonical_hash(core)
        cur.execute(
            "INSERT INTO events(run_id,event_no,event_type,from_state,to_state,payload_json,previous_event_hash,event_hash) VALUES (?,?,?,?,?,?,?,?)",
            (run_id, event_no, event_type, from_state, to_state, payload_json, previous_hash, event_hash),
        )
        return event_hash

    def _check_bindings(self, run: sqlite3.Row, queue_hash: str | None, policy_hash: str | None, context_pack_hash: str | None) -> None:
        for label, expected, actual in (
            ("queue_hash", queue_hash, run["queue_hash"]),
            ("policy_hash", policy_hash, run["policy_hash"]),
            ("context_pack_hash", context_pack_hash, run["context_pack_hash"]),
        ):
            if expected is not None and require_hash(expected, label) != actual:
                raise P1StateError(f"{label} drift")

    def _validate_attempt_row(self, cur: sqlite3.Cursor, attempt: sqlite3.Row) -> dict[str, Any]:
        """Reconstruct and verify the complete persisted L13 binding."""

        intent = cur.execute("SELECT * FROM intents WHERE intent_id=?", (attempt["intent_id"],)).fetchone()
        card = cur.execute("SELECT * FROM cards WHERE card_id=?", (attempt["card_id"],)).fetchone()
        run = cur.execute("SELECT * FROM runs WHERE run_id=?", (attempt["run_id"],)).fetchone()
        if intent is None or card is None or run is None:
            raise P1StateError("attempt binding references missing runtime row")
        if intent["run_id"] != attempt["run_id"] or intent["card_id"] != attempt["card_id"]:
            raise P1StateError("attempt intent binding drift")
        if card["run_id"] != attempt["run_id"] or attempt["intent_id"] != card["intent_id"]:
            raise P1StateError("attempt card binding drift")
        if attempt["attempt_id"] != card["attempt_id"]:
            raise P1StateError("attempt identity row drift")

        try:
            grant_value = self._load_json(attempt["grant_json"], label="attempt grant")
            grant = WorkerGrant.from_mapping(grant_value)
            admission_value = self._load_json(attempt["admission_json"], label="attempt admission")
            admission = WorkerAdmission.from_mapping(admission_value)
        except (TypeError, ValueError, P1StateError) as exc:
            raise P1StateError("persisted worker grant or admission is invalid") from exc

        if grant.grant_hash != attempt["grant_hash"] or grant.grant_id != attempt["grant_id"]:
            raise P1StateError("attempt grant hash or id drift")
        if grant.dispatch_intent_hash != intent["intent_hash"]:
            raise P1StateError("grant is not bound to dispatch intent")
        if grant.template_hash != intent["grant_template_hash"]:
            raise P1StateError("grant template binding drift")
        if grant.context_pack_hash != run["context_pack_hash"]:
            raise P1StateError("grant context binding drift")
        if grant.capability_set_hash != card["capability_set_hash"]:
            raise P1StateError("capability grant binding drift")
        if attempt["worker_id"] != grant.worker_id or attempt["role"] != grant.role:
            raise P1StateError("attempt worker identity or role drift")
        if attempt["parent_worker_id"] != grant.parent_worker_id:
            raise P1StateError("attempt parent identity drift")
        if self._load_json(attempt["capabilities_json"], label="attempt capabilities") != list(grant.capabilities):
            raise P1StateError("attempt capability grant drift")
        if self._load_json(attempt["budget_json"], label="attempt budget") != dict(sorted(grant.budget.items())):
            raise P1StateError("attempt budget drift")
        if attempt["identity_hash"] != grant.identity_hash:
            raise P1StateError("worker identity hash drift")
        expected_identity_binding = self._identity_binding_hash(
            attempt_id=attempt["attempt_id"], run_id=attempt["run_id"], intent_id=attempt["intent_id"],
            worker_id=grant.worker_id, grant_hash=grant.grant_hash,
        )
        if attempt["identity_binding_hash"] != expected_identity_binding:
            raise P1StateError("attempt identity binding drift")
        if admission.grant_hash != grant.grant_hash or admission.worker_id != grant.worker_id:
            raise P1StateError("admission grant or identity binding drift")
        if admission.identity_hash != grant.identity_hash or admission.parent_worker_id != grant.parent_worker_id:
            raise P1StateError("admission identity edge drift")
        if tuple(admission.requested_capabilities) != tuple(grant.capabilities):
            raise P1StateError("admission capability set drift")
        if admission.admission_hash != attempt["admission_hash"]:
            raise P1StateError("admission hash drift")
        if attempt["state"] != "QUARANTINED" and not admission.admitted:
            raise P1StateError("non-quarantined attempt has no admitted worker")

        return {
            "run": run,
            "card": card,
            "intent": intent,
            "grant": grant,
            "admission": admission,
        }

    def verify_attempt(self, attempt_id: str) -> dict[str, Any]:
        """Replay one persisted attempt without changing state."""

        require_id(attempt_id, "attempt_id")
        attempt = self.conn.execute("SELECT * FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
        if attempt is None:
            raise P1StateError("attempt missing")
        binding = self._validate_attempt_row(self.conn.cursor(), attempt)
        grant: WorkerGrant = binding["grant"]
        return {
            "attempt_id": attempt_id,
            "run_id": attempt["run_id"],
            "worker_id": grant.worker_id,
            "role": grant.role,
            "grant_id": grant.grant_id,
            "grant_hash": grant.grant_hash,
            "capabilities": list(grant.capabilities),
            "budget": dict(sorted(grant.budget.items())),
            "identity_hash": grant.identity_hash,
            "identity_binding_hash": attempt["identity_binding_hash"],
            "state": attempt["state"],
        }

    def _quarantine_attempt(
        self,
        cur: sqlite3.Cursor,
        *,
        run: sqlite3.Row,
        intent: sqlite3.Row,
        attempt: sqlite3.Row,
        reason: str,
        candidate: WorkerAdmission | None = None,
    ) -> dict[str, Any]:
        candidate_payload: dict[str, Any] = {
            "schema": "prime-worker-quarantine.v1",
            "reason": require_id(reason, "quarantine reason"),
        }
        if candidate is not None:
            candidate_payload["admission"] = candidate.to_dict()
        quarantine_json = self._json(candidate_payload)
        cur.execute(
            "UPDATE attempts SET state='QUARANTINED',quarantine_json=? WHERE attempt_id=?",
            (quarantine_json, attempt["attempt_id"]),
        )
        cur.execute("UPDATE intents SET state='QUARANTINED' WHERE intent_id=?", (intent["intent_id"],))
        cur.execute("UPDATE cards SET state='BLOCKED' WHERE card_id=?", (attempt["card_id"],))
        cur.execute("UPDATE runs SET state='QUARANTINED',updated_at=? WHERE run_id=?", (self.now, run["run_id"]))
        self._event(
            cur, run["run_id"], "WORKER_QUARANTINED", run["state"], "QUARANTINED",
            {"attempt_id": attempt["attempt_id"], "intent_id": intent["intent_id"], "reason": reason},
        )
        return {
            "status": "QUARANTINED",
            "attempt_id": attempt["attempt_id"],
            "intent_id": intent["intent_id"],
            "reason": reason,
        }

    @classmethod
    def create(
        cls,
        db_path: str | Path,
        *,
        run_id: str,
        project_id: str,
        goal_id: str,
        queue_hash: str,
        policy_hash: str,
        context_pack_hash: str,
        cards: tuple[P1CardSpec, ...],
        now: str = "2026-01-01T00:00:00Z",
    ) -> "P1Loop":
        loop = cls(db_path, now=now)
        try:
            loop._create_run(run_id, project_id, goal_id, queue_hash, policy_hash, context_pack_hash, cards)
            return loop
        except BaseException:
            loop.close()
            raise

    def _create_run(self, run_id: str, project_id: str, goal_id: str, queue_hash: str, policy_hash: str, context_pack_hash: str, cards: tuple[P1CardSpec, ...]) -> None:
        require_id(run_id, "run_id")
        require_id(project_id, "project_id")
        require_id(goal_id, "goal_id")
        for label, value in (("queue_hash", queue_hash), ("policy_hash", policy_hash), ("context_pack_hash", context_pack_hash)):
            require_hash(value, label)
        if len(cards) != 3 or len({card.card_id for card in cards}) != 3:
            raise ValueError("P1 requires exactly three unique cards")
        ordered = tuple(sorted(cards, key=lambda item: (-float(item.priority), item.card_id)))
        with self._tx() as cur:
            if cur.execute("SELECT 1 FROM runs WHERE run_id=?", (run_id,)).fetchone() is not None:
                raise P1StateError("run already exists")
            cur.execute(
                "INSERT INTO runs(run_id,project_id,goal_id,queue_hash,policy_hash,context_pack_hash,state,active_card_id,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (run_id, project_id, goal_id, queue_hash, policy_hash, context_pack_hash, "READY", None, self.now, self.now),
            )
            for ordinal, card in enumerate(ordered, 1):
                cur.execute(
                    "INSERT INTO cards(card_id,run_id,ordinal,priority,input_snapshot_hash,capability_set_hash,state) VALUES (?,?,?,?,?,?,?)",
                    (card.card_id, run_id, ordinal, float(card.priority), card.input_snapshot_hash, card.capability_set_hash, "READY"),
                )
            self._event(cur, run_id, "RUN_CREATED", None, "READY", {"card_ids": [item.card_id for item in ordered]})

    def dispatch_next(
        self,
        run_id: str,
        *,
        grant: WorkerGrantTemplate | None = None,
        active_worker_ids: tuple[str, ...] = (),
        queue_hash: str | None = None,
        policy_hash: str | None = None,
        context_pack_hash: str | None = None,
    ) -> dict[str, Any]:
        with self._tx() as cur:
            run = self._run(cur, run_id)
            self._check_bindings(run, queue_hash, policy_hash, context_pack_hash)
            if run["state"] in {"DISPATCHING", "RUNNING", "VERIFYING", "REVIEW_PENDING"} and run["active_card_id"]:
                intent = cur.execute("SELECT * FROM intents WHERE run_id=? AND card_id=?", (run_id, run["active_card_id"])).fetchone()
                if intent is not None:
                    attempt = cur.execute("SELECT * FROM attempts WHERE intent_id=?", (intent["intent_id"],)).fetchone()
                    if attempt is None:
                        raise P1StateError("active dispatch has no attempt")
                    self._validate_attempt_row(cur, attempt)
                    return {"status": "DUPLICATE", "intent": self._dict(intent)}
            if run["state"] not in {"READY", "ADVANCING"}:
                raise P1StateError(f"run cannot dispatch from {run['state']}")
            if not isinstance(grant, WorkerGrantTemplate):
                raise P1StateError("one worker grant template is required for every attempt")
            active_ids = require_string_list(active_worker_ids, "active_worker_ids")
            if grant.context_pack_hash != run["context_pack_hash"]:
                raise P1StateError("worker grant context drift")
            card = cur.execute(
                "SELECT * FROM cards WHERE run_id=? AND state='READY' AND NOT EXISTS (SELECT 1 FROM cards prior WHERE prior.run_id=cards.run_id AND prior.ordinal<cards.ordinal AND prior.state!='DONE') ORDER BY priority DESC, card_id LIMIT 1",
                (run_id,),
            ).fetchone()
            if card is None:
                raise P1StateError("no ready card")
            if grant.capability_set_hash != card["capability_set_hash"]:
                raise P1StateError("worker grant capabilities do not match card grant")
            intent_id = f"intent-{canonical_hash({'run_id': run_id, 'card_id': card['card_id'], 'ordinal': card['ordinal']})}"
            idempotency_key = f"dispatch:{run_id}:{card['card_id']}:{card['input_snapshot_hash']}"
            core = {
                "schema": "prime-p1-dispatch.v1", "intent_id": intent_id, "run_id": run_id,
                "card_id": card["card_id"], "queue_hash": run["queue_hash"], "policy_hash": run["policy_hash"],
                "context_pack_hash": run["context_pack_hash"], "input_snapshot_hash": card["input_snapshot_hash"],
                "capability_set_hash": card["capability_set_hash"], "grant_template_hash": grant.template_hash,
                "idempotency_key": idempotency_key,
            }
            intent_hash = canonical_hash(core)
            bound_grant = grant.bind(intent_hash)
            admission = admit_worker(
                bound_grant,
                requested_capabilities=bound_grant.capabilities,
                worker_id=bound_grant.worker_id,
                active_worker_ids=active_ids,
                parent_worker_id=bound_grant.parent_worker_id,
            )
            attempt_id = f"attempt-{canonical_hash({'intent_hash': intent_hash})}"
            identity_binding_hash = self._identity_binding_hash(
                attempt_id=attempt_id, run_id=run_id, intent_id=intent_id,
                worker_id=bound_grant.worker_id, grant_hash=bound_grant.grant_hash,
            )
            cur.execute(
                "INSERT INTO intents(intent_id,run_id,card_id,idempotency_key,grant_template_hash,intent_hash,state) VALUES (?,?,?,?,?,?,?)",
                (intent_id, run_id, card["card_id"], idempotency_key, grant.template_hash, intent_hash, "INTENDED"),
            )
            attempt_state = "ADMITTED" if admission.admitted else "QUARANTINED"
            cur.execute(
                "INSERT INTO attempts(attempt_id,run_id,card_id,intent_id,worker_id,role,grant_id,grant_hash,grant_json,capabilities_json,budget_json,identity_hash,identity_binding_hash,parent_worker_id,admission_hash,admission_json,quarantine_json,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    attempt_id, run_id, card["card_id"], intent_id, bound_grant.worker_id, bound_grant.role,
                    bound_grant.grant_id, bound_grant.grant_hash, self._json(bound_grant.to_dict()),
                    self._json(list(bound_grant.capabilities)), self._json(dict(sorted(bound_grant.budget.items()))),
                    bound_grant.identity_hash, identity_binding_hash, bound_grant.parent_worker_id,
                    admission.admission_hash, self._json(admission.to_dict()), None, attempt_state,
                ),
            )
            if admission.admitted:
                cur.execute("UPDATE cards SET state='CLAIMED',intent_id=?,attempt_id=? WHERE card_id=?", (intent_id, attempt_id, card["card_id"]))
                cur.execute("UPDATE runs SET state='DISPATCHING',active_card_id=?,updated_at=? WHERE run_id=?", (card["card_id"], self.now, run_id))
                self._event(cur, run_id, "DISPATCH_INTENDED", run["state"], "DISPATCHING", {"card_id": card["card_id"], "intent_hash": intent_hash, "grant_hash": bound_grant.grant_hash})
            else:
                cur.execute("UPDATE cards SET state='BLOCKED',intent_id=?,attempt_id=? WHERE card_id=?", (intent_id, attempt_id, card["card_id"]))
                cur.execute("UPDATE runs SET state='QUARANTINED',active_card_id=?,updated_at=? WHERE run_id=?", (card["card_id"], self.now, run_id))
                self._event(cur, run_id, "WORKER_QUARANTINED", run["state"], "QUARANTINED", {"card_id": card["card_id"], "intent_hash": intent_hash, "reasons": list(admission.reasons)})
            self._trip("dispatch-after-write")
            return {
                "status": "DISPATCH_INTENDED" if admission.admitted else "QUARANTINED",
                "intent": {**core, "intent_hash": intent_hash, "state": "INTENDED" if admission.admitted else "QUARANTINED"},
                "attempt_id": attempt_id,
                "grant": bound_grant.to_dict(),
                "admission": admission.to_dict(),
            }

    def ack_worker(
        self,
        intent_id: str,
        worker_id: str,
        *,
        admission: WorkerAdmission | None = None,
    ) -> dict[str, Any]:
        require_id(intent_id, "intent_id")
        require_id(worker_id, "worker_id")
        with self._tx() as cur:
            intent = cur.execute("SELECT * FROM intents WHERE intent_id=?", (intent_id,)).fetchone()
            if intent is None:
                raise P1StateError("dispatch intent missing")
            run = self._run(cur, intent["run_id"])
            attempt = cur.execute("SELECT * FROM attempts WHERE attempt_id=(SELECT attempt_id FROM cards WHERE card_id=?)", (intent["card_id"],)).fetchone()
            if intent["state"] == "ACKED":
                if attempt is None:
                    raise P1StateError("acknowledged intent has no attempt")
                self._validate_attempt_row(cur, attempt)
                if not isinstance(admission, WorkerAdmission) or not admission.admitted or admission.admission_hash != attempt["admission_hash"] or worker_id != attempt["worker_id"]:
                    raise P1StateError("duplicate ack admission binding failed")
                return {"status": "DUPLICATE", "intent": self._dict(intent)}
            if intent["state"] != "INTENDED" or attempt is None or attempt["state"] != "ADMITTED":
                raise P1StateError("intent is not ackable")
            binding = self._validate_attempt_row(cur, attempt)
            grant: WorkerGrant = binding["grant"]
            if not isinstance(admission, WorkerAdmission):
                return self._quarantine_attempt(
                    cur, run=run, intent=intent, attempt=attempt, reason="admission_required",
                )
            mismatch_reason: str | None = None
            if not admission.admitted:
                mismatch_reason = "admission_quarantined"
            elif worker_id != attempt["worker_id"] or admission.worker_id != worker_id:
                mismatch_reason = "identity_conflict"
            elif admission.grant_hash != grant.grant_hash:
                mismatch_reason = "grant_violation"
            elif admission.identity_hash != grant.identity_hash or admission.parent_worker_id != grant.parent_worker_id:
                mismatch_reason = "identity_conflict"
            elif tuple(admission.requested_capabilities) != tuple(grant.capabilities):
                mismatch_reason = "grant_violation"
            elif admission.admission_hash != attempt["admission_hash"]:
                mismatch_reason = "admission_replay_drift"
            if mismatch_reason is not None:
                return self._quarantine_attempt(
                    cur, run=run, intent=intent, attempt=attempt, reason=mismatch_reason, candidate=admission,
                )
            cur.execute("UPDATE intents SET state='ACKED' WHERE intent_id=?", (intent_id,))
            cur.execute("UPDATE attempts SET state='RUNNING',worker_id=? WHERE attempt_id=?", (worker_id, attempt["attempt_id"]))
            cur.execute("UPDATE cards SET state='IN_PROGRESS' WHERE card_id=?", (intent["card_id"],))
            cur.execute("UPDATE runs SET state='RUNNING',updated_at=? WHERE run_id=?", (self.now, run["run_id"]))
            self._event(cur, run["run_id"], "EXECUTOR_ACKED", run["state"], "RUNNING", {"intent_id": intent_id, "worker_id": worker_id, "admission_hash": admission.admission_hash})
            return {"status": "ACKED", "attempt_id": attempt["attempt_id"], "worker_id": worker_id, "admission_hash": admission.admission_hash}

    def _validate_receipt_binding(
        self,
        cur: sqlite3.Cursor,
        receipt: Receipt,
        *,
        receipt_row: sqlite3.Row | None = None,
    ) -> dict[str, sqlite3.Row]:
        """Validate the complete run/card/attempt/intent subject chain."""

        run = cur.execute("SELECT * FROM runs WHERE run_id=?", (receipt.run_id,)).fetchone()
        card = cur.execute("SELECT * FROM cards WHERE card_id=?", (receipt.card_id,)).fetchone()
        attempt = cur.execute("SELECT * FROM attempts WHERE attempt_id=?", (receipt.attempt_id,)).fetchone()
        intent = cur.execute("SELECT * FROM intents WHERE intent_id=?", (receipt.dispatch_id,)).fetchone()
        if run is None or card is None or attempt is None or intent is None:
            raise P1StateError("receipt binding references a missing run/card/attempt/intent")
        if receipt_row is not None and (
            receipt_row["receipt_id"] != receipt.receipt_id
            or receipt_row["run_id"] != receipt.run_id
            or receipt_row["card_id"] != receipt.card_id
            or receipt_row["receipt_hash"] != receipt.receipt_hash
        ):
            raise P1StateError("persisted receipt row binding drift")
        if not (
            receipt.run_id == run["run_id"] == card["run_id"] == attempt["run_id"] == intent["run_id"]
        ):
            raise P1StateError("receipt run binding drift")
        if not (
            receipt.card_id == card["card_id"] == attempt["card_id"] == intent["card_id"]
        ):
            raise P1StateError("receipt card binding drift")
        if receipt.attempt_id != card["attempt_id"] or receipt.attempt_id != attempt["attempt_id"]:
            raise P1StateError("receipt attempt binding drift")
        if receipt.dispatch_id != attempt["intent_id"] or receipt.dispatch_id != intent["intent_id"]:
            raise P1StateError("receipt dispatch intent binding drift")
        if receipt.worker_id != attempt["worker_id"]:
            raise P1StateError("receipt worker binding drift")
        if receipt.input_snapshot_hash != card["input_snapshot_hash"]:
            raise P1StateError("receipt input snapshot drift")
        self._validate_attempt_row(cur, attempt)
        return {"run": run, "card": card, "attempt": attempt, "intent": intent}

    def submit_receipt(self, receipt: Receipt) -> dict[str, Any]:
        if not isinstance(receipt, Receipt) or receipt.receipt_hash != receipt.computed_hash:
            raise P1StateError("receipt is not sealed and hash-valid")
        with self._tx() as cur:
            binding = self._validate_receipt_binding(cur, receipt)
            card = binding["card"]
            attempt = binding["attempt"]
            run = binding["run"]
            existing = cur.execute("SELECT * FROM receipts WHERE receipt_id=?", (receipt.receipt_id,)).fetchone()
            if existing is not None:
                if existing["receipt_hash"] != receipt.receipt_hash:
                    raise P1StateError("receipt idempotency conflict")
                return {"status": "DUPLICATE", "receipt": self._dict(existing)}
            if attempt["state"] != "RUNNING" or card["state"] != "IN_PROGRESS":
                raise P1StateError("attempt is not submit-ready")
            cur.execute("INSERT INTO receipts(receipt_id,run_id,card_id,receipt_hash,state,body_json) VALUES (?,?,?,?,?,?)", (receipt.receipt_id, receipt.run_id, receipt.card_id, receipt.receipt_hash, "SEALED", self._json(receipt.to_dict())))
            cur.execute("UPDATE attempts SET state='SUBMITTED' WHERE attempt_id=?", (receipt.attempt_id,))
            cur.execute("UPDATE cards SET state='SUBMITTED',receipt_id=? WHERE card_id=?", (receipt.receipt_id, receipt.card_id))
            cur.execute("UPDATE runs SET state='VERIFYING',updated_at=? WHERE run_id=?", (self.now, receipt.run_id))
            self._event(cur, receipt.run_id, "RECEIPT_SEALED", run["state"], "VERIFYING", {"receipt_hash": receipt.receipt_hash})
            return {"status": "SEALED", "receipt_id": receipt.receipt_id}

    def verify_receipt(self, receipt_id: str) -> dict[str, Any]:
        require_id(receipt_id, "receipt_id")
        with self._tx() as cur:
            row = cur.execute("SELECT * FROM receipts WHERE receipt_id=?", (receipt_id,)).fetchone()
            if row is None:
                raise P1StateError("receipt missing")
            receipt = Receipt.from_mapping(self._load_json(row["body_json"], label="persisted receipt"))
            binding = self._validate_receipt_binding(cur, receipt, receipt_row=row)
            if row["state"] == "VERIFIED":
                return {"status": "DUPLICATE", "receipt_hash": receipt.receipt_hash}
            if row["state"] != "SEALED":
                raise P1StateError("receipt cannot be verified")
            card = binding["card"]
            attempt = binding["attempt"]
            run = binding["run"]
            if card is None or attempt is None or attempt["state"] != "SUBMITTED":
                raise P1StateError("receipt runtime binding is invalid")
            cur.execute("UPDATE receipts SET state='VERIFIED' WHERE receipt_id=?", (receipt_id,))
            cur.execute("UPDATE attempts SET state='EVIDENCE_VERIFIED' WHERE attempt_id=?", (receipt.attempt_id,))
            cur.execute("UPDATE cards SET state='REVIEW_PENDING' WHERE card_id=?", (receipt.card_id,))
            cur.execute("UPDATE runs SET state='REVIEW_PENDING',updated_at=? WHERE run_id=?", (self.now, receipt.run_id))
            self._event(cur, receipt.run_id, "RECEIPT_VERIFIED", run["state"], "REVIEW_PENDING", {"receipt_hash": receipt.receipt_hash})
            return {"status": "VERIFIED", "receipt_hash": receipt.receipt_hash}

    def submit_review(self, review: Review) -> dict[str, Any]:
        if not isinstance(review, Review) or review.review_hash != review.computed_hash:
            raise P1StateError("review is not hash-valid")
        with self._tx() as cur:
            receipt_row = cur.execute("SELECT * FROM receipts WHERE receipt_hash=?", (review.receipt_hash,)).fetchone()
            if receipt_row is None:
                raise P1StateError("review receipt missing")
            receipt = Receipt.from_mapping(json.loads(receipt_row["body_json"]))
            if review.artifact_manifest_hash != receipt.artifact_manifest_hash or review.reviewer_id == receipt.worker_id:
                raise P1StateError("independent review binding failed")
            existing = cur.execute("SELECT * FROM reviews WHERE review_id=?", (review.review_id,)).fetchone()
            if existing is not None:
                if existing["review_hash"] != review.review_hash:
                    raise P1StateError("review idempotency conflict")
                return {"status": "DUPLICATE", "review": self._dict(existing)}
            card = cur.execute("SELECT * FROM cards WHERE card_id=?", (receipt.card_id,)).fetchone()
            run = self._run(cur, receipt.run_id)
            if receipt_row["state"] != "VERIFIED" or card is None or card["state"] != "REVIEW_PENDING":
                raise P1StateError("review is not admissible")
            state = "ACCEPTED" if review.decision == "PASS" else "REJECTED"
            cur.execute("INSERT INTO reviews(review_id,run_id,card_id,review_hash,state,body_json) VALUES (?,?,?,?,?,?)", (review.review_id, receipt.run_id, receipt.card_id, review.review_hash, state, self._json(review.to_dict())))
            cur.execute("UPDATE cards SET review_id=? WHERE card_id=?", (review.review_id, receipt.card_id))
            if state == "REJECTED":
                cur.execute("UPDATE attempts SET state='REJECTED' WHERE attempt_id=?", (receipt.attempt_id,))
                cur.execute("UPDATE cards SET state='BLOCKED' WHERE card_id=?", (receipt.card_id,))
                cur.execute("UPDATE runs SET state='BLOCKED',updated_at=? WHERE run_id=?", (self.now, receipt.run_id))
                to_state = "BLOCKED"
            else:
                to_state = run["state"]
            self._event(cur, receipt.run_id, "REVIEW_DECIDED", run["state"], to_state, {"review_hash": review.review_hash, "decision": review.decision})
            return {"status": state, "review_id": review.review_id}

    def accept(self, review_id: str) -> AcceptanceTxn:
        require_id(review_id, "review_id")
        with self._tx() as cur:
            review_row = cur.execute("SELECT * FROM reviews WHERE review_id=?", (review_id,)).fetchone()
            if review_row is None:
                raise P1StateError("review missing")
            review = Review.from_mapping(json.loads(review_row["body_json"]))
            receipt_row = cur.execute("SELECT * FROM receipts WHERE receipt_hash=?", (review.receipt_hash,)).fetchone()
            if receipt_row is None:
                raise P1StateError("receipt for review missing")
            receipt = Receipt.from_mapping(json.loads(receipt_row["body_json"]))
            txn = accept_receipt(receipt, review, expected_card_id=review_row["card_id"])
            existing = cur.execute("SELECT * FROM acceptance_txns WHERE idempotency_key=?", (txn.idempotency_key,)).fetchone()
            if existing is not None:
                if existing["transaction_hash"] != txn.transaction_hash:
                    raise P1StateError("acceptance idempotency conflict")
                return txn
            card = cur.execute("SELECT * FROM cards WHERE card_id=?", (review_row["card_id"],)).fetchone()
            attempt = cur.execute("SELECT * FROM attempts WHERE attempt_id=?", (receipt.attempt_id,)).fetchone()
            run = self._run(cur, receipt.run_id)
            if review_row["state"] != "ACCEPTED" or receipt_row["state"] != "VERIFIED" or card is None or attempt is None or card["state"] != "REVIEW_PENDING" or attempt["state"] != "EVIDENCE_VERIFIED":
                raise P1StateError("acceptance evidence is incomplete")
            cur.execute(
                "INSERT INTO acceptance_txns(acceptance_txn_id,run_id,card_id,receipt_id,review_id,idempotency_key,transaction_hash,state,body_json) VALUES (?,?,?,?,?,?,?,?,?)",
                (txn.acceptance_txn_id, receipt.run_id, card["card_id"], receipt.receipt_id, review.review_id, txn.idempotency_key, txn.transaction_hash, "COMMITTED", self._json(txn.to_dict())),
            )
            cur.execute("UPDATE attempts SET state='ACCEPTED' WHERE attempt_id=?", (receipt.attempt_id,))
            cur.execute("UPDATE cards SET state='DONE',acceptance_txn_id=? WHERE card_id=?", (txn.acceptance_txn_id, card["card_id"]))
            remaining = cur.execute("SELECT 1 FROM cards WHERE run_id=? AND state!='DONE' LIMIT 1", (receipt.run_id,)).fetchone()
            next_state = "ADVANCING" if remaining is not None else "COMPLETED"
            cur.execute("UPDATE runs SET state=?,active_card_id=NULL,updated_at=? WHERE run_id=?", (next_state, self.now, receipt.run_id))
            self._event(cur, receipt.run_id, "ACCEPTANCE_COMMITTED", run["state"], next_state, {"acceptance_txn_hash": txn.transaction_hash, "card_id": card["card_id"]})
            self._trip("accept-after-write")
            return txn

    def verify_event_chain(self, run_id: str) -> bool:
        previous: str | None = None
        for row in self.conn.execute("SELECT * FROM events WHERE run_id=? ORDER BY event_no", (run_id,)).fetchall():
            if row["previous_event_hash"] != previous:
                raise P1StateError("P1 event predecessor drift")
            core = {
                "schema": "prime-p1-event.v1", "run_id": row["run_id"], "event_no": row["event_no"],
                "event_type": row["event_type"], "from_state": row["from_state"], "to_state": row["to_state"],
                "payload_json": row["payload_json"], "previous_event_hash": row["previous_event_hash"],
            }
            if row["event_hash"] != canonical_hash(core):
                raise P1StateError("P1 event hash drift")
            previous = row["event_hash"]
        return True

    def snapshot(self, run_id: str) -> dict[str, Any]:
        run = self.conn.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise P1StateError("run missing")
        def rows(table: str) -> list[dict[str, Any]]:
            return [dict(row) for row in self.conn.execute(f"SELECT * FROM {table} WHERE run_id=?", (run_id,)).fetchall()]
        self.verify_event_chain(run_id)
        for attempt in self.conn.execute("SELECT * FROM attempts WHERE run_id=? ORDER BY attempt_id", (run_id,)).fetchall():
            self._validate_attempt_row(self.conn.cursor(), attempt)
        return {"run": dict(run), "cards": rows("cards"), "intents": rows("intents"), "attempts": rows("attempts"), "receipts": rows("receipts"), "reviews": rows("reviews"), "acceptance_txns": rows("acceptance_txns"), "events": rows("events")}
