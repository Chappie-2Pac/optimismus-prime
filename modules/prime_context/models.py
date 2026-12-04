"""Fail-closed, deterministic models for the Layer 7 ContextPack.

The ContextPack is a bounded projection of a larger evidence set.  It is not
an authority of its own: it carries the bindings needed to identify the
source snapshot and the run it belongs to, and it records measurable loss
instead of silently dropping information.

The wire shape intentionally follows section 21.1 of the Optimismus Prime
architecture contract.  ``context_pack_hash`` is the SHA-256 of every other field plus
the schema identifier.  It is therefore impossible to change a version,
snapshot binding, critical reference, or loss metric without changing the
pack identity.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from math import isfinite
from types import MappingProxyType
from typing import Any, ClassVar

from modules.prime_contracts.canonical import (
    canonical_hash,
    require_hash,
    require_id,
    require_text,
    require_unit_interval,
)


CONTEXT_PACK_SCHEMA = "prime-context-pack.v1"

CONTEXT_PACK_FIELDS = (
    "context_pack_id",
    "pack_version",
    "base_snapshot_id",
    "project_id",
    "goal_id",
    "run_id",
    "card_id",
    "plan_version",
    "goal_and_non_goals",
    "allowed_actions",
    "input_snapshot_ref",
    "active_decisions",
    "active_blockers",
    "accepted_decisions",
    "open_tasks",
    "hypotheses",
    "relevant_claims_and_evidence",
    "required_artifacts",
    "prior_receipt",
    "expected_postcondition",
    "next_allowed_actions",
    "budget_remaining",
    "recovery_point",
    "retrieval_trace",
    "unknowns",
    "stop_conditions",
    "compression_version",
    "loss_ledger",
    "context_pack_hash",
)

LOSS_LEDGER_FIELDS = (
    "source_item_count",
    "retained_item_count",
    "omitted_item_count",
    "source_size_tokens",
    "retained_size_tokens",
    "compression_ratio",
    "reconstruction_recall",
    "critical_context_recall",
    "provenance_coverage",
    "type_recall",
    "task_loss",
    "decision_loss",
    "blocker_loss",
    "provenance_loss",
    "receipt_loss",
    "critical_decisions_total",
    "critical_decisions_retained",
    "critical_blockers_total",
    "critical_blockers_retained",
    "critical_receipts_total",
    "critical_receipts_retained",
    "contradiction_rate",
    "omitted_refs",
    "uncertain_refs",
    "critical_omissions",
    "loss_report",
)

TYPE_RECALL_FIELDS = ("facts", "decisions", "tasks", "hypotheses", "errors")
_REFERENCE_KEYS = (
    "id",
    "ref",
    "decision_id",
    "blocker_id",
    "task_id",
    "artifact_id",
    "claim_id",
    "source_id",
    "event_id",
    "receipt_id",
)
_MAX_JSON_DEPTH = 12
_MAX_JSON_ITEMS = 4096
_MAX_JSON_TEXT = 1_048_576


class ContextPackError(ValueError):
    """Raised when a ContextPack or its loss ledger is not trustworthy."""


def _bounded_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ContextPackError(f"{label} must be an integer >= {minimum}")
    return value


def _bounded_float(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not isfinite(float(value)):
        raise ContextPackError(f"{label} must be a finite number")
    return float(value)


def _freeze_json(value: Any, label: str, *, depth: int = 0) -> Any:
    """Validate and freeze a bounded JSON-shaped value.

    Freezing is important here: a hash-bearing object must not be mutable via
    a nested list or dictionary after construction.
    """

    if depth > _MAX_JSON_DEPTH:
        raise ContextPackError(f"{label} exceeds the maximum nesting depth")
    if value is None or isinstance(value, bool):
        return value
    if type(value) is int:
        if abs(value) > 10**18:
            raise ContextPackError(f"{label} contains an unbounded integer")
        return value
    if isinstance(value, float):
        if not isfinite(value):
            raise ContextPackError(f"{label} contains a non-finite number")
        return value
    if isinstance(value, str):
        if len(value) > _MAX_JSON_TEXT or "\x00" in value:
            raise ContextPackError(f"{label} contains invalid or unbounded text")
        return value
    if isinstance(value, Mapping):
        if len(value) > _MAX_JSON_ITEMS:
            raise ContextPackError(f"{label} contains too many mapping entries")
        frozen: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > 256 or "\x00" in key:
                raise ContextPackError(f"{label} contains an invalid mapping key")
            frozen[key] = _freeze_json(item, f"{label}.{key}", depth=depth + 1)
        return MappingProxyType(frozen)
    if isinstance(value, (list, tuple)):
        if len(value) > _MAX_JSON_ITEMS:
            raise ContextPackError(f"{label} contains too many sequence entries")
        return tuple(_freeze_json(item, f"{label}[{index}]", depth=depth + 1) for index, item in enumerate(value))
    raise ContextPackError(f"{label} is not JSON-shaped")


def _thaw_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    return value


def _require_sequence(value: Any, label: str) -> tuple[Any, ...]:
    if not isinstance(value, (list, tuple)):
        raise ContextPackError(f"{label} must be an explicit list")
    return tuple(_freeze_json(item, f"{label}[{index}]") for index, item in enumerate(value))


def _require_text_sequence(value: Any, label: str) -> tuple[str, ...]:
    items = _require_sequence(value, label)
    result: list[str] = []
    for index, item in enumerate(items):
        result.append(require_text(item, f"{label}[{index}]", max_length=4096))
    return tuple(result)


def _require_reference(value: Any, label: str) -> None:
    """Require a stable address for a critical decision/blocker entry."""

    if isinstance(value, str):
        require_id(value, label)
        return
    if not isinstance(value, Mapping):
        raise ContextPackError(f"{label} must contain a stable id or reference")
    present = [key for key in _REFERENCE_KEYS if key in value]
    if len(present) != 1:
        raise ContextPackError(f"{label} must contain exactly one stable reference key")
    key = present[0]
    if key == "ref":
        require_text(value[key], f"{label}.{key}", max_length=4096)
    else:
        require_id(value[key], f"{label}.{key}")


def _reference_key(value: Any, label: str) -> str:
    _require_reference(value, label)
    if isinstance(value, str):
        return value
    for key in _REFERENCE_KEYS:
        if key in value:
            return f"{key}:{value[key]}"
    raise ContextPackError(f"{label} has no stable reference")


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ContextPackError(f"{label} must be a mapping")
    return value


def _normalise_snapshot_ref(value: Any, base_snapshot_id: str) -> Mapping[str, Any]:
    mapping = _require_mapping(value, "input_snapshot_ref")
    if "snapshot_id" not in mapping or "snapshot_hash" not in mapping:
        raise ContextPackError("input_snapshot_ref requires snapshot_id and snapshot_hash")
    snapshot_id = require_id(mapping["snapshot_id"], "input_snapshot_ref.snapshot_id")
    snapshot_hash = require_hash(mapping["snapshot_hash"], "input_snapshot_ref.snapshot_hash")
    if "base_snapshot_id" in mapping and mapping["base_snapshot_id"] != base_snapshot_id:
        raise ContextPackError("input_snapshot_ref.base_snapshot_id is not bound to base_snapshot_id")
    frozen = _freeze_json(mapping, "input_snapshot_ref")
    if not isinstance(frozen, Mapping):  # pragma: no cover - guarded by _require_mapping
        raise ContextPackError("input_snapshot_ref must be a mapping")
    # Accessing the validated values prevents an unused local from masking a
    # malformed mapping in future edits.
    if frozen["snapshot_id"] != snapshot_id or frozen["snapshot_hash"] != snapshot_hash:
        raise ContextPackError("input_snapshot_ref normalization drift")
    return frozen


def _normalise_goal_scope(value: Any) -> Mapping[str, Any]:
    mapping = _require_mapping(value, "goal_and_non_goals")
    if "goal" not in mapping or "non_goals" not in mapping:
        raise ContextPackError("goal_and_non_goals requires goal and non_goals")
    require_text(mapping["goal"], "goal_and_non_goals.goal", max_length=16_384)
    _require_text_sequence(mapping["non_goals"], "goal_and_non_goals.non_goals")
    frozen = _freeze_json(mapping, "goal_and_non_goals")
    if not isinstance(frozen, Mapping):  # pragma: no cover - guarded by _require_mapping
        raise ContextPackError("goal_and_non_goals must be a mapping")
    return frozen


def _normalise_budget(value: Any) -> Mapping[str, Any]:
    mapping = _require_mapping(value, "budget_remaining")
    if not mapping:
        raise ContextPackError("budget_remaining must explicitly contain at least one counter")
    for key, item in mapping.items():
        require_id(key, "budget_remaining key")
        if isinstance(item, Mapping):
            raise ContextPackError("budget_remaining counters must be scalar non-negative numbers")
        number = _bounded_float(item, f"budget_remaining.{key}")
        if number < 0:
            raise ContextPackError(f"budget_remaining.{key} must not be negative")
    frozen = _freeze_json(mapping, "budget_remaining")
    if not isinstance(frozen, Mapping):  # pragma: no cover
        raise ContextPackError("budget_remaining must be a mapping")
    return frozen


def _normalise_prior_receipt(value: Any) -> Any:
    # A first card may have no prior receipt, but absence is represented by an
    # explicit null and is counted in the loss ledger as zero receipts.
    if value is None:
        return None
    if isinstance(value, str):
        require_id(value, "prior_receipt")
        return value
    mapping = _require_mapping(value, "prior_receipt")
    if "receipt_id" not in mapping or "receipt_hash" not in mapping:
        raise ContextPackError("prior_receipt requires receipt_id and receipt_hash")
    require_id(mapping["receipt_id"], "prior_receipt.receipt_id")
    require_hash(mapping["receipt_hash"], "prior_receipt.receipt_hash")
    return _freeze_json(mapping, "prior_receipt")


@dataclass(frozen=True)
class LossLedger:
    """Measured information loss for one ContextPack projection.

    Counts and token sizes are deliberately separate.  A pack may retain the
    same number of records while shortening their text, or retain fewer
    records while preserving all critical records.  Critical loss is never
    accepted: decision, blocker, and receipt losses must be zero and the
    critical recall must be exactly 1.0.
    """

    source_item_count: int
    retained_item_count: int
    omitted_item_count: int
    source_size_tokens: int
    retained_size_tokens: int
    compression_ratio: float
    reconstruction_recall: float
    critical_context_recall: float
    provenance_coverage: float
    type_recall: Mapping[str, float]
    task_loss: int
    decision_loss: int
    blocker_loss: int
    provenance_loss: int
    receipt_loss: int
    critical_decisions_total: int
    critical_decisions_retained: int
    critical_blockers_total: int
    critical_blockers_retained: int
    critical_receipts_total: int
    critical_receipts_retained: int
    contradiction_rate: float
    omitted_refs: tuple[str, ...]
    uncertain_refs: tuple[str, ...]
    critical_omissions: tuple[str, ...]
    loss_report: tuple[str, ...]

    def __post_init__(self) -> None:
        for name in (
            "source_item_count",
            "retained_item_count",
            "omitted_item_count",
            "source_size_tokens",
            "retained_size_tokens",
            "task_loss",
            "decision_loss",
            "blocker_loss",
            "provenance_loss",
            "receipt_loss",
            "critical_decisions_total",
            "critical_decisions_retained",
            "critical_blockers_total",
            "critical_blockers_retained",
            "critical_receipts_total",
            "critical_receipts_retained",
        ):
            _bounded_int(getattr(self, name), name)

        if self.retained_item_count > self.source_item_count:
            raise ContextPackError("retained_item_count exceeds source_item_count")
        if self.omitted_item_count != self.source_item_count - self.retained_item_count:
            raise ContextPackError("omitted_item_count is not source minus retained")
        if self.retained_size_tokens > self.source_size_tokens:
            raise ContextPackError("retained_size_tokens exceeds source_size_tokens")

        ratio = _bounded_float(self.compression_ratio, "compression_ratio")
        expected_ratio = (
            1.0 if self.source_size_tokens == 0 else self.retained_size_tokens / self.source_size_tokens
        )
        if not 0.0 <= ratio <= 1.0 or abs(ratio - expected_ratio) > 1e-12:
            raise ContextPackError("compression_ratio does not match measured token sizes")

        for name in (
            "reconstruction_recall",
            "critical_context_recall",
            "provenance_coverage",
            "contradiction_rate",
        ):
            number = _bounded_float(getattr(self, name), name)
            if not 0.0 <= number <= 1.0:
                raise ContextPackError(f"{name} must be in [0,1]")
        if self.critical_context_recall != 1.0:
            raise ContextPackError("critical_context_recall must be exactly 1.0")

        if self.critical_decisions_retained != self.critical_decisions_total:
            raise ContextPackError("critical decision loss is not allowed")
        if self.critical_blockers_retained != self.critical_blockers_total:
            raise ContextPackError("critical blocker loss is not allowed")
        if self.critical_receipts_retained != self.critical_receipts_total:
            raise ContextPackError("critical receipt loss is not allowed")
        if any(getattr(self, name) != 0 for name in ("decision_loss", "blocker_loss", "receipt_loss")):
            raise ContextPackError("decision, blocker, and receipt loss must be zero")

        if not isinstance(self.type_recall, Mapping) or set(self.type_recall) != set(TYPE_RECALL_FIELDS):
            raise ContextPackError("type_recall must contain the five canonical knowledge categories")
        type_recall = {
            key: require_unit_interval(self.type_recall[key], f"type_recall.{key}")
            for key in TYPE_RECALL_FIELDS
        }
        object.__setattr__(self, "type_recall", MappingProxyType(type_recall))

        for name in ("omitted_refs", "uncertain_refs", "critical_omissions", "loss_report"):
            values = _require_text_sequence(getattr(self, name), name)
            if len(set(values)) != len(values):
                raise ContextPackError(f"{name} must not contain duplicates")
            object.__setattr__(self, name, values)
        if self.critical_omissions:
            raise ContextPackError("critical omissions are not representable in a dispatchable ContextPack")
        if self.omitted_item_count and not self.omitted_refs:
            raise ContextPackError("omitted items require explicit omitted_refs")
        if (
            self.omitted_item_count
            or self.uncertain_refs
            or self.task_loss
            or self.provenance_loss
            or self.reconstruction_recall < 1.0
        ) and not self.loss_report:
            raise ContextPackError("measured loss or uncertainty requires a non-empty loss_report")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "LossLedger":
        if not isinstance(value, Mapping) or set(value) != set(LOSS_LEDGER_FIELDS):
            raise ContextPackError("loss_ledger fields are not exact")
        try:
            return cls(
                source_item_count=value["source_item_count"],
                retained_item_count=value["retained_item_count"],
                omitted_item_count=value["omitted_item_count"],
                source_size_tokens=value["source_size_tokens"],
                retained_size_tokens=value["retained_size_tokens"],
                compression_ratio=value["compression_ratio"],
                reconstruction_recall=value["reconstruction_recall"],
                critical_context_recall=value["critical_context_recall"],
                provenance_coverage=value["provenance_coverage"],
                type_recall=value["type_recall"],
                task_loss=value["task_loss"],
                decision_loss=value["decision_loss"],
                blocker_loss=value["blocker_loss"],
                provenance_loss=value["provenance_loss"],
                receipt_loss=value["receipt_loss"],
                critical_decisions_total=value["critical_decisions_total"],
                critical_decisions_retained=value["critical_decisions_retained"],
                critical_blockers_total=value["critical_blockers_total"],
                critical_blockers_retained=value["critical_blockers_retained"],
                critical_receipts_total=value["critical_receipts_total"],
                critical_receipts_retained=value["critical_receipts_retained"],
                contradiction_rate=value["contradiction_rate"],
                omitted_refs=tuple(value["omitted_refs"]),
                uncertain_refs=tuple(value["uncertain_refs"]),
                critical_omissions=tuple(value["critical_omissions"]),
                loss_report=tuple(value["loss_report"]),
            )
        except ContextPackError:
            raise
        except (TypeError, ValueError, KeyError) as exc:
            raise ContextPackError(f"invalid loss_ledger value: {exc}") from exc

    @classmethod
    def from_measurements(
        cls,
        *,
        source_item_count: int,
        retained_item_count: int,
        source_size_tokens: int,
        retained_size_tokens: int,
        reconstruction_recall: float = 1.0,
        provenance_coverage: float = 1.0,
        type_recall: Mapping[str, float] | None = None,
        task_loss: int = 0,
        provenance_loss: int = 0,
        omitted_refs: tuple[str, ...] = (),
        uncertain_refs: tuple[str, ...] = (),
        loss_report: tuple[str, ...] = (),
        contradiction_rate: float = 0.0,
        critical_decisions_total: int = 0,
        critical_decisions_retained: int | None = None,
        critical_blockers_total: int = 0,
        critical_blockers_retained: int | None = None,
        critical_receipts_total: int = 0,
        critical_receipts_retained: int | None = None,
    ) -> "LossLedger":
        """Build a ledger while deriving the token compression ratio.

        The critical categories default to lossless only when their retained
        counts are omitted; callers can still pass a smaller retained count,
        which is rejected by the model rather than silently repaired.
        """

        return cls(
            source_item_count=source_item_count,
            retained_item_count=retained_item_count,
            omitted_item_count=source_item_count - retained_item_count,
            source_size_tokens=source_size_tokens,
            retained_size_tokens=retained_size_tokens,
            compression_ratio=(
                1.0 if source_size_tokens == 0 else retained_size_tokens / source_size_tokens
            ),
            reconstruction_recall=reconstruction_recall,
            critical_context_recall=1.0,
            provenance_coverage=provenance_coverage,
            type_recall=(
                {key: 1.0 for key in TYPE_RECALL_FIELDS} if type_recall is None else type_recall
            ),
            task_loss=task_loss,
            decision_loss=0,
            blocker_loss=0,
            provenance_loss=provenance_loss,
            receipt_loss=0,
            critical_decisions_total=critical_decisions_total,
            critical_decisions_retained=(
                critical_decisions_total
                if critical_decisions_retained is None
                else critical_decisions_retained
            ),
            critical_blockers_total=critical_blockers_total,
            critical_blockers_retained=(
                critical_blockers_total
                if critical_blockers_retained is None
                else critical_blockers_retained
            ),
            critical_receipts_total=critical_receipts_total,
            critical_receipts_retained=(
                critical_receipts_total
                if critical_receipts_retained is None
                else critical_receipts_retained
            ),
            contradiction_rate=contradiction_rate,
            omitted_refs=omitted_refs,
            uncertain_refs=uncertain_refs,
            critical_omissions=(),
            loss_report=loss_report,
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            "source_item_count": self.source_item_count,
            "retained_item_count": self.retained_item_count,
            "omitted_item_count": self.omitted_item_count,
            "source_size_tokens": self.source_size_tokens,
            "retained_size_tokens": self.retained_size_tokens,
            "compression_ratio": self.compression_ratio,
            "reconstruction_recall": self.reconstruction_recall,
            "critical_context_recall": self.critical_context_recall,
            "provenance_coverage": self.provenance_coverage,
            "type_recall": dict(self.type_recall),
            "task_loss": self.task_loss,
            "decision_loss": self.decision_loss,
            "blocker_loss": self.blocker_loss,
            "provenance_loss": self.provenance_loss,
            "receipt_loss": self.receipt_loss,
            "critical_decisions_total": self.critical_decisions_total,
            "critical_decisions_retained": self.critical_decisions_retained,
            "critical_blockers_total": self.critical_blockers_total,
            "critical_blockers_retained": self.critical_blockers_retained,
            "critical_receipts_total": self.critical_receipts_total,
            "critical_receipts_retained": self.critical_receipts_retained,
            "contradiction_rate": self.contradiction_rate,
            "omitted_refs": list(self.omitted_refs),
            "uncertain_refs": list(self.uncertain_refs),
            "critical_omissions": list(self.critical_omissions),
            "loss_report": list(self.loss_report),
        }

    @property
    def loss_ledger_hash(self) -> str:
        return canonical_hash(self.to_mapping())

    def __getitem__(self, key: str) -> Any:
        return self.to_mapping()[key]

    def __iter__(self) -> Iterator[str]:
        return iter(LOSS_LEDGER_FIELDS)

    def __len__(self) -> int:
        return len(LOSS_LEDGER_FIELDS)


@dataclass(frozen=True)
class ContextPack:
    """The complete, hash-bound Layer 7 ContextPack."""

    context_pack_id: str
    pack_version: int
    base_snapshot_id: str
    project_id: str
    goal_id: str
    run_id: str
    card_id: str
    plan_version: str
    goal_and_non_goals: Mapping[str, Any]
    allowed_actions: tuple[str, ...]
    input_snapshot_ref: Mapping[str, Any]
    active_decisions: tuple[Any, ...]
    active_blockers: tuple[Any, ...]
    accepted_decisions: tuple[Any, ...]
    open_tasks: tuple[Any, ...]
    hypotheses: tuple[Any, ...]
    relevant_claims_and_evidence: tuple[Any, ...]
    required_artifacts: tuple[Any, ...]
    prior_receipt: Any
    expected_postcondition: Any
    next_allowed_actions: tuple[str, ...]
    budget_remaining: Mapping[str, Any]
    recovery_point: Any
    retrieval_trace: tuple[Any, ...]
    unknowns: tuple[Any, ...]
    stop_conditions: tuple[str, ...]
    compression_version: str
    loss_ledger: LossLedger
    context_pack_hash: str

    SCHEMA: ClassVar[str] = CONTEXT_PACK_SCHEMA
    FIELDS: ClassVar[tuple[str, ...]] = CONTEXT_PACK_FIELDS

    def __post_init__(self) -> None:
        values = self._normalise_values({field: getattr(self, field) for field in CONTEXT_PACK_FIELDS[:-1]})
        for field, value in values.items():
            object.__setattr__(self, field, value)
        require_hash(self.context_pack_hash, "context_pack_hash")
        if self.context_pack_hash != canonical_hash(self.hash_payload()):
            raise ContextPackError("context_pack_hash does not match canonical pack content")

    @classmethod
    def _normalise_values(cls, values: Mapping[str, Any]) -> dict[str, Any]:
        expected = set(CONTEXT_PACK_FIELDS[:-1])
        if set(values) != expected:
            raise ContextPackError("ContextPack fields are not exact")
        normal: dict[str, Any] = {
            "context_pack_id": require_id(values["context_pack_id"], "context_pack_id"),
            "pack_version": _bounded_int(values["pack_version"], "pack_version", minimum=1),
            "base_snapshot_id": require_id(values["base_snapshot_id"], "base_snapshot_id"),
            "project_id": require_id(values["project_id"], "project_id"),
            "goal_id": require_id(values["goal_id"], "goal_id"),
            "run_id": require_id(values["run_id"], "run_id"),
            "card_id": require_id(values["card_id"], "card_id"),
            "plan_version": require_id(values["plan_version"], "plan_version"),
            "goal_and_non_goals": _normalise_goal_scope(values["goal_and_non_goals"]),
            "allowed_actions": _require_text_sequence(values["allowed_actions"], "allowed_actions"),
            "input_snapshot_ref": _normalise_snapshot_ref(
                values["input_snapshot_ref"], require_id(values["base_snapshot_id"], "base_snapshot_id")
            ),
            "active_decisions": _require_sequence(values["active_decisions"], "active_decisions"),
            "active_blockers": _require_sequence(values["active_blockers"], "active_blockers"),
            "accepted_decisions": _require_sequence(values["accepted_decisions"], "accepted_decisions"),
            "open_tasks": _require_sequence(values["open_tasks"], "open_tasks"),
            "hypotheses": _require_sequence(values["hypotheses"], "hypotheses"),
            "relevant_claims_and_evidence": _require_sequence(
                values["relevant_claims_and_evidence"], "relevant_claims_and_evidence"
            ),
            "required_artifacts": _require_sequence(values["required_artifacts"], "required_artifacts"),
            "prior_receipt": _normalise_prior_receipt(values["prior_receipt"]),
            "expected_postcondition": _freeze_json(values["expected_postcondition"], "expected_postcondition"),
            "next_allowed_actions": _require_text_sequence(
                values["next_allowed_actions"], "next_allowed_actions"
            ),
            "budget_remaining": _normalise_budget(values["budget_remaining"]),
            "recovery_point": (
                None
                if values["recovery_point"] is None
                else _freeze_json(values["recovery_point"], "recovery_point")
            ),
            "retrieval_trace": _require_sequence(values["retrieval_trace"], "retrieval_trace"),
            "unknowns": _require_sequence(values["unknowns"], "unknowns"),
            "stop_conditions": _require_text_sequence(values["stop_conditions"], "stop_conditions"),
            "compression_version": require_id(values["compression_version"], "compression_version"),
            "loss_ledger": (
                values["loss_ledger"]
                if isinstance(values["loss_ledger"], LossLedger)
                else LossLedger.from_mapping(values["loss_ledger"])
            ),
        }

        for index, item in enumerate(normal["active_decisions"]):
            _require_reference(item, f"active_decisions[{index}]")
        for index, item in enumerate(normal["active_blockers"]):
            _require_reference(item, f"active_blockers[{index}]")
        for index, item in enumerate(normal["accepted_decisions"]):
            _require_reference(item, f"accepted_decisions[{index}]")

        decision_keys = [
            _reference_key(item, "decision")
            for item in (*normal["active_decisions"], *normal["accepted_decisions"])
        ]
        if len(set(decision_keys)) != len(decision_keys):
            raise ContextPackError("active_decisions and accepted_decisions contain a duplicate reference")
        blocker_keys = [_reference_key(item, "active_blocker") for item in normal["active_blockers"]]
        if len(set(blocker_keys)) != len(blocker_keys):
            raise ContextPackError("active_blockers contain a duplicate reference")

        ledger: LossLedger = normal["loss_ledger"]
        if ledger.critical_decisions_total != len(decision_keys) or ledger.critical_decisions_retained != len(decision_keys):
            raise ContextPackError("loss_ledger decision counts do not match the retained critical decisions")
        if ledger.critical_blockers_total != len(blocker_keys) or ledger.critical_blockers_retained != len(blocker_keys):
            raise ContextPackError("loss_ledger blocker counts do not match the retained critical blockers")
        receipt_count = 0 if normal["prior_receipt"] is None else 1
        if ledger.critical_receipts_total != receipt_count or ledger.critical_receipts_retained != receipt_count:
            raise ContextPackError("loss_ledger receipt counts do not match the retained prior receipt")
        return normal

    @classmethod
    def create(cls, **values: Any) -> "ContextPack":
        """Create a pack and calculate its canonical hash.

        Callers must provide every section-21.1 field except the derived
        ``context_pack_hash``.  There are no defaults that could hide a
        missing decision, blocker, receipt, or stop condition.
        """

        if set(values) != set(CONTEXT_PACK_FIELDS[:-1]):
            raise ContextPackError("ContextPack.create requires every field except context_pack_hash")
        try:
            normal = cls._normalise_values(values)
        except ContextPackError:
            raise
        except (TypeError, ValueError, KeyError) as exc:
            raise ContextPackError(f"invalid ContextPack value: {exc}") from exc
        pack_hash = canonical_hash(cls._hash_payload_from_values(normal))
        return cls(**normal, context_pack_hash=pack_hash)

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ContextPack":
        """Load a wire mapping and reject missing, extra, or hash-drifted data."""

        if not isinstance(value, Mapping) or set(value) != set(CONTEXT_PACK_FIELDS):
            raise ContextPackError("ContextPack mapping fields are not exact")
        try:
            return cls(**{field: value[field] for field in CONTEXT_PACK_FIELDS})
        except ContextPackError:
            raise
        except (TypeError, ValueError, KeyError) as exc:
            raise ContextPackError(f"invalid ContextPack mapping: {exc}") from exc

    @staticmethod
    def _wire_value(value: Any) -> Any:
        if isinstance(value, LossLedger):
            return value.to_mapping()
        return _thaw_json(value)

    @classmethod
    def _hash_payload_from_values(cls, values: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "schema": CONTEXT_PACK_SCHEMA,
            **{
                field: cls._wire_value(values[field])
                for field in CONTEXT_PACK_FIELDS[:-1]
            },
        }

    def hash_payload(self) -> dict[str, Any]:
        return self._hash_payload_from_values(
            {field: getattr(self, field) for field in CONTEXT_PACK_FIELDS[:-1]}
        )

    def to_mapping(self) -> dict[str, Any]:
        return {
            **{
                field: self._wire_value(getattr(self, field))
                for field in CONTEXT_PACK_FIELDS[:-1]
            },
            "context_pack_hash": self.context_pack_hash,
        }

    def verify_hash(self) -> bool:
        return self.context_pack_hash == canonical_hash(self.hash_payload())

    @classmethod
    def verify_mapping_hash(cls, value: Mapping[str, Any]) -> bool:
        try:
            cls.from_mapping(value)
        except (ContextPackError, TypeError, ValueError, KeyError):
            return False
        return True

    def verify_bindings(
        self,
        *,
        pack_version: int | None = None,
        base_snapshot_id: str | None = None,
        project_id: str | None = None,
        goal_id: str | None = None,
        run_id: str | None = None,
        card_id: str | None = None,
        plan_version: str | None = None,
    ) -> bool:
        expected = {
            "pack_version": pack_version,
            "base_snapshot_id": base_snapshot_id,
            "project_id": project_id,
            "goal_id": goal_id,
            "run_id": run_id,
            "card_id": card_id,
            "plan_version": plan_version,
        }
        return all(value is None or getattr(self, field) == value for field, value in expected.items())

    @property
    def loss_ledger_hash(self) -> str:
        return self.loss_ledger.loss_ledger_hash

    @property
    def critical_references(self) -> dict[str, tuple[str, ...]]:
        return {
            "decisions": tuple(
                _reference_key(item, "decision")
                for item in (*self.active_decisions, *self.accepted_decisions)
            ),
            "blockers": tuple(_reference_key(item, "blocker") for item in self.active_blockers),
            "receipts": (() if self.prior_receipt is None else (self._receipt_reference(),)),
        }

    def _receipt_reference(self) -> str:
        if isinstance(self.prior_receipt, str):
            return self.prior_receipt
        return f"receipt_id:{self.prior_receipt['receipt_id']}"


def verify_hash(value: Mapping[str, Any]) -> bool:
    """Convenience function for callers that only have a serialized pack."""

    return ContextPack.verify_mapping_hash(value)
