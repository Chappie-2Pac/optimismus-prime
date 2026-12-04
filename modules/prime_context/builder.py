"""Pure builders for canonical Layer 7 ContextPacks."""

from __future__ import annotations

from collections.abc import Mapping
from copy import deepcopy
from typing import Any

from .models import ContextPack, ContextPackError


def build_context_pack(**fields: Any) -> ContextPack:
    """Build a hash-bound ContextPack from the complete section-21.1 shape.

    The function deliberately does not infer defaults.  In particular,
    ``loss_ledger`` must be supplied by the caller so that compression and
    uncertainty are measured at the projection boundary rather than guessed
    by the builder.
    """

    return ContextPack.create(**fields)


class ContextPackBuilder:
    """Small mutable staging object with an immutable ``build`` result.

    Staging is convenient for scanners that collect fields in several steps;
    validation still happens only through ``ContextPack.create`` and therefore
    remains fail-closed.  ``build`` copies the staging mapping before handing
    it to the model, so later staging changes cannot mutate a built pack.
    """

    def __init__(self, initial: Mapping[str, Any] | None = None, **fields: Any) -> None:
        if initial is not None and not isinstance(initial, Mapping):
            raise ContextPackError("ContextPackBuilder initial value must be a mapping")
        self._fields: dict[str, Any] = {}
        if initial is not None:
            self._fields.update(initial)
        self._fields.update(fields)

    def set(self, **fields: Any) -> "ContextPackBuilder":
        self._fields.update(fields)
        return self

    def build(self) -> ContextPack:
        return ContextPack.create(**deepcopy(self._fields))
