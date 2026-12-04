"""Runtime P0 dispatch bridge.

This package is deliberately limited to the first real single-card boundary:
admit one card, claim it, spawn one sandboxed worker, verify its executor Ack,
and checkpoint ``RUNNING``.  Receipt/evidence validation and acceptance remain
outside this bridge.
"""

from .runtime import P0Dispatcher, P0DispatchError, ProvenanceDrift

__all__ = ["P0Dispatcher", "P0DispatchError", "ProvenanceDrift"]
