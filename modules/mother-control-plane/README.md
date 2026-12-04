# SQLite control-plane contracts

This package provides a deterministic SQLite state-machine fixture for
projects, runs, cards, attempts, dispatches and evidence. It is intentionally
fail-closed: stale owners, invalid transitions, incomplete markers and
unverified evidence are rejected or routed to recovery.

The implementation is exercised by the public test suite with temporary
databases and injected faults. It does not connect to a model server, network,
credential store or external project.
