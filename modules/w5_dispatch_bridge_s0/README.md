# Dispatch bridge contracts

This package contains deterministic, fail-closed evidence contracts for a
bounded dispatch boundary. It validates source identity, state transitions,
leases, replay evidence, receipts and recovery decisions without granting
unreviewed execution authority.

The package is intentionally an implementation and verification surface. It
does not publish runtime data, credentials, operator work queues or external
integration configuration.

Run the focused checks from the repository root with:

```bash
python3 -m pytest -q tests/test_w5_s0_dispatch_bridge.py tests/test_w5_s23_prime_queue_writer.py
```
