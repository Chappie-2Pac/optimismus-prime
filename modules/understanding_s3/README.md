# Context bundle verification

The S3 verifier binds an ordered event stream to an approved scope and source
manifest catalog. It performs read-only checks, preserves the original event
chain, and reports missing or inconsistent evidence instead of repairing it.

```bash
python3 -m pytest -q tests/test_w3_s3_context_bundle.py
```
