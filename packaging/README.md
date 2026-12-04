# Packaging

The public packaging surface contains a small, portable core bundle. It
detects local capabilities, writes a reviewable install plan, and materializes
read-only launch helpers inside `runtime/install/`.

Packaging does not install software, enable network access, create credentials,
or introduce a second runtime state store. The default bundle is deliberately
`plan-only` and fails closed before an external action.
