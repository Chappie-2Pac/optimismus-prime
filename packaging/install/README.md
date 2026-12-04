# Install wrapper

The installer performs local capability detection and writes a small,
non-executable plan under `runtime/install/`. With `--bundle-id core-minimal`
it also creates a reviewable rollout skeleton.

```bash
./packaging/install/prime-install.sh --show-bundles
./packaging/install/prime-install.sh --bundle-id core-minimal
```

It does not install packages or perform network, privileged, publishing or
deletion actions.
