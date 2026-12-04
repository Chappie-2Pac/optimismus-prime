# Launch wrapper

The launcher resolves the public bundle and profile from project-relative
paths. `show` and `show-profile` are read-only inspection actions. `exec`
requires an explicitly `exec-ready` bundle; the public core bundle is
`plan-only`, so it stops safely.

```bash
packaging/launchers/prime-launch.sh core-minimal show
packaging/launchers/prime-launch.sh core-minimal show-profile
```
