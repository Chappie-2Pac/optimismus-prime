#!/bin/sh
set -eu
umask 077

usage() {
  cat <<'EOF'
Usage:
  prime-materialize-rollout-skeleton.sh <bundle.env|bundle-id>
EOF
}

if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
  usage
  exit 0
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUNDLE_DIR="${PROJECT_ROOT}/packaging/bundles"
ROLLOUT_ROOT="${PROJECT_ROOT}/runtime/install/rollout-skeletons"
. "${PROJECT_ROOT}/lib/prime_env.sh"
. "${PROJECT_ROOT}/lib/prime_packaging.sh"

resolve_project_path() {
  prime_packaging_resolve_project_path "$1"
}

resolve_bundle_path() {
  prime_packaging_resolve_bundle "$1"
}

[ $# -eq 1 ] || {
  usage >&2
  exit 1
}

bundle_abs="$(resolve_bundle_path "$1")"
prime_packaging_require_regular_file "${bundle_abs}"

prime_env_load_bundle "${bundle_abs}"

: "${PRIME_BUNDLE_ID:?missing PRIME_BUNDLE_ID}"
: "${PRIME_BUNDLE_BASE_PROFILE:?missing PRIME_BUNDLE_BASE_PROFILE}"
: "${PRIME_BUNDLE_PROFILE_CHAIN:?missing PRIME_BUNDLE_PROFILE_CHAIN}"

case "${PRIME_BUNDLE_ID}" in
  ''|*[!A-Za-z0-9._-]*)
    echo "bundle id is not a safe slug: ${PRIME_BUNDLE_ID}" >&2
    exit 111
    ;;
esac

skeleton_dir="$(resolve_project_path "runtime/install/rollout-skeletons/${PRIME_BUNDLE_ID}")"
mkdir -p "${skeleton_dir}"
[ -d "${skeleton_dir}" ] && [ ! -L "${skeleton_dir}" ] || {
  echo "rollout skeleton directory must not be a symlink: ${skeleton_dir}" >&2
  exit 111
}
chmod 700 "${skeleton_dir}"
prime_packaging_require_regular_file "${bundle_abs}"
for materialized_output in \
  "${skeleton_dir}/bundle.env" \
  "${skeleton_dir}/show-bundle.sh" \
  "${skeleton_dir}/show-profile.sh" \
  "${skeleton_dir}/launch.sh" \
  "${skeleton_dir}/README.md"; do
  if [ -L "${materialized_output}" ]; then
    echo "rollout output must not be a symlink: ${materialized_output}" >&2
    exit 111
  fi
  if [ -e "${materialized_output}" ] && [ ! -f "${materialized_output}" ]; then
    echo "rollout output is not a regular file: ${materialized_output}" >&2
    exit 111
  fi
done
cp "${bundle_abs}" "${skeleton_dir}/bundle.env"
chmod 600 "${skeleton_dir}/bundle.env"

cat > "${skeleton_dir}/show-bundle.sh" <<EOF
#!/bin/sh
set -eu
SCRIPT_DIR="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
PROJECT_ROOT="\$(CDPATH= cd -- "\${SCRIPT_DIR}/../../../.." && pwd)"
exec "\${PROJECT_ROOT}/packaging/launchers/prime-launch.sh" "${PRIME_BUNDLE_ID}" show "\$@"
EOF

cat > "${skeleton_dir}/show-profile.sh" <<EOF
#!/bin/sh
set -eu
SCRIPT_DIR="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
PROJECT_ROOT="\$(CDPATH= cd -- "\${SCRIPT_DIR}/../../../.." && pwd)"
exec "\${PROJECT_ROOT}/packaging/launchers/prime-launch.sh" "${PRIME_BUNDLE_ID}" show-profile "\$@"
EOF

cat > "${skeleton_dir}/launch.sh" <<EOF
#!/bin/sh
set -eu
SCRIPT_DIR="\$(CDPATH= cd -- "\$(dirname -- "\$0")" && pwd)"
PROJECT_ROOT="\$(CDPATH= cd -- "\${SCRIPT_DIR}/../../../.." && pwd)"
exec "\${PROJECT_ROOT}/packaging/launchers/prime-launch.sh" "${PRIME_BUNDLE_ID}" exec "\$@"
EOF

chmod +x "${skeleton_dir}/show-bundle.sh" \
  "${skeleton_dir}/show-profile.sh" \
  "${skeleton_dir}/launch.sh"
chmod 700 "${skeleton_dir}/show-bundle.sh" \
  "${skeleton_dir}/show-profile.sh" \
  "${skeleton_dir}/launch.sh"

{
  printf '# Rollout Skeleton\n\n'
  printf '%s\n' "- bundle_id: \`${PRIME_BUNDLE_ID}\`"
  printf '%s\n' "- bundle_maturity: \`${PRIME_BUNDLE_MATURITY:-unknown}\`"
  printf '%s\n' "- bundle_exec_policy: \`${PRIME_BUNDLE_EXEC_POLICY:-plan-only}\`"
  printf '%s\n' "- bundle_layer_chain: \`${PRIME_BUNDLE_LAYER_CHAIN:-unknown}\`"
  printf '%s\n' "- bundle_product_lane: \`${PRIME_BUNDLE_PRODUCT_LANE:-unknown}\`"
  printf '%s\n' "- bundle_product_stage: \`${PRIME_BUNDLE_PRODUCT_STAGE:-none}\`"
  printf '%s\n' "- bundle_next_product_gate: \`${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-none}\`"
  printf '%s\n' "- boundary: \`${PRIME_BUNDLE_PORTABILITY_BOUNDARY:-unset}\`"

  printf '\n## Launch Helpers\n\n'
  printf '%s\n' "- inspect bundle: \`./show-bundle.sh\`"
  printf '%s\n' "- inspect profile chain: \`./show-profile.sh\`"
  printf '%s\n' "- delegated launch entry: \`./launch.sh\`"
  printf '%s\n' "- note: \`launch.sh\` still fails closed until the bundle itself becomes \`exec-ready\`"

  printf '\n## Resolved Paths\n\n'
  printf '%s\n' "- source_bundle_env: \`${bundle_abs}\`"
  printf '%s\n' "- install_wrapper: \`$(resolve_project_path "${PRIME_BUNDLE_INSTALL_WRAPPER:-}")\`"
  printf '%s\n' "- launch_wrapper: \`$(resolve_project_path "${PRIME_BUNDLE_LAUNCH_WRAPPER:-}")\`"
  printf '%s\n' "- entrypoint: \`$(resolve_project_path "${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-}")\`"
  printf '%s\n' "- product_doc: \`$(resolve_project_path "${PRIME_BUNDLE_PRODUCT_DOC:-}")\`"
  printf '%s\n' "- wrapper_path: \`$(resolve_project_path "${PRIME_BUNDLE_WRAPPER_PATH:-}")\`"
  printf '%s\n' "- release_path: \`$(resolve_project_path "${PRIME_BUNDLE_RELEASE_PATH:-}")\`"

  printf '\n## Resolved Profile Chain\n\n'
  for profile_path in ${PRIME_BUNDLE_PROFILE_CHAIN}; do
    printf '%s\n' "- \`$(resolve_project_path "${profile_path}")\`"
  done

  printf '\n## Module Overlay Hints\n\n'
  printf '%s\n' "- module_ids: \`${PRIME_BUNDLE_MODULE_IDS:-none}\`"
  printf '%s\n' "- module_profiles: \`${PRIME_BUNDLE_MODULE_PROFILES:-none}\`"
  printf '%s\n' "- notes: \`${PRIME_BUNDLE_NOTES:-}\`"
} > "${skeleton_dir}/README.md"
chmod 600 "${skeleton_dir}/README.md"

printf 'rollout_skeleton_dir=%s\n' "${skeleton_dir}"
