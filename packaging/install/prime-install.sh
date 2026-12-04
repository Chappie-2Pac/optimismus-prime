#!/bin/sh
set -eu
umask 077

usage() {
  cat <<'EOF'
Usage:
  prime-install.sh
  prime-install.sh --show-bundles
  prime-install.sh --bundle packaging/bundles/<bundle>.env
  prime-install.sh --bundle-id <bundle-id>
EOF
}

if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
  usage
  exit 0
fi
if [ "$#" -gt 0 ] && [ "$1" != "--show-bundles" ] && [ "$1" != "--bundle" ] && [ "$1" != "--bundle-id" ]; then
  usage >&2
  exit 1
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
. "${PROJECT_ROOT}/lib/prime_env.sh"
RUNTIME_INSTALL_DIR="${PROJECT_ROOT}/runtime/install"
SELECTED_BUNDLE_ENV="${RUNTIME_INSTALL_DIR}/selected_bundle.env"
SELECTED_BUNDLE_MANIFEST="${RUNTIME_INSTALL_DIR}/selected_bundle_manifest.md"
BUNDLE_DIR="${PROJECT_ROOT}/packaging/bundles"
rollout_skeleton_dir=""
. "${PROJECT_ROOT}/lib/prime_packaging.sh"

require_bundle_dependencies() {
  bundle_id="$1"
  required_commands="awk realpath"
  case "${bundle_id}" in
    core-minimal)
      :
      ;;
    *)
      echo "unknown bundle id: ${bundle_id}" >&2
      return 111
      ;;
  esac
  for required_command in ${required_commands}; do
    command -v "${required_command}" >/dev/null 2>&1 || {
      echo "bundle ${bundle_id} requires missing command: ${required_command}" >&2
      return 111
    }
  done
}

resolve_project_path() {
  prime_packaging_resolve_project_path "$1"
}

show_bundle_catalog() {
  for bundle_file in "${BUNDLE_DIR}"/*.env; do
    [ -f "${bundle_file}" ] && [ ! -L "${bundle_file}" ] || continue
    (
      prime_env_load_bundle "${bundle_file}"
      printf 'bundle_id=%s\n' "${PRIME_BUNDLE_ID}"
      printf 'bundle_maturity=%s\n' "${PRIME_BUNDLE_MATURITY:-unknown}"
      printf 'bundle_product_lane=%s\n' "${PRIME_BUNDLE_PRODUCT_LANE:-unknown}"
      printf 'bundle_boundary_class=%s\n' "${PRIME_BUNDLE_BOUNDARY_CLASS:-unknown}"
      printf 'bundle_product_stage=%s\n' "${PRIME_BUNDLE_PRODUCT_STAGE:-unknown}"
      printf 'bundle_next_product_gate=%s\n' "${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-unknown}"
      printf 'bundle_platform_hint=%s\n' "${PRIME_BUNDLE_PLATFORM_HINT:-generic}"
      printf 'bundle_exec_policy=%s\n' "${PRIME_BUNDLE_EXEC_POLICY:-plan-only}"
      printf 'bundle_profile_chain=%s\n' "${PRIME_BUNDLE_PROFILE_CHAIN}"
      printf '\n'
    )
  done
}

resolve_bundle_path() {
  prime_packaging_resolve_bundle "$1"
}

load_bundle() {
  bundle_abs="$1"
  prime_packaging_require_regular_file "${bundle_abs}"

  prime_env_load_bundle "${bundle_abs}"

  : "${PRIME_BUNDLE_ID:?missing PRIME_BUNDLE_ID}"
  : "${PRIME_BUNDLE_BASE_PROFILE:?missing PRIME_BUNDLE_BASE_PROFILE}"
  : "${PRIME_BUNDLE_PROFILE_CHAIN:?missing PRIME_BUNDLE_PROFILE_CHAIN}"
}

append_bundle_ladder() {
  install_plan="$1"
  recommended_bundle_id="$2"
  recommended_bundle_reason="$3"

  {
    printf '\n## Bundle Ladder\n\n'
    printf '%s\n' "- public_core_bundle: \`core-minimal\`"
    printf '%s\n' "- recommended_bundle: \`${recommended_bundle_id}\`"
    printf '%s\n' "- recommended_bundle_reason: \`${recommended_bundle_reason}\`"
  } >> "${install_plan}"
}

append_selected_bundle() {
  install_plan="$1"

  {
    printf '\n## Selected Bundle\n\n'
    printf '%s\n' "- bundle_id: \`${PRIME_BUNDLE_ID}\`"
    printf '%s\n' "- bundle_maturity: \`${PRIME_BUNDLE_MATURITY:-unknown}\`"
    printf '%s\n' "- bundle_product_lane: \`${PRIME_BUNDLE_PRODUCT_LANE:-unknown}\`"
    printf '%s\n' "- bundle_boundary_class: \`${PRIME_BUNDLE_BOUNDARY_CLASS:-unknown}\`"
    printf '%s\n' "- bundle_product_stage: \`${PRIME_BUNDLE_PRODUCT_STAGE:-unknown}\`"
    printf '%s\n' "- bundle_next_product_gate: \`${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-unknown}\`"
    printf '%s\n' "- bundle_runtime_class: \`${PRIME_BUNDLE_RUNTIME_CLASS:-unknown}\`"
    printf '%s\n' "- bundle_wrapper_hint: \`${PRIME_BUNDLE_WRAPPER_HINT:-unknown}\`"
    printf '%s\n' "- bundle_core_profile: \`${PRIME_BUNDLE_CORE_PROFILE:-unset}\`"
    printf '%s\n' "- bundle_extended_profile: \`${PRIME_BUNDLE_EXTENDED_PROFILE:-none}\`"
    printf '%s\n' "- bundle_module_profiles: \`${PRIME_BUNDLE_MODULE_PROFILES:-none}\`"
    printf '%s\n' "- bundle_module_ids: \`${PRIME_BUNDLE_MODULE_IDS:-none}\`"
    printf '%s\n' "- bundle_layer_chain: \`${PRIME_BUNDLE_LAYER_CHAIN:-unknown}\`"
    printf '%s\n' "- bundle_profile_chain: \`${PRIME_BUNDLE_PROFILE_CHAIN}\`"
    printf '%s\n' "- bundle_exec_policy: \`${PRIME_BUNDLE_EXEC_POLICY:-plan-only}\`"
    printf '%s\n' "- bundle_entrypoint: \`${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-unset}\`"
    printf '%s\n' "- bundle_portability_boundary: \`${PRIME_BUNDLE_PORTABILITY_BOUNDARY:-unset}\`"
    printf '%s\n' "- bundle_product_doc: \`${PRIME_BUNDLE_PRODUCT_DOC:-unset}\`"
    printf '%s\n' "- bundle_wrapper_path: \`${PRIME_BUNDLE_WRAPPER_PATH:-unset}\`"
    printf '%s\n' "- bundle_product_wrapper_contract: \`${PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT:-unset}\`"
    printf '%s\n' "- bundle_release_path: \`${PRIME_BUNDLE_RELEASE_PATH:-unset}\`"
    printf '%s\n' "- bundle_rollout_skeleton_dir: \`${rollout_skeleton_dir:-unset}\`"
  } >> "${install_plan}"
}

write_selected_bundle_manifest() {
  manifest_path="$1"

  {
    printf '# Selected Bundle Manifest\n\n'
    printf '%s\n' "- bundle_id: \`${PRIME_BUNDLE_ID}\`"
    printf '%s\n' "- bundle_maturity: \`${PRIME_BUNDLE_MATURITY:-unknown}\`"
    printf '%s\n' "- bundle_product_lane: \`${PRIME_BUNDLE_PRODUCT_LANE:-unknown}\`"
    printf '%s\n' "- bundle_boundary_class: \`${PRIME_BUNDLE_BOUNDARY_CLASS:-unknown}\`"
    printf '%s\n' "- bundle_exec_policy: \`${PRIME_BUNDLE_EXEC_POLICY:-plan-only}\`"
    printf '%s\n' "- bundle_product_stage: \`${PRIME_BUNDLE_PRODUCT_STAGE:-unknown}\`"
    printf '%s\n' "- bundle_next_product_gate: \`${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-unknown}\`"
    printf '%s\n' "- bundle_platform_hint: \`${PRIME_BUNDLE_PLATFORM_HINT:-generic}\`"
    printf '%s\n' "- bundle_runtime_class: \`${PRIME_BUNDLE_RUNTIME_CLASS:-unknown}\`"
    printf '%s\n' "- bundle_portability_boundary: \`${PRIME_BUNDLE_PORTABILITY_BOUNDARY:-unset}\`"
    printf '%s\n' "- bundle_layer_chain: \`${PRIME_BUNDLE_LAYER_CHAIN:-unknown}\`"

    printf '\n## Resolved Paths\n\n'
    printf '%s\n' "- bundle_env: \`${bundle_abs}\`"
    printf '%s\n' "- install_wrapper: \`$(resolve_project_path "${PRIME_BUNDLE_INSTALL_WRAPPER:-}")\`"
    printf '%s\n' "- launch_wrapper: \`$(resolve_project_path "${PRIME_BUNDLE_LAUNCH_WRAPPER:-}")\`"
    printf '%s\n' "- entrypoint: \`$(resolve_project_path "${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-}")\`"
    printf '%s\n' "- product_doc: \`$(resolve_project_path "${PRIME_BUNDLE_PRODUCT_DOC:-}")\`"
    printf '%s\n' "- wrapper_path: \`$(resolve_project_path "${PRIME_BUNDLE_WRAPPER_PATH:-}")\`"
    printf '%s\n' "- product_wrapper_contract: \`$(resolve_project_path "${PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT:-}")\`"
    printf '%s\n' "- release_path: \`$(resolve_project_path "${PRIME_BUNDLE_RELEASE_PATH:-}")\`"
    printf '%s\n' "- rollout_skeleton_dir: \`${rollout_skeleton_dir:-unset}\`"

    printf '\n## Resolved Profile Chain\n\n'
    for profile_path in ${PRIME_BUNDLE_PROFILE_CHAIN}; do
      printf '%s\n' "- \`$(resolve_project_path "${profile_path}")\`"
    done

    printf '\n## Module Overlay Hints\n\n'
    printf '%s\n' "- module_ids: \`${PRIME_BUNDLE_MODULE_IDS:-none}\`"
    printf '%s\n' "- module_profiles: \`${PRIME_BUNDLE_MODULE_PROFILES:-none}\`"
    printf '%s\n' "- notes: \`${PRIME_BUNDLE_NOTES:-}\`"
  } > "${manifest_path}"
}

bundle_ref=""

while [ $# -gt 0 ]; do
  case "$1" in
    --show-bundles)
      [ "$#" -eq 1 ] || {
        usage >&2
        exit 1
      }
      show_bundle_catalog
      exit 0
      ;;
    --bundle|--bundle-id)
      [ -z "${bundle_ref}" ] || {
        usage >&2
        exit 1
      }
      [ $# -ge 2 ] || {
        usage >&2
        exit 1
      }
      bundle_ref="$2"
      shift 2
      ;;
    *)
      usage >&2
      exit 1
      ;;
  esac
done

install_output="$("${PROJECT_ROOT}/scripts/prime_first_run_install.sh")"
printf '%s\n' "${install_output}"

install_plan="$(printf '%s\n' "${install_output}" | awk -F= '/^install_plan=/{print $2}')"
[ -n "${install_plan}" ] || {
  echo "missing install_plan path from prime_first_run_install.sh" >&2
  exit 111
}

PLATFORM_ENV="${RUNTIME_INSTALL_DIR}/platform.env"
CAPABILITIES_ENV="${RUNTIME_INSTALL_DIR}/capabilities.env"

platform_family="$(prime_env_read "${PLATFORM_ENV}" platform_family)"
platform_variant="$(prime_env_read "${PLATFORM_ENV}" platform_variant)"
cpu_arch="$(prime_env_read "${PLATFORM_ENV}" cpu_arch)"
package_hint="$(prime_env_read "${PLATFORM_ENV}" package_hint)"
shell_runtime_candidate="$(prime_env_read "${PLATFORM_ENV}" shell_runtime_candidate)"
recommended_profile="$(prime_env_read "${CAPABILITIES_ENV}" recommended_profile)"
runtime_class="$(prime_env_read "${CAPABILITIES_ENV}" runtime_class)"
has_jq="$(prime_env_read "${CAPABILITIES_ENV}" has_jq)"
has_python3="$(prime_env_read "${CAPABILITIES_ENV}" has_python3)"
has_tmux="$(prime_env_read "${CAPABILITIES_ENV}" has_tmux)"
has_sqlite3="$(prime_env_read "${CAPABILITIES_ENV}" has_sqlite3)"
has_rg="$(prime_env_read "${CAPABILITIES_ENV}" has_rg)"

recommended_bundle_id="core-minimal"
recommended_bundle_reason="portable public core with external actions disabled"

append_bundle_ladder "${install_plan}" "${recommended_bundle_id}" "${recommended_bundle_reason}"

printf 'recommended_bundle_id=%s\n' "${recommended_bundle_id}"

if [ -z "${bundle_ref}" ]; then
  exit 0
fi

bundle_abs="$(resolve_bundle_path "${bundle_ref}")"
load_bundle "${bundle_abs}"
case "${PRIME_BUNDLE_ID}" in
  ''|*[!A-Za-z0-9._-]*)
    echo "bundle id is not a safe slug: ${PRIME_BUNDLE_ID}" >&2
    exit 111
    ;;
esac
require_bundle_dependencies "${PRIME_BUNDLE_ID}"

mkdir -p "${RUNTIME_INSTALL_DIR}"

rollout_output="$("${SCRIPT_DIR}/prime-materialize-rollout-skeleton.sh" "${bundle_ref}")"
rollout_skeleton_dir="$(printf '%s\n' "${rollout_output}" | awk -F= '/^rollout_skeleton_dir=/{print $2}')"
[ -n "${rollout_skeleton_dir}" ] || {
  echo "missing rollout_skeleton_dir from prime-materialize-rollout-skeleton.sh" >&2
  exit 115
}
for install_output in "${SELECTED_BUNDLE_ENV}" "${SELECTED_BUNDLE_MANIFEST}"; do
  if [ -L "${install_output}" ]; then
    echo "install output must not be a symlink: ${install_output}" >&2
    exit 111
  fi
  if [ -e "${install_output}" ] && [ ! -f "${install_output}" ]; then
    echo "install output is not a regular file: ${install_output}" >&2
    exit 111
  fi
done

{
  printf 'PRIME_SELECTED_BUNDLE=%s\n' "${PRIME_BUNDLE_ID}"
  printf 'PRIME_SELECTED_BUNDLE_PATH=%s\n' "${bundle_abs}"
  printf 'PRIME_SELECTED_BUNDLE_MATURITY=%s\n' "${PRIME_BUNDLE_MATURITY:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_PRODUCT_LANE=%s\n' "${PRIME_BUNDLE_PRODUCT_LANE:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_BOUNDARY_CLASS=%s\n' "${PRIME_BUNDLE_BOUNDARY_CLASS:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_PRODUCT_STAGE=%s\n' "${PRIME_BUNDLE_PRODUCT_STAGE:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_NEXT_PRODUCT_GATE=%s\n' "${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_RUNTIME_CLASS=%s\n' "${PRIME_BUNDLE_RUNTIME_CLASS:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_WRAPPER_HINT=%s\n' "${PRIME_BUNDLE_WRAPPER_HINT:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_PORTABILITY_BOUNDARY=%s\n' "${PRIME_BUNDLE_PORTABILITY_BOUNDARY:-unset}"
  printf 'PRIME_SELECTED_BUNDLE_CORE_PROFILE=%s\n' "${PRIME_BUNDLE_CORE_PROFILE:-unset}"
  printf 'PRIME_SELECTED_BUNDLE_EXTENDED_PROFILE=%s\n' "${PRIME_BUNDLE_EXTENDED_PROFILE:-}"
  printf 'PRIME_SELECTED_BUNDLE_MODULE_PROFILES=%s\n' "${PRIME_BUNDLE_MODULE_PROFILES:-}"
  printf 'PRIME_SELECTED_BUNDLE_MODULE_IDS=%s\n' "${PRIME_BUNDLE_MODULE_IDS:-}"
  printf 'PRIME_SELECTED_BUNDLE_LAYER_CHAIN=%s\n' "${PRIME_BUNDLE_LAYER_CHAIN:-unknown}"
  printf 'PRIME_SELECTED_BUNDLE_BASE_PROFILE=%s\n' "${PRIME_BUNDLE_BASE_PROFILE}"
  printf 'PRIME_SELECTED_BUNDLE_PROFILE_CHAIN=%s\n' "${PRIME_BUNDLE_PROFILE_CHAIN}"
  printf 'PRIME_SELECTED_BUNDLE_EXEC_POLICY=%s\n' "${PRIME_BUNDLE_EXEC_POLICY:-plan-only}"
  printf 'PRIME_SELECTED_BUNDLE_INSTALL_WRAPPER=%s\n' "${PRIME_BUNDLE_INSTALL_WRAPPER:-}"
  printf 'PRIME_SELECTED_BUNDLE_LAUNCH_WRAPPER=%s\n' "${PRIME_BUNDLE_LAUNCH_WRAPPER:-}"
  printf 'PRIME_SELECTED_BUNDLE_ENTRYPOINT=%s\n' "${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-}"
  printf 'PRIME_SELECTED_BUNDLE_PRODUCT_DOC=%s\n' "${PRIME_BUNDLE_PRODUCT_DOC:-}"
  printf 'PRIME_SELECTED_BUNDLE_WRAPPER_PATH=%s\n' "${PRIME_BUNDLE_WRAPPER_PATH:-}"
  printf 'PRIME_SELECTED_BUNDLE_PRODUCT_WRAPPER_CONTRACT=%s\n' "${PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT:-}"
  printf 'PRIME_SELECTED_BUNDLE_RELEASE_PATH=%s\n' "${PRIME_BUNDLE_RELEASE_PATH:-}"
  printf 'PRIME_SELECTED_BUNDLE_ROLLOUT_SKELETON_DIR=%s\n' "${rollout_skeleton_dir}"
} > "${SELECTED_BUNDLE_ENV}"
chmod 600 "${SELECTED_BUNDLE_ENV}"

append_selected_bundle "${install_plan}"
write_selected_bundle_manifest "${SELECTED_BUNDLE_MANIFEST}"
chmod 600 "${SELECTED_BUNDLE_MANIFEST}"

printf 'selected_bundle_env=%s\n' "${SELECTED_BUNDLE_ENV}"
printf 'selected_bundle_manifest=%s\n' "${SELECTED_BUNDLE_MANIFEST}"
printf 'rollout_skeleton_dir=%s\n' "${rollout_skeleton_dir}"
