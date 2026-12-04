#!/bin/sh
set -eu

usage() {
  cat <<'EOF'
Usage:
  prime-launch.sh <bundle.env|bundle-id> [show|show-profile|exec] [extra args ...]
EOF
}

if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
  usage
  exit 0
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/../.." && pwd)"
BUNDLE_DIR="${PROJECT_ROOT}/packaging/bundles"
. "${PROJECT_ROOT}/lib/prime_env.sh"
. "${PROJECT_ROOT}/lib/prime_packaging.sh"

resolve_project_path() {
  prime_packaging_resolve_project_path "$1"
}

resolve_bundle_path() {
  prime_packaging_resolve_bundle "$1"
}

resolved_profile_chain() {
  resolved_chain=""
  for profile_path in ${PRIME_BUNDLE_PROFILE_CHAIN}; do
    resolved_path="$(resolve_project_path "${profile_path}")"
    if [ -n "${resolved_chain}" ]; then
      resolved_chain="${resolved_chain} "
    fi
    resolved_chain="${resolved_chain}${resolved_path}"
  done
  printf '%s\n' "${resolved_chain}"
}

show_bundle() {
  printf 'bundle_id=%s\n' "${PRIME_BUNDLE_ID}"
  printf 'bundle_description=%s\n' "${PRIME_BUNDLE_DESCRIPTION:-}"
  printf 'bundle_maturity=%s\n' "${PRIME_BUNDLE_MATURITY:-unknown}"
  printf 'bundle_product_lane=%s\n' "${PRIME_BUNDLE_PRODUCT_LANE:-unknown}"
  printf 'bundle_target_class=%s\n' "${PRIME_BUNDLE_TARGET_CLASS:-unknown}"
  printf 'bundle_boundary_class=%s\n' "${PRIME_BUNDLE_BOUNDARY_CLASS:-unknown}"
  printf 'bundle_product_stage=%s\n' "${PRIME_BUNDLE_PRODUCT_STAGE:-unknown}"
  printf 'bundle_next_product_gate=%s\n' "${PRIME_BUNDLE_NEXT_PRODUCT_GATE:-unknown}"
  printf 'bundle_platform_hint=%s\n' "${PRIME_BUNDLE_PLATFORM_HINT:-generic}"
  printf 'bundle_runtime_class=%s\n' "${PRIME_BUNDLE_RUNTIME_CLASS:-unknown}"
  printf 'bundle_wrapper_hint=%s\n' "${PRIME_BUNDLE_WRAPPER_HINT:-unknown}"
  printf 'bundle_exec_policy=%s\n' "${PRIME_BUNDLE_EXEC_POLICY:-plan-only}"
  printf 'bundle_core_profile=%s\n' "${PRIME_BUNDLE_CORE_PROFILE:-unset}"
  printf 'bundle_extended_profile=%s\n' "${PRIME_BUNDLE_EXTENDED_PROFILE:-}"
  printf 'bundle_module_profiles=%s\n' "${PRIME_BUNDLE_MODULE_PROFILES:-}"
  printf 'bundle_module_ids=%s\n' "${PRIME_BUNDLE_MODULE_IDS:-}"
  printf 'bundle_layer_chain=%s\n' "${PRIME_BUNDLE_LAYER_CHAIN:-unknown}"
  printf 'bundle_base_profile=%s\n' "${PRIME_BUNDLE_BASE_PROFILE}"
  printf 'bundle_profile_chain=%s\n' "${PRIME_BUNDLE_PROFILE_CHAIN}"
  printf 'bundle_profile_chain_resolved=%s\n' "$(resolved_profile_chain)"
  printf 'bundle_entrypoint=%s\n' "${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-unset}"
  printf 'bundle_entrypoint_resolved=%s\n' "$(resolve_project_path "${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-}")"
  printf 'bundle_portability_boundary=%s\n' "${PRIME_BUNDLE_PORTABILITY_BOUNDARY:-unset}"
  printf 'bundle_product_doc=%s\n' "${PRIME_BUNDLE_PRODUCT_DOC:-unset}"
  printf 'bundle_product_doc_resolved=%s\n' "$(resolve_project_path "${PRIME_BUNDLE_PRODUCT_DOC:-}")"
  printf 'bundle_wrapper_path=%s\n' "${PRIME_BUNDLE_WRAPPER_PATH:-unset}"
  printf 'bundle_wrapper_path_resolved=%s\n' "$(resolve_project_path "${PRIME_BUNDLE_WRAPPER_PATH:-}")"
  printf 'bundle_product_wrapper_contract=%s\n' "${PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT:-}"
  printf 'bundle_product_wrapper_contract_resolved=%s\n' "$(resolve_project_path "${PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT:-}")"
  printf 'bundle_release_path=%s\n' "${PRIME_BUNDLE_RELEASE_PATH:-unset}"
  printf 'bundle_release_path_resolved=%s\n' "$(resolve_project_path "${PRIME_BUNDLE_RELEASE_PATH:-}")"
  printf 'bundle_notes=%s\n' "${PRIME_BUNDLE_NOTES:-}"
}

[ $# -ge 1 ] || {
  usage >&2
  exit 1
}

bundle_ref="$1"
shift

action="show"
if [ $# -gt 0 ]; then
  action="$1"
  shift
fi

bundle_abs="$(resolve_bundle_path "${bundle_ref}")"

prime_packaging_require_regular_file "${bundle_abs}"

prime_env_load_bundle "${bundle_abs}"

: "${PRIME_BUNDLE_ID:?missing PRIME_BUNDLE_ID}"
: "${PRIME_BUNDLE_BASE_PROFILE:?missing PRIME_BUNDLE_BASE_PROFILE}"
: "${PRIME_BUNDLE_PROFILE_CHAIN:?missing PRIME_BUNDLE_PROFILE_CHAIN}"

case "${action}" in
  show)
    [ "$#" -eq 0 ] || {
      usage >&2
      exit 1
    }
    show_bundle
    ;;
  show-profile)
    [ "$#" -eq 0 ] || {
      usage >&2
      exit 1
    }
    set --
    for profile_path in ${PRIME_BUNDLE_PROFILE_CHAIN}; do
      set -- "$@" "$(resolve_project_path "${profile_path}")"
    done
    exec "${PROJECT_ROOT}/scripts/prime_show_profile.sh" "$@"
    ;;
  exec)
    [ "${PRIME_BUNDLE_EXEC_POLICY:-plan-only}" = "exec-ready" ] || {
      echo "bundle ${PRIME_BUNDLE_ID} is not exec-ready" >&2
      exit 112
    }
    entrypoint_script="${PRIME_BUNDLE_ENTRYPOINT_SCRIPT:-}"
    [ -n "${entrypoint_script}" ] || {
      echo "bundle ${PRIME_BUNDLE_ID} has no entrypoint" >&2
      exit 113
    }
    entrypoint_abs="$(resolve_project_path "${entrypoint_script}")"
    prime_packaging_require_regular_file "${entrypoint_abs}"
    [ -x "${entrypoint_abs}" ] || {
      echo "entrypoint is not executable: ${entrypoint_abs}" >&2
      exit 114
    }
    export PRIME_BUNDLE_ID PRIME_BUNDLE_BASE_PROFILE PRIME_BUNDLE_PROFILE_CHAIN
    export PRIME_BUNDLE_MATURITY PRIME_BUNDLE_PRODUCT_LANE PRIME_BUNDLE_BOUNDARY_CLASS
    export PRIME_BUNDLE_RUNTIME_CLASS PRIME_BUNDLE_WRAPPER_HINT PRIME_BUNDLE_PORTABILITY_BOUNDARY
    export PRIME_BUNDLE_CORE_PROFILE PRIME_BUNDLE_EXTENDED_PROFILE PRIME_BUNDLE_MODULE_PROFILES PRIME_BUNDLE_MODULE_IDS
    export PRIME_BUNDLE_PRODUCT_STAGE PRIME_BUNDLE_NEXT_PRODUCT_GATE PRIME_BUNDLE_PRODUCT_DOC
    export PRIME_BUNDLE_WRAPPER_PATH PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT PRIME_BUNDLE_RELEASE_PATH
    entrypoint_args="${PRIME_BUNDLE_ENTRYPOINT_ARGS:-}"
    if [ -n "${entrypoint_args}" ]; then
      echo "free-form PRIME_BUNDLE_ENTRYPOINT_ARGS is disabled; pass arguments to exec explicitly" >&2
      exit 115
    fi
    exec "${entrypoint_abs}" "$@"
    ;;
  *)
    usage >&2
    exit 1
    ;;
esac
