#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  prime_show_profile.sh <profile.env> [overlay.env ...]
EOF
}

reset_prime_env() {
  local key
  while IFS='=' read -r key _; do
    case "${key}" in
      PRIME_ENABLE_*|PRIME_MODULE_*|PRIME_CODEX_*|PRIME_BROKER_*|PRIME_WINDOWS_*)
        unset "${key}"
        ;;
    esac
  done < <(env | LC_ALL=C sort)
}

[[ $# -ge 1 ]] || {
  usage >&2
  exit 1
}

for profile_path in "$@"; do
  [[ -f "${profile_path}" ]] || {
    echo "missing profile: ${profile_path}" >&2
    exit 111
  }
done

reset_prime_env

set -a
for profile_path in "$@"; do
  # shellcheck disable=SC1090
  . "${profile_path}"
done
set +a

printf 'profile_kind=%s\n' "${PRIME_PROFILE_KIND:-unknown}"
printf 'profile_name=%s\n' "${PRIME_PROFILE_NAME:-unnamed}"
printf 'profile_description=%s\n' "${PRIME_PROFILE_DESCRIPTION:-}"
printf 'profile_sources=%s\n' "$*"

env | LC_ALL=C sort | while IFS='=' read -r key value; do
  case "${key}" in
    PRIME_ENABLE_*)
      printf '%s=%s\n' "${key}" "${value}"
      ;;
    PRIME_MODULE_*)
      printf '%s=%s\n' "${key}" "${value}"
      ;;
    PRIME_CODEX_*)
      printf '%s=%s\n' "${key}" "${value}"
      ;;
    PRIME_BROKER_*)
      printf '%s=%s\n' "${key}" "${value}"
      ;;
    PRIME_WINDOWS_*)
      printf '%s=%s\n' "${key}" "${value}"
      ;;
  esac
done
