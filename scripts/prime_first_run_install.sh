#!/bin/sh
set -eu
umask 077

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
. "${PROJECT_ROOT}/lib/prime_env.sh"
. "${PROJECT_ROOT}/lib/prime_packaging.sh"
INSTALL_ROOT="$(prime_packaging_resolve_project_path "runtime/install")"
PLATFORM_ENV="${INSTALL_ROOT}/platform.env"
CAPABILITIES_ENV="${INSTALL_ROOT}/capabilities.env"
INSTALL_PLAN="${INSTALL_ROOT}/install_plan.md"
PROFILE_ENV="${INSTALL_ROOT}/selected_profile.env"

usage() {
  cat <<'EOF'
Usage:
  prime_first_run_install.sh
  prime_first_run_install.sh --help

The command detects local capabilities and writes a non-executable install
plan. It does not install packages or enable external actions.
EOF
}

if [ "$#" -gt 0 ]; then
  if [ "$#" -eq 1 ] && { [ "$1" = "--help" ] || [ "$1" = "-h" ]; }; then
    usage
    exit 0
  fi
  usage >&2
  exit 1
fi

if [ -L "${INSTALL_ROOT}" ]; then
  echo "install root must not be a symlink: ${INSTALL_ROOT}" >&2
  exit 111
fi
for install_output in "${PLATFORM_ENV}" "${CAPABILITIES_ENV}" "${INSTALL_PLAN}" "${PROFILE_ENV}"; do
  if [ -L "${install_output}" ]; then
    echo "install output must not be a symlink: ${install_output}" >&2
    exit 111
  fi
done
mkdir -p "${INSTALL_ROOT}"
chmod 700 "${INSTALL_ROOT}"
"${SCRIPT_DIR}/prime_detect_platform.sh" > "${PLATFORM_ENV}"
"${SCRIPT_DIR}/prime_detect_runtime_capabilities.sh" > "${CAPABILITIES_ENV}"
chmod 600 "${PLATFORM_ENV}" "${CAPABILITIES_ENV}"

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

selected_profile="${recommended_profile}"
recommended_wrapper="${package_hint}"

cat > "${PROFILE_ENV}" <<EOF
PRIME_SELECTED_PROFILE=${selected_profile}
PRIME_SELECTED_WRAPPER=${recommended_wrapper}
PRIME_PLATFORM_FAMILY=${platform_family}
PRIME_PLATFORM_VARIANT=${platform_variant}
PRIME_RUNTIME_CLASS=${runtime_class}
EOF
chmod 600 "${PROFILE_ENV}"

cat > "${INSTALL_PLAN}" <<EOF
# First Run Install Plan

platform_family: \`${platform_family}\`
platform_variant: \`${platform_variant}\`
cpu_arch: \`${cpu_arch}\`
recommended_wrapper: \`${recommended_wrapper}\`
selected_profile: \`${selected_profile}\`
shell_runtime_candidate: \`${shell_runtime_candidate}\`
runtime_class: \`${runtime_class}\`
has_jq: \`${has_jq}\`
has_python3: \`${has_python3}\`
has_tmux: \`${has_tmux}\`
has_sqlite3: \`${has_sqlite3}\`
has_rg: \`${has_rg}\`

## Install Flow

1. Basiskern fuer die erkannte Plattform vorbereiten.
2. Vorhandene Runtime-Faehigkeiten auf dem Zielsystem erkennen.
3. Kleinstes sinnvolles Profil als Startpunkt setzen.
4. Passende kleine Shell-Runtime fuer den Kern beruecksichtigen.
5. Erweiterungen standardmaessig deaktiviert lassen.
6. Weitere Integrationen nur als bewusst konfigurierte Projektänderung hinzufügen.
EOF
chmod 600 "${INSTALL_PLAN}"

printf 'platform_env=%s\n' "${PLATFORM_ENV}"
printf 'capabilities_env=%s\n' "${CAPABILITIES_ENV}"
printf 'profile_env=%s\n' "${PROFILE_ENV}"
printf 'install_plan=%s\n' "${INSTALL_PLAN}"
