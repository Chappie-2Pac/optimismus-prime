#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "${script_dir}/.." && pwd)
test_root=$(mktemp -d)
trap 'rm -rf -- "$test_root"' EXIT

project_root="${test_root}/project"
mkdir -p "${project_root}/packaging/bundles" "${project_root}/profiles"
cp -- "${repo_root}/lib/prime_packaging.sh" "${test_root}/prime_packaging.sh"
cp -- "${repo_root}/lib/prime_env.sh" "${test_root}/prime_env.sh"
printf '%s\n' 'PRIME_BUNDLE_ID=fixture' > "${project_root}/packaging/bundles/fixture.env"
printf '%s\n' 'profile' > "${project_root}/profiles/core.env"

PROJECT_ROOT="${project_root}"
BUNDLE_DIR="${project_root}/packaging/bundles"
# shellcheck disable=SC1091
. "${test_root}/prime_packaging.sh"
# shellcheck disable=SC1091
. "${test_root}/prime_env.sh"

[ "$(prime_packaging_resolve_project_path profiles/core.env)" = "${project_root}/profiles/core.env" ]
[ "$(prime_packaging_resolve_bundle fixture)" = "${project_root}/packaging/bundles/fixture.env" ]

expect_rejected() {
  if prime_packaging_resolve_project_path "$1" >/dev/null 2>&1; then
    printf 'path unexpectedly accepted: %s\n' "$1" >&2
    exit 1
  fi
}

expect_rejected /etc/passwd
expect_rejected ../outside
expect_rejected profiles/../outside

ln -s /etc/passwd "${project_root}/packaging/bundles/escape.env"
if prime_packaging_resolve_bundle packaging/bundles/escape.env >/dev/null 2>&1; then
  printf '%s\n' 'symlink bundle unexpectedly accepted' >&2
  exit 1
fi

printf '%s\n' \
  'PRIME_BUNDLE_ID=fixture' \
  'PRIME_BUNDLE_BASE_PROFILE=profiles/core.env' \
  'PRIME_BUNDLE_PROFILE_CHAIN="profiles/core.env"' \
  'PRIME_BUNDLE_NOTES=$(touch pwned)' > "${project_root}/packaging/bundles/malicious.env"
if prime_env_load_bundle "${project_root}/packaging/bundles/malicious.env" >/dev/null 2>&1; then
  printf '%s\n' 'executable bundle content unexpectedly accepted' >&2
  exit 1
fi

printf '%s\n' 'ok - packaging paths stay inside the project and reject traversal/symlinks'
