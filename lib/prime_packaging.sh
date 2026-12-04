#!/bin/sh

# Shared path boundary for the local bundle installer/materializer/launcher.
# Callers must set PROJECT_ROOT before sourcing this file.

prime_packaging_fail() {
  printf '%s\n' "$*" >&2
  return 111
}

prime_packaging_resolve_project_path() {
  packaging_path_ref=$1
  [ -n "${packaging_path_ref}" ] || {
    printf '\n'
    return 0
  }

  case "${packaging_path_ref}" in
    /*|..|../*|*/../*|*/..)
      prime_packaging_fail "project-relative path rejected: ${packaging_path_ref}"
      return 111
      ;;
  esac

  packaging_root_abs="$(realpath -e -- "${PROJECT_ROOT}")" || {
    prime_packaging_fail "project root is not resolvable: ${PROJECT_ROOT}"
    return 111
  }
  packaging_candidate="${packaging_root_abs}/${packaging_path_ref}"
  packaging_normalized="$(realpath -m -- "${packaging_candidate}")" || {
    prime_packaging_fail "project-relative path cannot be normalized: ${packaging_path_ref}"
    return 111
  }
  case "${packaging_normalized}" in
    "${packaging_root_abs}"|"${packaging_root_abs}"/*) ;;
    *)
      prime_packaging_fail "project-relative path escapes project root: ${packaging_path_ref}"
      return 111
      ;;
  esac

  # Existing components, including symlinks, must resolve inside the same
  # root.  The leaf may not exist yet, so walk to the nearest existing
  # component before resolving it.  This also catches a symlinked parent such
  # as runtime/install -> /outside before a later mkdir or redirection follows
  # it.  Broken symlinks are rejected rather than materialized.
  packaging_probe="${packaging_candidate}"
  while [ ! -e "${packaging_probe}" ] && [ ! -L "${packaging_probe}" ]; do
    packaging_parent="$(dirname -- "${packaging_probe}")"
    [ "${packaging_parent}" != "${packaging_probe}" ] || break
    packaging_probe="${packaging_parent}"
  done
  [ -e "${packaging_probe}" ] || [ -L "${packaging_probe}" ] || {
    prime_packaging_fail "project-relative path has no resolvable parent: ${packaging_path_ref}"
    return 111
  }
  packaging_resolved="$(realpath -e -- "${packaging_probe}")" || {
    prime_packaging_fail "project-relative path is not a valid regular path: ${packaging_path_ref}"
    return 111
  }
  case "${packaging_resolved}" in
    "${packaging_root_abs}"|"${packaging_root_abs}"/*) ;;
    *)
      prime_packaging_fail "project-relative path follows outside project root: ${packaging_path_ref}"
      return 111
      ;;
  esac
  printf '%s\n' "${packaging_normalized}"
}

prime_packaging_resolve_bundle() {
  packaging_bundle_ref=$1
  case "${packaging_bundle_ref}" in
    /*|..|../*|*/../*|*/..)
      prime_packaging_fail "bundle path rejected: ${packaging_bundle_ref}"
      return 111
      ;;
    *.env|*/*)
      prime_packaging_bundle_candidate="${packaging_bundle_ref}"
      ;;
    *)
      prime_packaging_bundle_candidate="packaging/bundles/${packaging_bundle_ref}.env"
      ;;
  esac
  prime_packaging_resolve_project_path "${prime_packaging_bundle_candidate}"
}

prime_packaging_require_regular_file() {
  packaging_file=$1
  [ -f "${packaging_file}" ] && [ ! -L "${packaging_file}" ] || {
    prime_packaging_fail "packaging source is not a regular non-symlink file: ${packaging_file}"
    return 111
  }
}
