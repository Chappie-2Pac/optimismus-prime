#!/bin/sh

# Read generated KEY=VALUE files as data.  Never source capability detection
# output: a changed environment file must not become executable shell code.

prime_env_read() {
  prime_env_file=$1
  prime_env_key=$2
  [ -f "${prime_env_file}" ] && [ ! -L "${prime_env_file}" ] || {
    printf 'generated environment file is not a regular file: %s\n' "${prime_env_file}" >&2
    return 111
  }
  prime_env_value="$(awk -F= -v wanted="${prime_env_key}" '
    $1 == wanted {
      count += 1
      value = substr($0, length($1) + 2)
    }
    END {
      if (count != 1) exit 2
      print value
    }
  ' "${prime_env_file}")" || {
    printf 'generated environment key is missing or duplicated: %s\n' "${prime_env_key}" >&2
    return 111
  }
  case "${prime_env_value}" in
    \"*)
      case "${prime_env_value}" in
        *\") prime_env_value=${prime_env_value#\"}; prime_env_value=${prime_env_value%\"} ;;
        *) printf 'generated environment quote is malformed: %s\n' "${prime_env_key}" >&2; return 111 ;;
      esac
      ;;
  esac
  case "${prime_env_value}" in
    *[!A-Za-z0-9_./:+,=\;\(\)\<\>\?\ -]*)
      printf 'generated environment value contains unsafe characters: %s\n' "${prime_env_key}" >&2
      return 111
      ;;
  esac
  printf '%s\n' "${prime_env_value}"
}

prime_env_validate_bundle() {
  prime_env_bundle_file=$1
  [ -f "${prime_env_bundle_file}" ] && [ ! -L "${prime_env_bundle_file}" ] || {
    printf 'bundle is not a regular file: %s\n' "${prime_env_bundle_file}" >&2
    return 111
  }
  awk -F= '
    /^[[:space:]]*$/ { next }
    {
      key = $1
      value = substr($0, length(key) + 2)
      if (key !~ /^PRIME_BUNDLE_[A-Z0-9_]+$/) exit 2
      if (seen[key]++) exit 3
      if (value ~ /^".*"$/) {
        inner = substr(value, 2, length(value) - 2)
        if (inner ~ /["`$\\]/ || inner !~ /^[-A-Za-z0-9_\.\/:+,=;()<>? ]*$/) exit 4
      } else if (value !~ /^[-A-Za-z0-9_\.\/:+,=;()<>?]*$/) exit 5
    }
    END { if (NR == 0) exit 6 }
  ' "${prime_env_bundle_file}" || {
    printf 'bundle contains invalid or executable content: %s\n' "${prime_env_bundle_file}" >&2
    return 111
  }
}

prime_env_read_optional() {
  prime_env_optional_file=$1
  prime_env_optional_key=$2
  if awk -F= -v wanted="${prime_env_optional_key}" '$1 == wanted { found += 1 } END { exit(found == 1 ? 0 : 1) }' "${prime_env_optional_file}"; then
    prime_env_read "${prime_env_optional_file}" "${prime_env_optional_key}"
  else
    printf '\n'
  fi
}

prime_env_load_bundle() {
  prime_env_bundle_file=$1
  prime_env_validate_bundle "${prime_env_bundle_file}"
  PRIME_BUNDLE_ID="$(prime_env_read "${prime_env_bundle_file}" PRIME_BUNDLE_ID)"
  PRIME_BUNDLE_DESCRIPTION="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_DESCRIPTION)"
  PRIME_BUNDLE_MATURITY="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_MATURITY)"
  PRIME_BUNDLE_PRODUCT_LANE="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PRODUCT_LANE)"
  PRIME_BUNDLE_TARGET_CLASS="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_TARGET_CLASS)"
  PRIME_BUNDLE_BOUNDARY_CLASS="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_BOUNDARY_CLASS)"
  PRIME_BUNDLE_PRODUCT_STAGE="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PRODUCT_STAGE)"
  PRIME_BUNDLE_NEXT_PRODUCT_GATE="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_NEXT_PRODUCT_GATE)"
  PRIME_BUNDLE_PLATFORM_HINT="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PLATFORM_HINT)"
  PRIME_BUNDLE_RUNTIME_CLASS="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_RUNTIME_CLASS)"
  PRIME_BUNDLE_WRAPPER_HINT="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_WRAPPER_HINT)"
  PRIME_BUNDLE_PORTABILITY_BOUNDARY="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PORTABILITY_BOUNDARY)"
  PRIME_BUNDLE_EXEC_POLICY="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_EXEC_POLICY)"
  PRIME_BUNDLE_INSTALL_WRAPPER="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_INSTALL_WRAPPER)"
  PRIME_BUNDLE_LAUNCH_WRAPPER="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_LAUNCH_WRAPPER)"
  PRIME_BUNDLE_ENTRYPOINT_SCRIPT="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_ENTRYPOINT_SCRIPT)"
  PRIME_BUNDLE_PRODUCT_DOC="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PRODUCT_DOC)"
  PRIME_BUNDLE_CORE_PROFILE="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_CORE_PROFILE)"
  PRIME_BUNDLE_EXTENDED_PROFILE="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_EXTENDED_PROFILE)"
  PRIME_BUNDLE_MODULE_PROFILES="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_MODULE_PROFILES)"
  PRIME_BUNDLE_BASE_PROFILE="$(prime_env_read "${prime_env_bundle_file}" PRIME_BUNDLE_BASE_PROFILE)"
  PRIME_BUNDLE_PROFILE_CHAIN="$(prime_env_read "${prime_env_bundle_file}" PRIME_BUNDLE_PROFILE_CHAIN)"
  PRIME_BUNDLE_MODULE_IDS="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_MODULE_IDS)"
  PRIME_BUNDLE_LAYER_CHAIN="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_LAYER_CHAIN)"
  PRIME_BUNDLE_WRAPPER_PATH="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_WRAPPER_PATH)"
  PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_PRODUCT_WRAPPER_CONTRACT)"
  PRIME_BUNDLE_RELEASE_PATH="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_RELEASE_PATH)"
  PRIME_BUNDLE_NOTES="$(prime_env_read_optional "${prime_env_bundle_file}" PRIME_BUNDLE_NOTES)"
}
