#!/bin/sh
set -eu

uname_s="$(uname -s 2>/dev/null || printf 'unknown')"
uname_m="$(uname -m 2>/dev/null || printf 'unknown')"
platform_family="unknown"
platform_variant="unknown"
package_hint="sh"
runtime_hint="primeshell-core"
shell_runtime_candidate="posix-sh"

case "${uname_s}" in
  Linux)
    platform_family="linux"
    platform_variant="generic-linux"
    package_hint="sh"
    shell_runtime_candidate="posix-sh"
    if [ -f /etc/debian_version ]; then
      package_hint="deb"
      platform_variant="debian-linux"
    fi
    if [ -r /proc/version ] && grep -qi microsoft /proc/version 2>/dev/null; then
      platform_variant="wsl"
    fi
    ;;
  Darwin)
    platform_family="macos"
    platform_variant="darwin"
    package_hint="sh"
    shell_runtime_candidate="posix-sh"
    ;;
  CYGWIN*|MINGW*|MSYS*)
    platform_family="windows"
    platform_variant="shell-runtime"
    package_hint="exe"
    shell_runtime_candidate="busybox-ash"
    ;;
  *)
    if [ "${OS:-}" = "Windows_NT" ]; then
      platform_family="windows"
      platform_variant="native-windows"
      package_hint="exe"
      shell_runtime_candidate="busybox-ash"
    fi
    ;;
esac

printf 'platform_family=%s\n' "${platform_family}"
printf 'platform_variant=%s\n' "${platform_variant}"
printf 'cpu_arch=%s\n' "${uname_m}"
printf 'package_hint=%s\n' "${package_hint}"
printf 'runtime_hint=%s\n' "${runtime_hint}"
printf 'shell_runtime_candidate=%s\n' "${shell_runtime_candidate}"
