#!/bin/sh
set -eu
umask 077

has_cmd() {
  if command -v "$1" >/dev/null 2>&1; then
    printf '1'
  else
    printf '0'
  fi
}

# The detector itself runs through POSIX sh.  Do not copy the user-controlled
# SHELL variable into a file that another script might interpret as an env
# file; the canonical executable is sufficient for capability reporting.
shell_path="$(command -v sh 2>/dev/null || printf 'sh')"

has_jq="$(has_cmd jq)"
has_python3="$(has_cmd python3)"
has_tmux="$(has_cmd tmux)"
has_sqlite3="$(has_cmd sqlite3)"
has_rg="$(has_cmd rg)"

recommended_profile="core-target-minimal"
runtime_class="minimal"

if [ "${has_jq}" = "1" ]; then
  recommended_profile="core-current"
  runtime_class="core"
fi

if [ "${has_jq}" = "1" ] && [ "${has_python3}" = "1" ] && [ "${has_tmux}" = "1" ] && [ "${has_sqlite3}" = "1" ] && [ "${has_rg}" = "1" ]; then
  recommended_profile="laptop-rich"
  runtime_class="rich"
fi

printf 'shell_path=%s\n' "${shell_path}"
printf 'has_jq=%s\n' "${has_jq}"
printf 'has_python3=%s\n' "${has_python3}"
printf 'has_tmux=%s\n' "${has_tmux}"
printf 'has_sqlite3=%s\n' "${has_sqlite3}"
printf 'has_rg=%s\n' "${has_rg}"
printf 'runtime_class=%s\n' "${runtime_class}"
printf 'recommended_profile=%s\n' "${recommended_profile}"
