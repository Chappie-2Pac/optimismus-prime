#!/bin/sh
set -eu
umask 077

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
PROJECT_ROOT="$(CDPATH= cd -- "${SCRIPT_DIR}/.." && pwd)"
export PROJECT_ROOT
. "${PROJECT_ROOT}/lib/prime_core.sh"

TEST_ROOT="$(mktemp -d)"
trap 'rm -rf -- "${TEST_ROOT}"' 0 HUP INT TERM
export PRIME_MANAGED_RUNS_ROOT="${TEST_ROOT}"
RUN_DIR="${TEST_ROOT}/run"
mkdir -m 700 "${RUN_DIR}"
printf '{}\n' > "${RUN_DIR}/session_state.json"

fail() {
  echo "not ok - $*" >&2
  exit 1
}

prime_acquire_run_lock "${RUN_DIR}" exclusive nonblock
[ -f "${RUN_DIR}/locks/run.lock.d/owner.json" ] || fail "lock metadata missing"
jq -e --arg token "${PRIME_RUN_LOCK_TOKEN}" '.token == $token and .pid > 0 and (.starttime | length > 0) and (.boot_id | length > 0)' \
  "${RUN_DIR}/locks/run.lock.d/owner.json" >/dev/null || fail "lock identity incomplete"

# A nested helper joins only with the live token; it must not release the owner lock.
sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_run_lock "$1" exclusive nonblock; prime_release_run_lock' sh "${RUN_DIR}"
[ -d "${RUN_DIR}/locks/run.lock.d" ] || fail "joined helper released owner lock"

if env -u PRIME_RUN_LOCK_TOKEN -u PRIME_RUN_LOCK_HELD -u PRIME_RUN_LOCK_PATH -u PRIME_RUN_LOCK_OWNER_PID \
  -u PRIME_WRITER_TOKEN -u PRIME_WRITER_LEASE_HELD -u PRIME_WRITER_LEASE_PATH -u PRIME_WRITER_LEASE_OWNER_PID \
  sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_run_lock "$1" exclusive nonblock' sh "${RUN_DIR}" 2>/dev/null; then
  fail "competitor acquired live lock"
fi

if PRIME_RUN_LOCK_TOKEN=forged PRIME_RUN_LOCK_HELD=1 PRIME_SKIP_RUN_LOCK=1 PRIME_WRITER_TOKEN=forged \
  sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_run_lock "$1" exclusive nonblock' sh "${RUN_DIR}" 2>/dev/null; then
  fail "forged inherited bypass acquired live lock"
fi

prime_release_run_lock
[ ! -e "${RUN_DIR}/locks/run.lock.d" ] || fail "owner release left lock"

# An expired lock with a live matching owner remains fail-closed.
mkdir -m 700 "${RUN_DIR}/locks/run.lock.d"
jq -n \
  --arg token 0011223344556677 \
  --argjson pid "$$" \
  --arg starttime "$(prime_proc_starttime "$$")" \
  --arg boot_id "$(prime_boot_id)" \
  --arg run_dir "${RUN_DIR}" \
  '{schema_version:1,token:$token,pid:$pid,starttime:$starttime,boot_id:$boot_id,run_dir:$run_dir,scope:"exclusive",created_at:"test",created_at_epoch:1,expires_at_epoch:1}' \
  > "${RUN_DIR}/locks/run.lock.d/owner.json"
if env -u PRIME_RUN_LOCK_TOKEN -u PRIME_RUN_LOCK_HELD -u PRIME_RUN_LOCK_PATH -u PRIME_RUN_LOCK_OWNER_PID \
  -u PRIME_WRITER_TOKEN -u PRIME_WRITER_LEASE_HELD -u PRIME_WRITER_LEASE_PATH -u PRIME_WRITER_LEASE_OWNER_PID \
  sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_run_lock "$1" exclusive nonblock' sh "${RUN_DIR}" 2>/dev/null; then
  fail "expired live owner was overlapped"
fi
rm -rf -- "${RUN_DIR}/locks/run.lock.d"

# A dead identity is reclaimed under the run boundary.
mkdir -m 700 "${RUN_DIR}/locks/run.lock.d"
jq -n \
  --arg token 0011223344556677 \
  --argjson pid "$$" \
  --arg starttime dead-process-starttime \
  --arg boot_id "$(prime_boot_id)" \
  --arg run_dir "${RUN_DIR}" \
  '{schema_version:1,token:$token,pid:$pid,starttime:$starttime,boot_id:$boot_id,run_dir:$run_dir,scope:"exclusive",created_at:"test",created_at_epoch:1,expires_at_epoch:1}' \
  > "${RUN_DIR}/locks/run.lock.d/owner.json"
prime_acquire_run_lock "${RUN_DIR}" exclusive nonblock
[ "$(jq -r '.token' "${RUN_DIR}/locks/run.lock.d/owner.json")" = "${PRIME_RUN_LOCK_TOKEN}" ] || fail "stale lock not replaced"

# Release is token-bound and fail-closed.
saved_token="${PRIME_RUN_LOCK_TOKEN}"
PRIME_RUN_LOCK_TOKEN=wrong
if prime_release_run_lock 2>/dev/null; then
  fail "wrong token released lock"
fi
[ -d "${RUN_DIR}/locks/run.lock.d" ] || fail "wrong token removed lock"
PRIME_RUN_LOCK_TOKEN="${saved_token}"
prime_release_run_lock

# A symlinked locks directory may not redirect lock creation outside the run.
ESCAPE_RUN="${TEST_ROOT}/escape-run"
ESCAPE_TARGET="${TEST_ROOT}/escape-target"
mkdir -m 700 "${ESCAPE_RUN}" "${ESCAPE_TARGET}"
ln -s "${ESCAPE_TARGET}" "${ESCAPE_RUN}/locks"
if prime_acquire_run_lock "${ESCAPE_RUN}" exclusive nonblock 2>/dev/null; then
  fail "symlinked lock directory escaped run"
fi
[ ! -e "${ESCAPE_TARGET}/run.lock.d" ] || fail "escape target was modified"

# An otherwise valid run outside the explicitly managed root is immutable.
FOREIGN_ROOT="$(mktemp -d)"
mkdir -m 700 "${FOREIGN_ROOT}/run"
if prime_acquire_run_lock "${FOREIGN_ROOT}/run" exclusive nonblock 2>/dev/null; then
  fail "foreign run acquired an exclusive mutation lock"
fi
rmdir "${FOREIGN_ROOT}/run" "${FOREIGN_ROOT}"

# Writer authority is a separate, token-bound, short lease.
WRITER_RUN="${TEST_ROOT}/writer-run"
OTHER_RUN="${TEST_ROOT}/other-run"
mkdir -m 700 "${WRITER_RUN}" "${OTHER_RUN}"
prime_acquire_writer_lease "${WRITER_RUN}" mother-session nonblock
prime_assert_write_authority "${WRITER_RUN}" || fail "owner writer authority missing"
sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_writer_lease "$1" worker nonblock; prime_assert_write_authority "$1"; prime_release_writer_lease' sh "${WRITER_RUN}"
[ -d "${WRITER_RUN}/writer/active.d" ] || fail "joined writer released owner lease"
if env -u PRIME_WRITER_TOKEN -u PRIME_WRITER_LEASE_HELD -u PRIME_WRITER_LEASE_PATH -u PRIME_WRITER_LEASE_OWNER_PID \
  sh -c '. "$PROJECT_ROOT/lib/prime_core.sh"; prime_acquire_writer_lease "$1" worker nonblock' sh "${WRITER_RUN}" 2>/dev/null; then
  fail "second writer overlapped live lease"
fi
if prime_assert_write_authority "${OTHER_RUN}" 2>/dev/null; then
  fail "writer token crossed run boundary"
fi
prime_refresh_writer_lease
prime_release_writer_lease
[ ! -e "${WRITER_RUN}/writer/active.d" ] || fail "writer release left lease"

# Re-entry by the owning process must remain ownership, not become a child
# join that strands the lease directory on release.
prime_acquire_writer_lease "${WRITER_RUN}" mother-session nonblock
prime_acquire_run_lock "${WRITER_RUN}" exclusive nonblock
prime_release_run_lock
[ ! -e "${WRITER_RUN}/writer/active.d" ] || fail "owner re-entry stranded writer lease"

printf 'ok - runtime guard identity, lock contention, lease authority, stale recovery, token and containment\n'
