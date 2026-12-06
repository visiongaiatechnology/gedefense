#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
#
# AP 2 regression test: packaging/scripts/gedefense-aide-canary-exclusion.
#
# Exercises the managed AIDE canary exclusion in a throwaway staged root (no
# root privileges required; root-only owner assertions run when executed as
# root):
#   * missing AIDE include directory -> logged no-op (never creates /etc/aide),
#   * existing directory -> exact rule file, root:root 0644 (owner when root),
#   * re-apply is byte-idempotent (no duplicate, no rewrite),
#   * foreign file is never overwritten and survives --remove,
#   * symlinked target directory / target file is not followed,
#   * group-/world-writable AIDE directory is refused,
#   * --remove deletes only the managed rule and never the AIDE directory,
#   * contract violations return the documented exit codes.
#
# Usage: aide-canary-exclusion-test.sh [--helper <path>]
set -Eeuo pipefail
umask 0077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
HELPER="${SCRIPT_DIR}/../scripts/gedefense-aide-canary-exclusion"
while [[ $# -gt 0 ]]; do
  case $1 in
    --helper) HELPER=$(realpath "$2"); shift 2 ;;
    *)
      printf 'usage: %s [--helper <path>]\n' "$0" >&2
      exit 2
      ;;
  esac
done
[[ -f $HELPER ]] || { printf 'FAIL: helper not found: %s\n' "$HELPER" >&2; exit 1; }

readonly RULE='!/var/lib/vgt/gedefense/canaries'
passes=0
failures=0

pass() {
  passes=$((passes + 1))
  printf 'AIDE PASS: %s\n' "$1"
}

fail() {
  failures=$((failures + 1))
  printf 'AIDE FAIL: %s\n' "$1" >&2
}

run_helper() {
  local root=$1
  shift
  set +e
  GEDEFENSE_AIDE_ROOT="$root" bash "$HELPER" "$@" >"$WORK/helper.log" 2>&1
  local status=$?
  set -e
  printf '%s\n' "$status"
}

expect_status() {
  local expected=$1 actual=$2 label=$3
  if [[ $actual == "$expected" ]]; then
    pass "$label (exit $actual)"
  else
    cat "$WORK/helper.log" >&2
    fail "$label (exit $actual, expected $expected)"
  fi
}

expect_file() {
  local path=$1 label=$2
  if [[ -f $path && ! -L $path ]]; then
    pass "$label"
  else
    fail "$label (missing: $path)"
  fi
}

expect_absent() {
  local path=$1 label=$2
  if [[ ! -e $path && ! -L $path ]]; then
    pass "$label"
  else
    fail "$label (still present: $path)"
  fi
}

expect_managed_rule() {
  local path=$1 label=$2 mode expected_owner actual_owner size
  if [[ ! -f $path || -L $path ]]; then
    fail "$label (not a regular file: $path)"
    return
  fi
  size=$(stat -c '%s' -- "$path")
  if [[ $size -ne $(( ${#RULE} + 1 )) ]] || [[ $(tr -d '\r\n' <"$path") != "$RULE" ]]; then
    fail "$label (unexpected content: $(tr -d '\r\n' <"$path"))"
    return
  fi
  mode=$(stat -c '%a' -- "$path")
  if [[ $mode != 644 ]]; then
    fail "$label (mode $mode, expected 644)"
    return
  fi
  if [[ $(id -u) -eq 0 ]]; then
    actual_owner=$(stat -c '%U:%G' -- "$path")
    if [[ $actual_owner != 'root:root' ]]; then
      fail "$label (owner $actual_owner, expected root:root)"
      return
    fi
    expected_owner='root:root '
  else
    expected_owner=''
  fi
  pass "$label (${expected_owner}0644, exact single-line rule)"
}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/gedefense-aide-test.XXXXXX")
cleanup() {
  rm -rf -- "$WORK"
}
trap cleanup EXIT

BASE="$WORK/root"
CONF_DIR="$BASE/etc/aide/aide.conf.d"
TARGET="$CONF_DIR/99-vgt-gedefense-canaries"

# --- 1. no AIDE include directory: logged no-op, /etc/aide is not created ----
mkdir -p "$BASE"
status=$(run_helper "$BASE" --apply)
expect_status 0 "$status" "missing AIDE include directory is a no-op"
expect_absent "$BASE/etc/aide" "missing AIDE include directory is not created"
grep -q 'does not exist' "$WORK/helper.log" || fail "no-op is not logged"
status=$(run_helper "$BASE" --check)
expect_status 0 "$status" "check on a host without AIDE passes (nothing to validate)"
status=$(run_helper "$BASE" --remove)
expect_status 0 "$status" "remove on a host without AIDE is a no-op"

# --- 2. existing directory: exact rule, idempotent, check passes -------------
mkdir -p "$CONF_DIR"
chmod 0755 "$CONF_DIR"
status=$(run_helper "$BASE" --apply)
expect_status 0 "$status" "apply creates the managed exclusion"
expect_managed_rule "$TARGET" "created exclusion is exact and 0644"
before_digest=$(sha256sum -- "$TARGET" | awk '{print $1}')
status=$(run_helper "$BASE" --apply)
expect_status 0 "$status" "second apply is idempotent"
after_digest=$(sha256sum -- "$TARGET" | awk '{print $1}')
if [[ $before_digest == "$after_digest" ]]; then
  pass "re-apply leaves the rule byte-identical (no duplicate/rewrite)"
else
  fail "re-apply changed the rule file"
fi
if [[ $(find "$CONF_DIR" -maxdepth 1 -type f | wc -l) -eq 1 ]]; then
  pass "exactly one managed file exists in the AIDE include directory"
else
  fail "unexpected extra files in the AIDE include directory"
fi
status=$(run_helper "$BASE" --check)
expect_status 0 "$status" "check accepts the provisioned exclusion"

# --- 3. foreign AIDE file: never overwritten, removed never ------------------
printf '# operator-managed foreign rule\n' >"$TARGET"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "apply refuses to overwrite a foreign rule"
if [[ $(cat -- "$TARGET") == '# operator-managed foreign rule' ]]; then
  pass "foreign rule is unchanged after refused apply"
else
  fail "foreign rule was overwritten"
fi
status=$(run_helper "$BASE" --check)
expect_status 1 "$status" "check reports a foreign rule as a contract violation"
status=$(run_helper "$BASE" --remove)
expect_status 3 "$status" "remove refuses to delete a foreign rule"
expect_file "$TARGET" "foreign rule survives --remove"
rm -f -- "$TARGET"

# --- 4. CRLF/tampered variant of the rule is foreign, not silently rewritten -
printf '%s\r\n' "$RULE" >"$TARGET"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "tampered (CRLF) rule is treated as foreign"
status=$(run_helper "$BASE" --remove)
expect_status 3 "$status" "tampered (CRLF) rule is not removed"
rm -f -- "$TARGET"

# --- 5. symlinked managed target is neither followed nor replaced -----------
printf 'do-not-touch\n' >"$WORK/symlink-victim"
ln -s "$WORK/symlink-victim" "$TARGET"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "apply refuses a symlinked managed target"
if [[ -L $TARGET && $(cat -- "$WORK/symlink-victim") == 'do-not-touch' ]]; then
  pass "symlink target was not followed or replaced"
else
  fail "symlinked managed target was followed or replaced"
fi
status=$(run_helper "$BASE" --check)
expect_status 3 "$status" "check refuses a symlinked managed target"
status=$(run_helper "$BASE" --remove)
expect_status 3 "$status" "remove refuses a symlinked managed target"
if [[ -L $TARGET ]]; then
  pass "symlinked managed target survives --remove"
else
  fail "symlinked managed target was removed"
fi
rm -f -- "$TARGET"

# --- 6. symlinked AIDE include directory is not followed --------------------
mkdir -p "$WORK/real-aide"
rmdir -- "$CONF_DIR"
ln -s "$WORK/real-aide" "$CONF_DIR"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "apply refuses a symlinked AIDE include directory"
if [[ -z $(find "$WORK/real-aide" -mindepth 1 -print -quit) ]]; then
  pass "nothing was written through the symlinked AIDE include directory"
else
  fail "files were written through the symlinked AIDE include directory"
fi
rm -f -- "$CONF_DIR"
mkdir -p "$CONF_DIR"

# --- 7. group/world-writable AIDE include directory is refused --------------
chmod 0775 "$CONF_DIR"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "apply refuses a group-writable AIDE directory"
expect_absent "$TARGET" "nothing is created in an unsafe AIDE directory"
chmod 0777 "$CONF_DIR"
status=$(run_helper "$BASE" --apply)
expect_status 3 "$status" "apply refuses a world-writable AIDE directory"
chmod 0755 "$CONF_DIR"

# --- 8. remove deletes only the managed rule, never the AIDE directory ------
status=$(run_helper "$BASE" --apply)
expect_status 0 "$status" "apply re-creates the managed exclusion"
expect_file "$TARGET" "managed exclusion exists before removal"
status=$(run_helper "$BASE" --remove)
expect_status 0 "$status" "remove deletes the managed exclusion"
expect_absent "$TARGET" "managed exclusion file is gone after --remove"
if [[ -d $CONF_DIR ]]; then
  pass "AIDE include directory is preserved by --remove"
else
  fail "AIDE include directory was removed"
fi
status=$(run_helper "$BASE" --remove)
expect_status 0 "$status" "second remove is a no-op"
status=$(run_helper "$BASE" --apply)
expect_status 0 "$status" "apply works again after removal"
expect_managed_rule "$TARGET" "re-created exclusion is exact again"

# --- 9. usage handling ------------------------------------------------------
status=$(run_helper "$BASE" --help)
expect_status 0 "$status" "--help exits 0"
status=$(run_helper "$BASE" --definitely-unknown)
expect_status 2 "$status" "unknown argument exits 2"
status=$(run_helper "relative/path" --apply)
expect_status 2 "$status" "relative GEDEFENSE_AIDE_ROOT exits 2"
if [[ $(id -u) -ne 0 ]]; then
  set +e
  env -u GEDEFENSE_AIDE_ROOT bash "$HELPER" --apply >"$WORK/helper.log" 2>&1
  status=$?
  set -e
  expect_status 2 "$status" "apply without root privileges (and without staged root) exits 2"
  set +e
  env -u GEDEFENSE_AIDE_ROOT bash "$HELPER" --remove >"$WORK/helper.log" 2>&1
  status=$?
  set -e
  expect_status 2 "$status" "remove without root privileges (and without staged root) exits 2"
  # --check is read-only and must not demand root; on a host without AIDE it is
  # a logged no-op, otherwise the real state is classified (0/1/3, never 2).
  set +e
  env -u GEDEFENSE_AIDE_ROOT bash "$HELPER" --check >"$WORK/helper.log" 2>&1
  status=$?
  set -e
  case $status in
    0|1|3) pass "--check is read-only and does not require root (exit $status)" ;;
    *) fail "--check incorrectly required root privileges (exit $status)" ;;
  esac
else
  printf 'AIDE NOT_TESTED: root-privilege refusal (test suite runs as root)\n'
fi

printf 'AIDE RESULT: %d passed, %d failed\n' "$passes" "$failures"
if (( failures > 0 )); then
  exit 1
fi
