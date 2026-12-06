#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
# Track B 6.4.0 (task 32): gated real-kernel probe for the bpffs pin-name contract.
#
# Live-host root cause: bpffs rejects pin file names containing '.' with EPERM.
# The fix (point-free names + dot-free temp pin + rename-over) relies on the
# kernel behaviour this probe verifies directly; it does not exercise GeDefense
# code. The probe is gated:
#
#   root + mounted bpffs + gcc  -> compile and run the C probe (real evidence)
#   anything missing            -> SKIP with exit 77 (never a false PASS)
#
# Runtime artifacts only under /tmp; the repository is never modified.
set -Eeuo pipefail
umask 0022

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
PROBE_SOURCE="$REPO_ROOT/scripts/tests/bpffs_pin_name_probe.c"
BPF_FS=${VGT_BPFFS_PATH:-/sys/fs/bpf}
SKIP_EXIT=77
STAGING=$(mktemp -d "${TMPDIR:-/tmp}/vgt-bpffs-probe.XXXXXX")
MOUNTED_BY_PROBE=0
cleanup(){
  if [[ $MOUNTED_BY_PROBE -eq 1 ]]; then
    umount "$BPF_FS" 2>/dev/null || true
  fi
  rm -rf -- "$STAGING"
}
trap cleanup EXIT

skip(){
  printf 'SKIP: %s\n' "$*"
  exit "$SKIP_EXIT"
}

[[ -f $PROBE_SOURCE ]] || { printf 'FAIL: missing probe source %s\n' "$PROBE_SOURCE" >&2; exit 2; }
if [[ $(id -u) -ne 0 ]]; then
  skip "bpffs probe needs root (bpf syscalls/bpffs mount); run as root, e.g. 'wsl -u root'"
fi
command -v gcc >/dev/null 2>&1 || skip "gcc is required to compile the bpffs probe"
command -v mountpoint >/dev/null 2>&1 || skip "mountpoint is required to detect bpffs"

if ! mountpoint -q "$BPF_FS"; then
  mkdir -p "$BPF_FS" 2>/dev/null || true
  if mount -t bpf bpf "$BPF_FS" 2>"$STAGING/mount.err"; then
    MOUNTED_BY_PROBE=1
    printf 'INFO: mounted bpffs at %s for this probe\n' "$BPF_FS"
  else
    skip "cannot mount bpffs at $BPF_FS: $(tr '\n' ' ' <"$STAGING/mount.err")"
  fi
fi
if ! findmnt -no FSTYPE "$BPF_FS" 2>/dev/null | grep -qx bpf; then
  # Older util-linux without findmnt output; mountpoint alone is not proof of bpf.
  if ! grep -Eq "[[:space:]]$BPF_FS[[:space:]]+bpf[[:space:]]" /proc/mounts; then
    skip "$BPF_FS is not a mounted bpf filesystem (statfs/mount table mismatch)"
  fi
fi

printf '== compiling bpffs pin-name probe ==\n'
if ! gcc -O2 -Wall -Wextra -Werror -o "$STAGING/bpffs_pin_name_probe" "$PROBE_SOURCE" 2>"$STAGING/gcc.err"; then
  sed 's/^/  gcc: /' "$STAGING/gcc.err" >&2 || true
  printf 'FAIL: probe compilation failed\n' >&2
  exit 2
fi
printf 'OK compiled: %s\n' "$STAGING/bpffs_pin_name_probe"
printf '== running probe against %s (root, real kernel) ==\n' "$BPF_FS"
set +e
"$STAGING/bpffs_pin_name_probe" "$BPF_FS"
probe_rc=$?
set -e
printf 'PROBE_EXIT=%d\n' "$probe_rc"
case $probe_rc in
  0) printf 'RESULT: BPFFS PIN-NAME PROBE PASS\n'; exit 0 ;;
  "$SKIP_EXIT") skip "kernel/material blocked the probe (see RESULT lines: missing CAP_BPF/CAP_SYS_ADMIN)" ;;
  *) printf 'RESULT: BPFFS PIN-NAME PROBE FAIL\n' >&2; exit 2 ;;
esac
