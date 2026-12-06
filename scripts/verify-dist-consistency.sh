#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
# FIND-NEW-02/CHAIN-002 release gate: prove that dist/ is one coherent V6.4.0
# build from the current source tree, with no stale 6.3.x / VGT3 binaries next to
# fresh 6.4.0 / VGT4 ones.
#
# Fail-closed contract:
#   * every expected artifact exists, is an ELF of the right class and reports the
#     version pinned in VERSION (the updater through `make updater` ldflags, the
#     Rust core/helper through the workspace version);
#   * the musl core is a static ELF without dynamic NEEDED entries;
#   * the core binaries carry the VGT4 IPC token and never the retired VGT3 token;
#   * every artifact is newer than the newest source file that feeds it, so a
#     source change without a rebuild fails the gate;
#   * unexpected regular files in dist/ fail unless they are allowlisted build
#     helpers (gedefense-bundle-tool) or the release output directory;
#   * both Go binaries report the identical compile-time Ed25519 release pin
#     fingerprint, and it matches RELEASE_SIGNING_PUBLIC_KEY when that build
#     variable is set.
#
# Usage:
#   scripts/verify-dist-consistency.sh                 # verify an existing dist/
#   scripts/verify-dist-consistency.sh --allow-missing # SKIP (exit 0) when dist/
#                                                      # is absent (source package)
#   scripts/verify-dist-consistency.sh --verify-make-updater
#                                                      # additionally rebuild the
#                                                      # updater through `make
#                                                      # updater` and re-check it
set -Eeuo pipefail
umask 0022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
DIST="$ROOT/dist"
VERSION=$(tr -d '\r\n' < "$ROOT/VERSION")
ALLOW_MISSING=0
VERIFY_MAKE_UPDATER=0
for argument in "$@"; do
  case "$argument" in
    --allow-missing) ALLOW_MISSING=1 ;;
    --verify-make-updater) VERIFY_MAKE_UPDATER=1 ;;
    -h|--help)
      sed -n '2,30p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *) echo "unknown argument: $argument" >&2; exit 2 ;;
  esac
done

failures=0
fail(){ printf 'FAIL: %s\n' "$*" >&2; failures=$((failures + 1)); }
note(){ printf '  OK   %s\n' "$*"; }

if [[ ! -d $DIST ]]; then
  if (( ALLOW_MISSING == 1 )); then
    echo "SKIP: dist/ is absent (published source package); no prebuilt artifact consistency to verify"
    exit 0
  fi
  echo "FAIL: dist/ is missing - run 'make go gateway updater rust' before the release gate" >&2
  exit 1
fi

command -v file >/dev/null 2>&1 || { echo "FAIL: missing tool: file" >&2; exit 1; }
command -v readelf >/dev/null 2>&1 || { echo "FAIL: missing tool: readelf" >&2; exit 1; }
command -v strings >/dev/null 2>&1 || { echo "FAIL: missing tool: strings" >&2; exit 1; }

EXPECTED_ARTIFACTS=(
  gedefense-control
  gedefense-access
  gedefense-updater
  gedefense-core
  gedefense-core-musl
  gedefense-cell-helper
  gedefense-ebpf
)
ALLOWED_EXTRA_FILES=(gedefense-bundle-tool)

is_expected_artifact(){
  local name=$1 artifact
  for artifact in "${EXPECTED_ARTIFACTS[@]}"; do
    [[ $name == "$artifact" ]] && return 0
  done
  return 1
}

is_allowed_extra(){
  local name=$1 allowed
  for allowed in "${ALLOWED_EXTRA_FILES[@]}"; do
    [[ $name == "$allowed" ]] && return 0
  done
  return 1
}

echo "== dist inventory (VERSION=$VERSION) =="
for artifact in "${EXPECTED_ARTIFACTS[@]}"; do
  path="$DIST/$artifact"
  if [[ ! -f $path ]]; then
    fail "missing expected artifact dist/$artifact"
    continue
  fi
  if [[ -L $path || ! -x $path && $artifact != gedefense-ebpf ]]; then
    fail "dist/$artifact is not a regular executable file"
    continue
  fi
  note "dist/$artifact exists"
done
while IFS= read -r extra; do
  name=$(basename "$extra")
  [[ $name == release ]] && continue
  [[ -d $extra ]] && continue
  is_expected_artifact "$name" && continue
  is_allowed_extra "$name" || fail "unexpected regular file in dist/: $name"
done < <(find "$DIST" -maxdepth 1 -type f -print | LC_ALL=C sort)

# --------------------------------------------------------------------- versions
check_version(){
  local artifact=$1 expected=$2 actual
  local path="$DIST/$artifact"
  [[ -f $path ]] || return 0
  actual=$("$path" --version 2>&1 || true)
  if [[ $actual != "$expected" ]]; then
    fail "dist/$artifact --version mismatch: expected '$expected', got '$actual'"
  else
    note "dist/$artifact --version = $actual"
  fi
}
check_version gedefense-control "$VERSION"
check_version gedefense-access "${VERSION}-access"
check_version gedefense-updater "gedefense-updater $VERSION"
check_version gedefense-core "$VERSION"
check_version gedefense-core-musl "$VERSION"

# ------------------------------------------------------ release-key pin (task 28)
# The control plane and the privileged updater must be built from the exact same
# compile-time Ed25519 trust pins. A mismatch means one binary would reject
# bundles the other accepts: hard dist failure.
if [[ -x $DIST/gedefense-control && -x $DIST/gedefense-updater ]]; then
  control_pin=$("$DIST/gedefense-control" --release-key-fingerprint 2>&1) || fail "dist/gedefense-control --release-key-fingerprint failed"
  updater_pin=$("$DIST/gedefense-updater" --release-key-fingerprint 2>&1) || fail "dist/gedefense-updater --release-key-fingerprint failed"
  if [[ -z $control_pin || -z $updater_pin ]]; then
    fail "release-key fingerprint diagnostics produced no output"
  elif [[ $control_pin != "$updater_pin" ]]; then
    fail "release trust pin mismatch: control='$control_pin' updater='$updater_pin'"
  else
    note "control and updater release pins match: $control_pin"
  fi
  if [[ -n ${RELEASE_SIGNING_PUBLIC_KEY:-} ]]; then
    expected_hex=$("$ROOT/scripts/release-public-key-hex.sh" active) || fail "RELEASE_SIGNING_PUBLIC_KEY normalization failed"
    if [[ -z $expected_hex ]]; then
      fail "RELEASE_SIGNING_PUBLIC_KEY is set but normalizes to no pin"
    else
      expected_fp=$(printf '%s' "$expected_hex" | python3 -c 'import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.stdin.read().strip())).hexdigest())')
      actual_active_fp=$(sed -n 's/.* active=\([0-9a-f]\{64\}\).*/\1/p' <<<"$control_pin")
      if [[ $actual_active_fp != "$expected_fp" ]]; then
        fail "release trust pin does not match RELEASE_SIGNING_PUBLIC_KEY (expected fingerprint $expected_fp, got '$actual_active_fp')"
      else
        note "release trust pin matches RELEASE_SIGNING_PUBLIC_KEY fingerprint"
      fi
    fi
  fi
else
  fail "release-key fingerprint gate requires executable dist/gedefense-control and dist/gedefense-updater"
fi

# FIND-NEW-01: a Makefile-less `go build` must not report a stale release either.
UPDATER_SOURCE="$ROOT/control/cmd/gedefense-updater/main.go"
if grep -Fq "var version = \"$VERSION\"" "$UPDATER_SOURCE"; then
  note "updater source default version is $VERSION"
else
  fail "updater source default version does not match VERSION ($VERSION)"
fi

# The cell helper has no --version flag; its usage banner embeds the workspace
# version and the build timestamp-free version marker.
HELPER_BANNER=$("$DIST/gedefense-cell-helper" --help 2>&1 || true)
if grep -Fq "gedefense-cell-helper $VERSION" <<<"$HELPER_BANNER"; then
  note "dist/gedefense-cell-helper version marker = $VERSION"
elif strings "$DIST/gedefense-cell-helper" 2>/dev/null | grep -Fq "gedefense-cell-helper $VERSION"; then
  note "dist/gedefense-cell-helper version marker = $VERSION (strings)"
else
  fail "dist/gedefense-cell-helper does not carry version $VERSION"
fi

# ------------------------------------------------------------------ ELF/static
for artifact in gedefense-control gedefense-access gedefense-updater \
                gedefense-core gedefense-core-musl gedefense-cell-helper; do
  [[ -f $DIST/$artifact ]] || continue
  if ! file -b "$DIST/$artifact" | grep -Fq 'ELF 64-bit'; then
    fail "dist/$artifact is not an ELF 64-bit binary"
  elif ! file -b "$DIST/$artifact" | grep -Fq 'x86-64'; then
    fail "dist/$artifact is not an x86-64 ELF binary"
  fi
done
if [[ -f $DIST/gedefense-ebpf ]]; then
  if ! file -b "$DIST/gedefense-ebpf" | grep -Fq 'ELF 64-bit'; then
    fail "dist/gedefense-ebpf is not an ELF object"
  elif ! file -b "$DIST/gedefense-ebpf" | grep -Fq 'eBPF'; then
    fail "dist/gedefense-ebpf is not an eBPF ELF object"
  fi
fi
if [[ -f $DIST/gedefense-core-musl ]]; then
  if readelf -d "$DIST/gedefense-core-musl" 2>/dev/null | grep -q 'NEEDED'; then
    fail "dist/gedefense-core-musl carries a dynamic NEEDED entry"
  elif ! file -b "$DIST/gedefense-core-musl" | grep -Eq 'statically linked|static-pie linked'; then
    fail "dist/gedefense-core-musl is not statically linked"
  else
    note "dist/gedefense-core-musl is a static musl ELF"
  fi
fi

# ---------------------------------------------------------- VGT3/VGT4 IPC mix
# VGT3 may legitimately appear in the fail-closed rejection message ("client
# speaks VGT3, core requires VGT4"); the gate therefore pins the advertised IPC
# token/domain instead of forbidding the word VGT3.
for artifact in gedefense-core gedefense-core-musl; do
  [[ -f $DIST/$artifact ]] || continue
  if strings "$DIST/$artifact" 2>/dev/null | grep -F 'authenticated_ipc=VGT3' >/dev/null; then
    fail "dist/$artifact still advertises the retired VGT3 IPC protocol"
  elif ! strings "$DIST/$artifact" 2>/dev/null | grep -F 'authenticated_ipc=VGT4' >/dev/null; then
    fail "dist/$artifact does not advertise the required VGT4 IPC protocol"
  else
    note "dist/$artifact advertises authenticated_ipc=VGT4 (no VGT3 handshake)"
  fi
done
if [[ -f $DIST/gedefense-control ]]; then
  if strings "$DIST/gedefense-control" 2>/dev/null | grep -F 'VGT-GEDEFENSE-IPC-VGT3' >/dev/null; then
    fail "dist/gedefense-control still contains the retired VGT3 IPC domain"
  elif ! strings "$DIST/gedefense-control" 2>/dev/null | grep -F 'VGT-GEDEFENSE-IPC-VGT4' >/dev/null; then
    fail "dist/gedefense-control does not contain the VGT4 IPC domain token"
  else
    note "dist/gedefense-control contains the VGT4 IPC domain and no VGT3 handshake"
  fi
fi

# ------------------------------------------------------------------- freshness
newest_of(){
  local mode=$1
  shift
  case $mode in
    go)
      find "$@" -type f \( -name '*.go' ! -name '*_test.go' -o -name 'go.mod' \)         -print0 2>/dev/null ;;
    rust)
      find "$@" -type f \
        \( -name '*.rs' ! -name '*_tests.rs' ! -name 'tests.rs' \
           -o -name 'Cargo.toml' -o -name 'Cargo.lock' \) -print0 2>/dev/null ;;
    *) return 0 ;;
  esac | xargs -0 -r stat -c '%Y %n' 2>/dev/null | sort -n | tail -1
}
check_fresh(){
  local artifact=$1 label=$2 mode=$3 newest
  shift 3
  local path="$DIST/$artifact"
  [[ -f $path ]] || return 0
  newest=$(newest_of "$mode" "$@")
  if [[ -n $newest ]]; then
    local newest_epoch=${newest%% *}
    local artifact_epoch
    artifact_epoch=$(stat -c '%Y' "$path")
    if (( newest_epoch > artifact_epoch )); then
      fail "dist/$artifact is older than its $label source (${newest#* }); rebuild with make"
    else
      note "dist/$artifact is newer than its $label source"
    fi
  fi
}
check_fresh gedefense-control "control" go "$ROOT/control"
check_fresh gedefense-access "gateway" go "$ROOT/gateway"
check_fresh gedefense-updater "updater" go \
  "$ROOT/control/cmd/gedefense-updater" "$ROOT/control/internal/updater"
# Each Rust artifact depends only on its own crate, the shared common crate and
# the workspace manifest/lockfile; unrelated crate edits must not force a rebuild.
check_fresh gedefense-core "Rust core" rust "$ROOT/rust/Cargo.toml" \
  "$ROOT/rust/Cargo.lock" "$ROOT/rust/gedefense-core/src" "$ROOT/rust/gedefense-common/src"
check_fresh gedefense-core-musl "Rust core (musl)" rust "$ROOT/rust/Cargo.toml" \
  "$ROOT/rust/Cargo.lock" "$ROOT/rust/gedefense-core/src" "$ROOT/rust/gedefense-common/src"
check_fresh gedefense-cell-helper "Rust cell helper" rust "$ROOT/rust/Cargo.toml" \
  "$ROOT/rust/Cargo.lock" "$ROOT/rust/gedefense-cell-helper/src" "$ROOT/rust/gedefense-common/src"
check_fresh gedefense-ebpf "eBPF object" rust "$ROOT/rust/Cargo.toml" \
  "$ROOT/rust/Cargo.lock" "$ROOT/rust/gedefense-ebpf/src" "$ROOT/rust/gedefense-common/src"

# --------------------------------------------------- optional make-path rebuild
if (( VERIFY_MAKE_UPDATER == 1 )); then
  echo "== make updater (FIND-NEW-01 build wiring) =="
  if ! command -v make >/dev/null 2>&1 || ! command -v go >/dev/null 2>&1; then
    fail "--verify-make-updater requires make and go on PATH"
  else
    if ! make -C "$ROOT" updater >/tmp/vgt-make-updater.log 2>&1; then
      fail "make updater failed (see /tmp/vgt-make-updater.log)"
    else
      actual=$("$DIST/gedefense-updater" --version 2>&1 || true)
      if [[ $actual != "gedefense-updater $VERSION" ]]; then
        fail "make updater produced '$actual', expected 'gedefense-updater $VERSION'"
      else
        note "make updater produced gedefense-updater $VERSION"
      fi
      control_pin_after=$("$DIST/gedefense-control" --release-key-fingerprint 2>&1) || fail "control fingerprint failed after make updater"
      updater_pin_after=$("$DIST/gedefense-updater" --release-key-fingerprint 2>&1) || fail "updater fingerprint failed after make updater"
      if [[ -z $control_pin_after || $control_pin_after != "$updater_pin_after" ]]; then
        fail "make updater changed the release trust pin (control='$control_pin_after' updater='$updater_pin_after')"
      else
        note "make updater keeps the release trust pin"
      fi
    fi
  fi
fi

echo
if (( failures > 0 )); then
  printf 'DIST CONSISTENCY FAIL: %d finding(s) - dist/ is not a coherent %s build\n' "$failures" "$VERSION" >&2
  exit 1
fi
printf 'DIST CONSISTENCY PASS: %d artifacts coherent at %s (VGT4, fresh, ELF-checked)\n' "${#EXPECTED_ARTIFACTS[@]}" "$VERSION"
