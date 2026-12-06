#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
#
# Regression test for scripts/build-offline-update-bundle.sh (AP 6 / B2):
#  * valid release tree -> bundle directory + deterministic tar.gz + sha256 file,
#  * two independent builds are byte-identical (deterministic hash),
#  * bundle archive contains exactly the reviewed allowlist in sorted order,
#  * missing SOURCE_DATE_EPOCH and missing artifacts fail closed.
#
# No root privileges, no network and no repository mutations.
set -Eeuo pipefail
umask 0077

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)
SCRIPT="${ROOT}/scripts/build-offline-update-bundle.sh"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/gedefense-bundle-test.XXXXXX")
cleanup() { rm -rf -- "$WORK"; }
trap cleanup EXIT

passes=0
failures=0
pass() { passes=$((passes + 1)); printf 'BUNDLE-TEST PASS: %s\n' "$1"; }
fail() { failures=$((failures + 1)); printf 'BUNDLE-TEST FAIL: %s\n' "$1" >&2; }

[[ -f $SCRIPT ]] || { printf 'FAIL: bundle builder missing: %s\n' "$SCRIPT" >&2; exit 1; }
command -v go >/dev/null 2>&1 || { printf 'FAIL: go toolchain missing\n' >&2; exit 1; }

# --- release tree fixture ---------------------------------------------------
release="$WORK/release"
mkdir -p "$release/bin" "$release/libexec" "$release/lib/gedefense" "$release/share"
for artifact in bin/gedefense-control bin/gedefense-access libexec/gedefense-core \
  libexec/gedefense-cell-helper lib/gedefense/gedefense-ebpf; do
  mkdir -p "$(dirname "$release/$artifact")"
  printf 'test payload for %s\n' "$artifact" > "$release/$artifact"
  if [[ $artifact == bin/* || $artifact == libexec/* ]]; then
    chmod 0755 "$release/$artifact"
  else
    chmod 0644 "$release/$artifact"
  fi
done
printf '6.4.0\n' > "$release/share/VERSION"

# --- throwaway signing keys (raw Ed25519) -----------------------------------
mkdir -p "$WORK/keys"
(
  cd "$ROOT/control"
  go run ./internal/updater/bundletool keygen --out "$WORK/keys" >/dev/null
)
PRIVATE_KEY="$WORK/keys/release-private.key"
PUBLIC_KEY="$WORK/keys/release-public.key"
[[ -f $PRIVATE_KEY && -f $PUBLIC_KEY ]] || { printf 'FAIL: keygen produced no keys\n' >&2; exit 1; }
chmod 0600 "$PRIVATE_KEY"

# --- deterministic builds ---------------------------------------------------
export SOURCE_DATE_EPOCH=1785110400
export RELEASE_SIGNING_PRIVATE_KEY="$PRIVATE_KEY"
export RELEASE_SIGNING_PUBLIC_KEY="$PUBLIC_KEY"

first_out="$WORK/out-first"
second_out="$WORK/out-second"
if bash "$SCRIPT" --release-dir "$release" --out-dir "$first_out" >"$WORK/first.log" 2>&1; then
  pass "bundle builder succeeded"
else
  cat "$WORK/first.log" >&2
  fail "bundle builder failed"
  printf 'BUNDLE-TEST RESULT: %d passed, %d failed\n' "$passes" "$failures"
  exit 1
fi
if bash "$SCRIPT" --release-dir "$release" --out-dir "$second_out" >"$WORK/second.log" 2>&1; then
  pass "second bundle build succeeded"
else
  cat "$WORK/second.log" >&2
  fail "second bundle build failed"
fi

first_archive=$(find "$first_out" -maxdepth 1 -name '*.tar.gz' -type f | head -n 1)
second_archive=$(find "$second_out" -maxdepth 1 -name '*.tar.gz' -type f | head -n 1)
[[ -n $first_archive && -n $second_archive ]] || fail "bundle archive missing"
if [[ $(sha256sum "$first_archive" | awk '{print $1}') == "$(sha256sum "$second_archive" | awk '{print $1}')" ]]; then
  pass "two independent builds are byte-identical (deterministic)"
else
  fail "bundle builds are not deterministic"
fi

# --- exact allowlist/structure ---------------------------------------------
bundle_dir=$(dirname "$first_archive")/$(basename "$first_archive" .tar.gz)
expected_files=$(printf '%s\n' \
  SHA256SUMS VERSION \
  bin/gedefense-access bin/gedefense-control \
  lib/gedefense/gedefense-ebpf \
  libexec/gedefense-cell-helper libexec/gedefense-core \
  release-manifest.signed.json | sort)
actual_files=$(cd "$bundle_dir" && find . -type f -printf '%P\n' | sort)
if [[ $actual_files == "$expected_files" ]]; then
  pass "bundle directory contains exactly the reviewed allowlist"
else
  printf 'expected:\n%s\nactual:\n%s\n' "$expected_files" "$actual_files" >&2
  fail "bundle directory content mismatch"
fi

expected_tar=$(printf '%s\n' \
  SHA256SUMS VERSION \
  bin/ bin/gedefense-access bin/gedefense-control \
  lib/ lib/gedefense/ lib/gedefense/gedefense-ebpf \
  libexec/ libexec/gedefense-cell-helper libexec/gedefense-core \
  release-manifest.signed.json | sort)
actual_tar=$(tar -tzf "$first_archive" | sort)
if [[ $actual_tar == "$expected_tar" ]]; then
  pass "bundle tar.gz has the canonical sorted allowlist"
else
  printf 'expected tar:\n%s\nactual tar:\n%s\n' "$expected_tar" "$actual_tar" >&2
  fail "bundle tar.gz content mismatch"
fi

if [[ -f "$first_archive.sha256" ]] && (cd "$first_out" && sha256sum -c "$(basename "$first_archive").sha256" >/dev/null 2>&1); then
  pass "bundle sha256 sidecar verifies"
else
  fail "bundle sha256 sidecar missing or invalid"
fi

# --- fail-closed negatives --------------------------------------------------
if SOURCE_DATE_EPOCH='' bash "$SCRIPT" --release-dir "$release" --out-dir "$WORK/out-noepoch" >"$WORK/noepoch.log" 2>&1; then
  fail "builder accepted a missing SOURCE_DATE_EPOCH"
else
  pass "builder rejects a missing SOURCE_DATE_EPOCH"
fi
missing_release="$WORK/release-missing"
cp -a "$release" "$missing_release"
rm -rf "$missing_release/lib/gedefense"
if bash "$SCRIPT" --release-dir "$missing_release" --out-dir "$WORK/out-missing" >"$WORK/missing.log" 2>&1; then
  fail "builder accepted a release tree without the eBPF artifact"
else
  pass "builder rejects a release tree missing a payload artifact"
fi

printf 'BUNDLE-TEST RESULT: %d passed, %d failed\n' "$passes" "$failures"
if (( failures > 0 )); then
  exit 1
fi
