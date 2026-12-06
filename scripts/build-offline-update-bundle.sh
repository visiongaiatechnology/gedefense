#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
#
# Build a signed, deterministic A/B offline update bundle for the native
# GeDefense updater (AP 6 / B2).
#
# The bundle contract is documented in docs/UPDATER.md: exactly the reviewed
# release-tree artifact allowlist, release-tree-relative artifact paths, VERSION,
# SHA256SUMS and a legacy-Ed25519 signed release manifest, packed as a
# reproducible tar.gz. With a complete PQC environment (pinned root-key registry
# + ML-DSA-87 seed + SLH-DSA key) the manifest additionally carries the hybrid
# ML-DSA-87 + SLH-DSA-SHAKE-256s envelope. Partial PQC configuration is refused
# (never a half-hybrid bundle); without PQC variables the legacy byte-compatible
# mode is used and remains inside the dual-verify window.
#
# Usage:
#   RELEASE_SIGNING_PRIVATE_KEY=/offline/release-private.key \
#   RELEASE_SIGNING_PUBLIC_KEY=/offline/release-public.key \
#   SOURCE_DATE_EPOCH=1785110400 \
#   scripts/build-offline-update-bundle.sh --release-dir /opt/vgt/gedefense/current
#
# Options:
#   --release-dir DIR   release tree containing bin/, libexec/, lib/ and share/VERSION (required)
#   --out-dir DIR       output directory (default: <repo>/dist/offline-update)
#   --version X.Y.Z     override the version from the release tree VERSION
#   -h, --help          this help
#
# The tool never uploads anything and never contacts the network. The offline
# release private key is read from the path the caller provides and is never
# copied or logged.
set -Eeuo pipefail
umask 0077

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
PROGRAM="build-offline-update-bundle"
RELEASE_DIR=""
OUT_DIR="${ROOT}/dist/offline-update"
VERSION_OVERRIDE=""

fail() {
  printf '%s: ERROR: %s\n' "$PROGRAM" "$*" >&2
  exit 1
}

usage() {
  cat <<'USAGE'
Usage: scripts/build-offline-update-bundle.sh --release-dir DIR [--out-dir DIR] [--version X.Y.Z]

Environment:
  RELEASE_SIGNING_PRIVATE_KEY  raw Ed25519 release private key (0640/0600, outside the repo)
  RELEASE_SIGNING_PUBLIC_KEY   raw Ed25519 release public key
  SOURCE_DATE_EPOCH            reproducible build epoch (required)

Optional hybrid PQC signing (all three or none):
  GEDEFENSE_PQC_ROOT_KEYS                 pinned root-key registry (public keys)
  GEDEFENSE_PQC_RELEASE_MLDSA87_SEED      raw 32-byte ML-DSA-87 seed (0600)
  GEDEFENSE_PQC_RELEASE_SLH_KEY           raw 128-byte SLH-DSA-SHAKE-256s key (0600)
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release-dir) [[ $# -ge 2 ]] || fail "--release-dir requires a value"; RELEASE_DIR=$2; shift 2 ;;
    --out-dir) [[ $# -ge 2 ]] || fail "--out-dir requires a value"; OUT_DIR=$2; shift 2 ;;
    --version) [[ $# -ge 2 ]] || fail "--version requires a value"; VERSION_OVERRIDE=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; fail "unknown argument: $1" ;;
  esac
done

[[ -n $RELEASE_DIR ]] || { usage >&2; fail "--release-dir is required"; }
[[ -d $RELEASE_DIR ]] || fail "release directory does not exist: $RELEASE_DIR"
RELEASE_DIR=$(realpath "$RELEASE_DIR")
[[ -d $RELEASE_DIR ]] || fail "release directory is not a real directory: $RELEASE_DIR"

: "${RELEASE_SIGNING_PRIVATE_KEY:?RELEASE_SIGNING_PRIVATE_KEY must point to the offline Ed25519 release key}"
: "${RELEASE_SIGNING_PUBLIC_KEY:?RELEASE_SIGNING_PUBLIC_KEY must point to the raw Ed25519 release public key}"
: "${SOURCE_DATE_EPOCH:?SOURCE_DATE_EPOCH is required for a deterministic bundle}"
[[ $SOURCE_DATE_EPOCH =~ ^[1-9][0-9]*$ ]] || fail "SOURCE_DATE_EPOCH must be a positive Unix timestamp"

for key_path in "$RELEASE_SIGNING_PRIVATE_KEY" "$RELEASE_SIGNING_PUBLIC_KEY"; do
  [[ -f $key_path && ! -L $key_path ]] || fail "key file must be a regular non-symlink file: $key_path"
done
if [[ $(stat -c '%a' "$RELEASE_SIGNING_PRIVATE_KEY") =~ [1-7][0-7]$ ]]; then
  fail "release private key must not be group/world accessible"
fi

for command_name in go sha256sum; do
  command -v "$command_name" >/dev/null 2>&1 || fail "required tool missing: $command_name"
done
[[ -f "$ROOT/control/go.mod" ]] || fail "control module missing below $ROOT"

# Hybrid post-quantum signing is all-or-nothing. A partial PQC environment must
# fail closed instead of producing a legacy-only or half-hybrid bundle.
PQC_ROOT_REGISTRY="${GEDEFENSE_PQC_ROOT_KEYS:-}"
PQC_ML_SEED="${GEDEFENSE_PQC_RELEASE_MLDSA87_SEED:-}"
PQC_SLH_KEY="${GEDEFENSE_PQC_RELEASE_SLH_KEY:-}"
pqc_count=0
for pqc_value in "$PQC_ROOT_REGISTRY" "$PQC_ML_SEED" "$PQC_SLH_KEY"; do
  [[ -n $pqc_value ]] && pqc_count=$((pqc_count + 1))
done
if [[ $pqc_count -ne 0 && $pqc_count -ne 3 ]]; then
  fail "hybrid PQC signing needs GEDEFENSE_PQC_ROOT_KEYS, GEDEFENSE_PQC_RELEASE_MLDSA87_SEED and GEDEFENSE_PQC_RELEASE_SLH_KEY together"
fi
HYBRID_SIGNING=0
if [[ $pqc_count -eq 3 ]]; then
  for pqc_path in "$PQC_ROOT_REGISTRY" "$PQC_ML_SEED" "$PQC_SLH_KEY"; do
    [[ -f $pqc_path && ! -L $pqc_path ]] || fail "PQC input must be a regular non-symlink file: $pqc_path"
  done
  [[ $(stat -c '%s' "$PQC_ML_SEED") -eq 32 ]] || fail "ML-DSA-87 seed must be exactly 32 bytes"
  [[ $(stat -c '%s' "$PQC_SLH_KEY") -eq 128 ]] || fail "SLH-DSA private key must be exactly 128 bytes"
  if [[ $(stat -c '%a' "$PQC_ML_SEED") =~ [1-7][0-7]$ || $(stat -c '%a' "$PQC_SLH_KEY") =~ [1-7][0-7]$ ]]; then
    fail "PQC signing keys must not be group/world accessible"
  fi
  HYBRID_SIGNING=1
fi
mkdir -p "$OUT_DIR"
OUT_DIR=$(realpath "$OUT_DIR")

# Reject a release tree that does not carry the five reviewed payload artifacts.
for artifact in bin/gedefense-control bin/gedefense-access libexec/gedefense-core \
  libexec/gedefense-cell-helper lib/gedefense/gedefense-ebpf; do
  [[ -f "$RELEASE_DIR/$artifact" ]] || fail "release tree is missing $artifact"
done
if [[ ! -f "$RELEASE_DIR/VERSION" && ! -f "$RELEASE_DIR/share/VERSION" ]]; then
  fail "release tree is missing VERSION or share/VERSION"
fi

printf '%s: building A/B bundle from %s (epoch %s)\n' "$PROGRAM" "$RELEASE_DIR" "$SOURCE_DATE_EPOCH" >&2
tool_args=(
  --release-dir "$RELEASE_DIR"
  --out-dir "$OUT_DIR"
  --private-key "$RELEASE_SIGNING_PRIVATE_KEY"
  --public-key "$RELEASE_SIGNING_PUBLIC_KEY"
)
if [[ -n $VERSION_OVERRIDE ]]; then
  tool_args+=(--version "$VERSION_OVERRIDE")
fi
if [[ $HYBRID_SIGNING -eq 1 ]]; then
  tool_args+=(--hybrid-mldsa87-seed "$PQC_ML_SEED" --hybrid-slhdsa-key "$PQC_SLH_KEY")
  printf '%s: hybrid PQC signing enabled (registry %s)\n' "$PROGRAM" "$PQC_ROOT_REGISTRY" >&2
fi
# Offline release tooling: the bundletool is never installed on target hosts.
(
  cd "$ROOT/control"
  SOURCE_DATE_EPOCH="$SOURCE_DATE_EPOCH" go run ./internal/updater/bundletool build "${tool_args[@]}"
) | tee "$OUT_DIR/last-bundle-summary.json"

# Verify the emitted checksum sidecar against the archive before reporting
# success. Determinism is covered by scripts/tests/test_offline_update_bundle.sh.
archive=$(find "$OUT_DIR" -maxdepth 1 -name 'VGT_GeDefense_V6_*_AB-Update.tar.gz' -type f -printf '%T@ %p\n' |
  sort -nr | head -n 1 | cut -d' ' -f2-)
[[ -n $archive && -f $archive ]] || fail "bundle archive was not produced"
(cd "$OUT_DIR" && sha256sum -c "$(basename "$archive").sha256" >/dev/null) || fail "bundle checksum verification failed"
if [[ $HYBRID_SIGNING -eq 1 ]]; then
  tar -tzf "$archive" | grep -qx 'release-manifest.pqc.json' || fail "hybrid PQC signing was requested but the bundle has no release-manifest.pqc.json"
fi

printf '%s: bundle ready: %s\n' "$PROGRAM" "$archive" >&2
