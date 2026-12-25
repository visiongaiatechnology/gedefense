#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
# Build the signed GeDefense release artifacts (F-01/F-12/G-SC-01/G-STATE-01).
#
# Pipeline:
#   1. content gate on the committed HEAD tree (tracked allowlist + markers),
#   2. deterministic source ZIP (tracked HEAD tree only, manifest from shipped bytes),
#   3. pinned-toolchain Go build + required prebuilt Rust/eBPF artifacts,
#   4. SPDX SBOM + build provenance,
#   5. canonical Ed25519-signed release manifest (Go-compatible schema, the same
#      format control/release_manifest.go produces/verifies),
#   6. signed release index binding payload, source archive, SBOM, provenance and
#      manifest to the pinned release key,
#   7. rendered self-extracting installer whose header verifies the signed index
#      and signed manifest before any privileged action, plus anti-rollback,
#   8. full offline re-verification (fail closed) and SHA256SUMS.
#
# Requirements: RELEASE_SIGNING_PRIVATE_KEY + RELEASE_SIGNING_PUBLIC_KEY
# (offline 0600 raw Ed25519 key files). The private key is never read from or
# written to the repository.
set -Eeuo pipefail
umask 0022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
OUT=${1:-"$ROOT/dist/release"}
VERSION=$(tr -d '\r\n' < "$ROOT/VERSION")
EPOCH=${SOURCE_DATE_EPOCH:-1785110400}
ALLOW_DIRTY=${ALLOW_DIRTY:-0}
export SOURCE_DATE_EPOCH="$EPOCH"
export PYTHONDONTWRITEBYTECODE=1

: "${RELEASE_SIGNING_PRIVATE_KEY:?RELEASE_SIGNING_PRIVATE_KEY must point to the offline Ed25519 release key}"
: "${RELEASE_SIGNING_PUBLIC_KEY:?RELEASE_SIGNING_PUBLIC_KEY must point to the raw 32-byte public key}"

# AP 5 / B2b: hybrid ML-DSA-87 + SLH-DSA release manifest and release index.
# Public-only root-key registry defaults to release/pqc-root-keys.json so every
# packaged release ships and installs /etc/vgt/gedefense/pqc-root-keys.json.
# When the offline PQC private keys are configured, vgt-release-sign dual-signs
# both the manifest and the release index with ML-DSA-87 + SLH-DSA.
PQC_ROOT_KEYS_SRC=${GEDEFENSE_PQC_ROOT_KEYS:-"$ROOT/release/pqc-root-keys.json"}
[[ -f $PQC_ROOT_KEYS_SRC && ! -L $PQC_ROOT_KEYS_SRC ]] || {
  echo "PQC root-keys registry missing or symlink: $PQC_ROOT_KEYS_SRC" >&2
  exit 1
}
python3 - "$ROOT" "$PQC_ROOT_KEYS_SRC" <<'PYPQC'
import pathlib, sys
sys.path.insert(0, str(pathlib.Path(sys.argv[1]) / "scripts"))
import vgt_release_security as security
security.validate_pqc_root_keys_document(security.read_limited(sys.argv[2]))
PYPQC
export GEDEFENSE_PQC_ROOT_KEYS="$PQC_ROOT_KEYS_SRC"

if [[ -n ${GEDEFENSE_PQC_SIGN_TOOL:-} || -n ${GEDEFENSE_PQC_RELEASE_MLDSA87_SEED:-} || -n ${GEDEFENSE_PQC_RELEASE_SLH_KEY:-} ]]; then
  : "${GEDEFENSE_PQC_RELEASE_MLDSA87_SEED:?GEDEFENSE_PQC_RELEASE_MLDSA87_SEED must point to the offline ML-DSA-87 seed}"
  : "${GEDEFENSE_PQC_RELEASE_SLH_KEY:?GEDEFENSE_PQC_RELEASE_SLH_KEY must point to the offline SLH-DSA key}"
  echo "== hybrid PQC mode: release manifest and index will be dual-signed (ML-DSA-87 + SLH-DSA) =="
else
  echo "== legacy Ed25519 mode: set GEDEFENSE_PQC_RELEASE_MLDSA87_SEED + GEDEFENSE_PQC_RELEASE_SLH_KEY for hybrid PQC signing =="
fi

for cmd in go node python3 tar gzip sha256sum sed awk ldd grep git; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "missing build tool: $cmd" >&2; exit 1; }
done
bash "$ROOT/scripts/verify-release-toolchains.sh"
[[ $OUT != "$ROOT" && $OUT != "$ROOT"/* ]] || { echo "release output must live outside the repository: $OUT" >&2; exit 1; }
mkdir -p "$OUT"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/vgt-gedefense-package.XXXXXX")
cleanup(){ rm -rf -- "$WORK"; }
trap cleanup EXIT

release_tool(){ python3 "$ROOT/scripts/release-tool.py" "$@"; }
# Task 28: normalize the build pin exactly like the Makefile -ldflags wiring
# (hex/Base64/path) and materialize the raw public key used by the release tool.
PUBLIC_HEX=$("$ROOT/scripts/release-public-key-hex.sh" active) || {
  echo "release public key normalization failed (fail closed)" >&2
  exit 1
}
[[ -n $PUBLIC_HEX ]] || { echo "release public key normalizes to no pin (fail closed)" >&2; exit 1; }
PUBLIC_KEY_FILE="$WORK/release-public.key"
python3 - "$PUBLIC_HEX" "$PUBLIC_KEY_FILE" <<'PYKEY'
import pathlib, sys
raw = bytes.fromhex(sys.argv[1])
if len(raw) != 32:
    raise SystemExit("normalized release public key is not 32 bytes")
pathlib.Path(sys.argv[2]).write_bytes(raw)
PYKEY
PUBLIC_KEY_HEX=$PUBLIC_HEX

echo "== content gate (clean tree + tracked allowlist + FORBIDDEN_MARKERS) =="
if [[ $ALLOW_DIRTY -ne 0 ]]; then
  echo "ALLOW_DIRTY=1 is forbidden for signed release builds; commit changes to a clean tree first (fail closed)" >&2
  exit 1
fi
if [[ -n $(git -C "$ROOT" status --porcelain --untracked-files=all) ]]; then
  echo "working tree has uncommitted or untracked changes; release build requires a clean committed tree (fail closed)" >&2
  exit 1
fi
release_tool gate-tree --repo "$ROOT" --require-clean > "$WORK/gate.json"

echo "== pinned-toolchain Go build =="
cd "$ROOT"
make go gateway updater
(cd "$ROOT/control" && CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o "$WORK/vgt-release-sign" ./cmd/vgt-release-sign)
if [[ -n ${GEDEFENSE_PQC_RELEASE_MLDSA87_SEED:-} && -n ${GEDEFENSE_PQC_RELEASE_SLH_KEY:-} ]]; then
  export GEDEFENSE_PQC_SIGN_TOOL=${GEDEFENSE_PQC_SIGN_TOOL:-"$WORK/vgt-release-sign"}
  export GEDEFENSE_PQC_LEGACY_VERIFY=0
fi
if [[ -n ${RELEASE_SIGNING_PUBLIC_KEY:-} ]]; then
  normalized_pin=$("$ROOT/scripts/release-public-key-hex.sh" active) || {
    echo "release public key normalization failed (fail closed)" >&2
    exit 1
  }
  [[ -n $normalized_pin ]] || { echo "release public key normalization produced no pin" >&2; exit 1; }
fi
control_pin_line=$("$ROOT/dist/gedefense-control" --release-key-fingerprint 2>/dev/null) || {
  echo "gedefense-control --release-key-fingerprint failed (fail closed)" >&2
  exit 1
}
updater_pin_line=$("$ROOT/dist/gedefense-updater" --release-key-fingerprint 2>/dev/null) || {
  echo "gedefense-updater --release-key-fingerprint failed (fail closed)" >&2
  exit 1
}
if [[ -z $control_pin_line || $control_pin_line != "$updater_pin_line" ]]; then
  echo "release trust pin mismatch between dist/gedefense-control and dist/gedefense-updater (fail closed)" >&2
  echo "  control: $control_pin_line" >&2
  echo "  updater: $updater_pin_line" >&2
  exit 1
fi
if [[ -n ${RELEASE_SIGNING_PUBLIC_KEY:-} ]]; then
  expected_pin_fp=$(printf '%s' "$normalized_pin" | python3 -c 'import hashlib,sys; print(hashlib.sha256(bytes.fromhex(sys.stdin.read().strip())).hexdigest())')
  actual_active_fp=$(sed -n 's/.* active=\([0-9a-f]\{64\}\).*/\1/p' <<<"$control_pin_line")
  if [[ $actual_active_fp != "$expected_pin_fp" ]]; then
    echo "release trust pin does not match RELEASE_SIGNING_PUBLIC_KEY (fail closed)" >&2
    exit 1
  fi
fi
echo "== release trust pin: $control_pin_line =="
"$ROOT/scripts/security-audit.sh"
for binary in gedefense-control gedefense-access; do
  [[ -x "$ROOT/dist/$binary" ]] || { echo "missing built binary: dist/$binary" >&2; exit 1; }
done
[[ $("$ROOT/dist/gedefense-control" --version) == "$VERSION" ]]
[[ $("$ROOT/dist/gedefense-access" --version) == "${VERSION}-access" ]]
# AP 6 B2: the privileged A/B offline updater worker is part of the signed
# payload (its exact identity is covered by the payload SHA-256 the installer
# verifies before extraction).
[[ $("$ROOT/dist/gedefense-updater" --version) == "gedefense-updater $VERSION" ]]
for artifact in gedefense-core gedefense-core-musl gedefense-ebpf gedefense-cell-helper; do
  [[ -f "$ROOT/dist/$artifact" ]] || { echo "missing release artifact dist/$artifact - run 'make rust' with the pinned Rust toolchains first (fail closed)" >&2; exit 1; }
done
if readelf -d "$ROOT/dist/gedefense-core-musl" 2>/dev/null | grep -q 'NEEDED'; then
  echo "release musl core dist/gedefense-core-musl carries a dynamic NEEDED entry (fail closed)" >&2
  exit 1
fi
if ! file "$ROOT/dist/gedefense-core-musl" | grep -Eq 'statically linked|static-pie linked'; then
  echo "release musl core dist/gedefense-core-musl is not statically linked (fail closed)" >&2
  exit 1
fi
ldd "$ROOT/dist/gedefense-access" | grep -q 'libargon2.so.1'
! ldd "$ROOT/dist/gedefense-access" | grep -q 'not found'

echo "== dist coherence gate (CHAIN-002: no stale 6.3.x/VGT3 binaries next to 6.4.0) =="
bash "$ROOT/scripts/verify-dist-consistency.sh"

echo "== deterministic source archive =="
python3 "$ROOT/scripts/pack_release_zip.py" --out-dir "$OUT" --epoch "$EPOCH" --verify-twice
SOURCE_NAME="VGT_GeDefense_V6_${VERSION}_Source.zip"
python3 - "$OUT/$SOURCE_NAME" "$OUT/SOURCE-MANIFEST.sha256" <<'PY'
import sys, zipfile
from pathlib import Path
archive, output = sys.argv[1:]
with zipfile.ZipFile(archive) as handle:
    names = [name for name in handle.namelist() if name.endswith('/SOURCE-MANIFEST.sha256')]
    if len(names) != 1:
        raise SystemExit("source archive must contain exactly one SOURCE-MANIFEST.sha256")
    Path(output).write_bytes(handle.read(names[0]))
PY

echo "== stage release binaries =="
RELEASE_STAGE="$WORK/release-stage"
mkdir -p "$RELEASE_STAGE"
install -m 0755 "$ROOT/dist/gedefense-control" "$RELEASE_STAGE/gedefense-control"
install -m 0755 "$ROOT/dist/gedefense-access" "$RELEASE_STAGE/gedefense-access"
# FIND-NEW-03: the privileged offline updater worker is a signed release
# artifact, not only an installer-payload byte blob.
install -m 0755 "$ROOT/dist/gedefense-updater" "$RELEASE_STAGE/gedefense-updater"
# F-05 / AP-0: ship the verified static musl build as the signed release core binary.
install -m 0755 "$ROOT/dist/gedefense-core-musl" "$RELEASE_STAGE/gedefense-core"
install -m 0755 "$ROOT/dist/gedefense-cell-helper" "$RELEASE_STAGE/gedefense-cell-helper"
install -m 0644 "$ROOT/dist/gedefense-ebpf" "$RELEASE_STAGE/gedefense-ebpf"

# FIND-NEW-03: the updater worker is part of the signed contract. The manifest
# must carry the six shipped binaries; the verifier contract additionally
# requires the SBOM and provenance entries, so the signed artifact map contains
# 8 entries of which exactly 6 are shipped target artifacts.
echo "== SBOM + provenance =="
release_tool sbom --repo "$ROOT" --out "$RELEASE_STAGE/sbom.spdx.json" --epoch "$EPOCH" \
  --artifact "gedefense-control=$RELEASE_STAGE/gedefense-control" \
  --artifact "gedefense-access=$RELEASE_STAGE/gedefense-access" \
  --artifact "gedefense-updater=$RELEASE_STAGE/gedefense-updater" \
  --artifact "gedefense-core=$RELEASE_STAGE/gedefense-core" \
  --artifact "gedefense-cell-helper=$RELEASE_STAGE/gedefense-cell-helper" \
  --artifact "gedefense-ebpf=$RELEASE_STAGE/gedefense-ebpf" > "$WORK/sbom.json"
release_tool provenance --repo "$ROOT" --out "$RELEASE_STAGE/build-provenance.json" --epoch "$EPOCH" \
  --sbom "$RELEASE_STAGE/sbom.spdx.json" --source-manifest "$OUT/SOURCE-MANIFEST.sha256" \
  --artifact "gedefense-control=$RELEASE_STAGE/gedefense-control" \
  --artifact "gedefense-access=$RELEASE_STAGE/gedefense-access" \
  --artifact "gedefense-updater=$RELEASE_STAGE/gedefense-updater" \
  --artifact "gedefense-core=$RELEASE_STAGE/gedefense-core" \
  --artifact "gedefense-cell-helper=$RELEASE_STAGE/gedefense-cell-helper" \
  --artifact "gedefense-ebpf=$RELEASE_STAGE/gedefense-ebpf" > "$WORK/provenance.json"

echo "== sign canonical release manifest (Go-compatible schema) =="
release_tool sign-go-manifest --repo "$ROOT" --artifact-dir "$RELEASE_STAGE" \
  --out "$RELEASE_STAGE/release-manifest.signed.json" --epoch "$EPOCH" > "$WORK/manifest.json"
TOOLCHAINS_JSON=$(release_tool toolchains --repo "$ROOT")
release_tool verify-manifest --manifest "$RELEASE_STAGE/release-manifest.signed.json" \
  --pubkey "$PUBLIC_KEY_FILE" --expected-version "$VERSION" \
  --toolchains-json "$TOOLCHAINS_JSON" --artifact-dir "$RELEASE_STAGE" >/dev/null
MANIFEST_ARTIFACTS=$(python3 - "$RELEASE_STAGE/release-manifest.signed.json" <<'PY'
import json, sys
document = json.load(open(sys.argv[1], encoding="utf-8"))
artifacts = document["envelope"]["artifacts"]
binaries = sorted([
    "gedefense-control", "gedefense-access", "gedefense-updater",
    "gedefense-core", "gedefense-cell-helper", "gedefense-ebpf",
])
if sorted(artifacts) != sorted(binaries + ["sbom.spdx.json", "build-provenance.json"]):
    raise SystemExit("signed manifest artifact map is not the six shipped binaries + SBOM/provenance: " + ", ".join(sorted(artifacts)))
print(len(binaries))
PY
)
[[ $MANIFEST_ARTIFACTS == 6 ]] || { echo "release manifest must contain exactly 6 shipped binary artifacts, got $MANIFEST_ARTIFACTS" >&2; exit 1; }

echo "== build installer payload =="
HEAD_TREE="$WORK/head-tree"
mkdir -p "$HEAD_TREE"
git -C "$ROOT" archive --format=tar HEAD | tar -xf - -C "$HEAD_TREE"
PAYLOAD="$WORK/payload"
mkdir -p "$PAYLOAD/bin" "$PAYLOAD/libexec" "$PAYLOAD/lib/gedefense" "$PAYLOAD/rust" "$PAYLOAD/share" "$PAYLOAD/systemd" "$PAYLOAD/tmpfiles" "$PAYLOAD/templates" "$PAYLOAD/scripts" "$PAYLOAD/integration/linux" "$PAYLOAD/integration/nginx"
install -m 0755 "$RELEASE_STAGE/gedefense-control" "$PAYLOAD/bin/gedefense-control"
install -m 0755 "$RELEASE_STAGE/gedefense-access" "$PAYLOAD/bin/gedefense-access"
# AP 6 B2: privileged A/B offline updater worker (installed by the inner
# installer to /usr/libexec/gedefense/gedefense-updater; units below).
install -m 0755 "$RELEASE_STAGE/gedefense-updater" "$PAYLOAD/bin/gedefense-updater"
# POINT 2: the cell helper is shipped prebuilt (like control/access) and its
# hash is rendered into the installer header by render-installer-header.py.
install -m 0755 "$RELEASE_STAGE/gedefense-cell-helper" "$PAYLOAD/bin/gedefense-cell-helper"
# FIND-008/FIND-009: ship the offline hybrid PQC verifier tool plus signed prebuilt
# gedefense-core (static musl) and gedefense-ebpf inside the payload so the
# installer binds and installs the exact manifest-signed binaries offline.
install -m 0755 "$WORK/vgt-release-sign" "$PAYLOAD/bin/vgt-release-sign"
install -m 0755 "$RELEASE_STAGE/gedefense-core" "$PAYLOAD/libexec/gedefense-core"
install -m 0644 "$RELEASE_STAGE/gedefense-ebpf" "$PAYLOAD/lib/gedefense/gedefense-ebpf"
install -m 0755 "$HEAD_TREE/scripts/apply-chameleon-profile.sh" "$PAYLOAD/scripts/apply-chameleon-profile.sh"
# AP 2: scoped AIDE canary exclusion helper (signed payload); the installer
# installs it to /usr/libexec/gedefense and applies it when AIDE is present.
install -m 0755 "$HEAD_TREE/packaging/scripts/gedefense-aide-canary-exclusion" "$PAYLOAD/scripts/gedefense-aide-canary-exclusion"
# FIND-002: the gateway-start credential copier must travel in the signed payload
# (the access unit's ExecStartPre runs it as root). It is validated and installed
# to /usr/libexec/gedefense by both installer headers.
install -m 0755 "$HEAD_TREE/packaging/scripts/gedefense-access-secret-copy" "$PAYLOAD/scripts/gedefense-access-secret-copy"
cp -a "$HEAD_TREE/rust/." "$PAYLOAD/rust/"
rm -rf "$PAYLOAD/rust/target"
for f in README.md docs/audits/VALIDATION.md SECURITY.md docs/compliance/THIRD-PARTY-LICENSES.md docs/security/CRYPTOGRAPHY.md TOOLCHAINS.lock; do install -m 0644 "$HEAD_TREE/$f" "$PAYLOAD/share/$(basename "$f")"; done
# AP 6 B2: updater runbook is shipped for the local Documentation= reference.
install -m 0644 "$HEAD_TREE/docs/UPDATER.md" "$PAYLOAD/share/UPDATER.md"
install -m 0644 "$RELEASE_STAGE/release-manifest.signed.json" "$PAYLOAD/share/release-manifest.signed.json"
install -m 0644 "$RELEASE_STAGE/sbom.spdx.json" "$PAYLOAD/share/sbom.spdx.json"
install -m 0644 "$RELEASE_STAGE/build-provenance.json" "$PAYLOAD/share/build-provenance.json"
install -m 0644 "$HEAD_TREE"/packaging/systemd/* "$PAYLOAD/systemd/"
install -m 0644 "$HEAD_TREE/packaging/tmpfiles/vgt-gedefense-l7.conf" "$PAYLOAD/tmpfiles/vgt-gedefense-l7.conf"
install -m 0644 "$HEAD_TREE/packaging/tmpfiles/vgt-gedefense.conf" "$PAYLOAD/tmpfiles/vgt-gedefense.conf"
# POINT 2: header-only parser profile default; the installer copies it to
# /etc/vgt/gedefense/parser-profiles.conf only when that file is missing.
install -m 0644 "$HEAD_TREE/packaging/templates/parser-profiles.conf" "$PAYLOAD/templates/parser-profiles.conf"
install -m 0644 "$PQC_ROOT_KEYS_SRC" "$PAYLOAD/templates/pqc-root-keys.json"
install -m 0644 "$HEAD_TREE/gedefense.toml" "$PAYLOAD/templates/gedefense.toml"
install -m 0644 "$HEAD_TREE/malware-hashes.sha256" "$PAYLOAD/templates/malware-hashes.sha256"
if [[ -f "$HEAD_TREE/geoip.csv" ]]; then install -m 0644 "$HEAD_TREE/geoip.csv" "$PAYLOAD/templates/geoip.csv"; fi
if [[ -f "$HEAD_TREE/geoip.csv.sha256" ]]; then install -m 0644 "$HEAD_TREE/geoip.csv.sha256" "$PAYLOAD/templates/geoip.csv.sha256"; fi
install -m 0755 "$HEAD_TREE/integration/linux/gedefense-app" "$PAYLOAD/integration/linux/gedefense-app"
install -m 0755 "$HEAD_TREE/integration/linux/gedefense-ensure-ready" "$PAYLOAD/integration/linux/gedefense-ensure-ready"
install -m 0644 "$HEAD_TREE/integration/linux/gedefense.desktop" "$PAYLOAD/integration/linux/gedefense.desktop"
install -m 0644 "$HEAD_TREE/integration/linux/org.vgt.gedefense.policy" "$PAYLOAD/integration/linux/org.vgt.gedefense.policy"
install -m 0644 "$HEAD_TREE/integration/nginx/gedefense-l7.conf.example" "$PAYLOAD/integration/nginx/gedefense-l7.conf.example"
install -m 0644 "$HEAD_TREE/integration/nginx/README.md" "$PAYLOAD/integration/nginx/README.md"
PAYLOAD_TAR="$WORK/payload.tar.gz"
release_tool tar-gz --dir "$PAYLOAD" --out "$PAYLOAD_TAR" --epoch "$EPOCH" > "$WORK/payload.json"
PAYLOAD_SHA=$(python3 -c "import json;print(json.load(open('$WORK/payload.json'))['sha256'])")
CONTROL_SHA=$(sha256sum "$PAYLOAD/bin/gedefense-control" | awk '{print $1}')
ACCESS_SHA=$(sha256sum "$PAYLOAD/bin/gedefense-access" | awk '{print $1}')
HELPER_SHA=$(sha256sum "$PAYLOAD/bin/gedefense-cell-helper" | awk '{print $1}')

echo "== assemble signed release index =="
ASSETS="$WORK/assets"
mkdir -p "$ASSETS"
cp "$RELEASE_STAGE/gedefense-control" "$ASSETS/gedefense-control"
cp "$RELEASE_STAGE/gedefense-access" "$ASSETS/gedefense-access"
cp "$RELEASE_STAGE/gedefense-updater" "$ASSETS/gedefense-updater"
cp "$RELEASE_STAGE/gedefense-core" "$ASSETS/gedefense-core"
cp "$RELEASE_STAGE/gedefense-cell-helper" "$ASSETS/gedefense-cell-helper"
cp "$RELEASE_STAGE/gedefense-ebpf" "$ASSETS/gedefense-ebpf"
cp "$RELEASE_STAGE/sbom.spdx.json" "$ASSETS/sbom.spdx.json"
cp "$RELEASE_STAGE/build-provenance.json" "$ASSETS/build-provenance.json"
cp "$RELEASE_STAGE/release-manifest.signed.json" "$ASSETS/release-manifest.signed.json"
cp "$PAYLOAD_TAR" "$ASSETS/payload.tar.gz"
cp "$OUT/$SOURCE_NAME" "$ASSETS/$SOURCE_NAME"
cp "$OUT/$SOURCE_NAME.sha256" "$ASSETS/$SOURCE_NAME.sha256"
cp "$PQC_ROOT_KEYS_SRC" "$ASSETS/pqc-root-keys.json"
release_tool sign-index --repo "$ROOT" --artifacts-dir "$ASSETS" \
  --out "$ASSETS/release-index.signed.json" --epoch "$EPOCH" \
  --role "payload.tar.gz=installer-payload" \
  --role "$SOURCE_NAME=source-archive" \
  --role "sbom.spdx.json=sbom" --role "build-provenance.json=provenance" \
  --role "pqc-root-keys.json=pqc-root-keys" \
  --role "release-manifest.signed.json=release-manifest" > "$WORK/index.json"
release_tool verify-index --index "$ASSETS/release-index.signed.json" \
  --pubkey "$PUBLIC_KEY_FILE" --expected-version "$VERSION" \
  --artifact-file "payload.tar.gz=$ASSETS/payload.tar.gz" \
  --artifact-file "gedefense-control=$ASSETS/gedefense-control" \
  --artifact-file "gedefense-access=$ASSETS/gedefense-access" \
  --artifact-file "gedefense-updater=$ASSETS/gedefense-updater" \
  --artifact-file "gedefense-core=$ASSETS/gedefense-core" \
  --artifact-file "gedefense-cell-helper=$ASSETS/gedefense-cell-helper" \
  --artifact-file "gedefense-ebpf=$ASSETS/gedefense-ebpf" \
  --artifact-file "pqc-root-keys.json=$ASSETS/pqc-root-keys.json" \
  --artifact-file "release-manifest.signed.json=$ASSETS/release-manifest.signed.json" >/dev/null

PQC_HYBRID_FLAG=$(python3 - "$RELEASE_STAGE/release-manifest.signed.json" "$ASSETS/release-index.signed.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
i = json.load(open(sys.argv[2], encoding="utf-8"))
print("1" if ("pqc" in m and "pqc" in i) else "0")
PY
)

echo "== render signed installer =="
HEADER="$WORK/installer-header.sh"
python3 "$ROOT/scripts/render-installer-header.py" \
  --template "$ROOT/scripts/oneclick-installer-header.sh" \
  --output "$HEADER" \
  --public-key-hex "$PUBLIC_HEX" \
  --index "$ASSETS/release-index.signed.json" \
  --verifier "$ROOT/scripts/vgt_release_security.py" \
  --trust-mode prebuilt \
  --pqc-root-keys "$PQC_ROOT_KEYS_SRC" \
  --pqc-hybrid "$PQC_HYBRID_FLAG" \
  --payload-sha256 "$PAYLOAD_SHA" \
  --control-sha256 "$CONTROL_SHA" \
  --access-sha256 "$ACCESS_SHA" \
  --helper-sha256 "$HELPER_SHA"
grep -q '^__VGT_PAYLOAD_BELOW__$' "$HEADER"
head -n "$(awk '/^__VGT_PAYLOAD_BELOW__$/{print NR; exit}' "$HEADER")" "$HEADER" | bash -n
RUN_NAME="VGT_GeDefense_V6_${VERSION}_OneClick.run"
cat "$HEADER" "$PAYLOAD_TAR" > "$OUT/$RUN_NAME"
chmod 0755 "$OUT/$RUN_NAME"
python3 "$ROOT/scripts/tests/verify_rendered_installer.py" \
  --installer "$OUT/$RUN_NAME" --public-key-hex "$PUBLIC_HEX" \
  --expected-version "$VERSION" --expected-payload-sha "$PAYLOAD_SHA" >/dev/null

echo "== publish signed artifacts to $OUT =="
for asset in gedefense-control gedefense-access gedefense-updater gedefense-core gedefense-cell-helper gedefense-ebpf \
             sbom.spdx.json build-provenance.json release-manifest.signed.json \
             payload.tar.gz release-index.signed.json pqc-root-keys.json; do
  cp "$ASSETS/$asset" "$OUT/$asset"
done
( cd "$OUT" && sha256sum "$RUN_NAME" > "$RUN_NAME.sha256" )
( cd "$OUT" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS' -printf '%f\n' | LC_ALL=C sort | xargs sha256sum > SHA256SUMS )

echo "== final offline verification (fail closed) =="
release_tool verify-release --dir "$OUT" --pubkey "$PUBLIC_KEY_FILE" \
  --expected-version "$VERSION" --require-manifest --check-manifests-artifacts >/dev/null
release_tool verify-archive --archive "$OUT/$SOURCE_NAME" >/dev/null
release_tool verify-archive --archive "$OUT/payload.tar.gz" >/dev/null
python3 "$ROOT/scripts/tests/verify_rendered_installer.py" \
  --installer "$OUT/$RUN_NAME" --public-key-hex "$PUBLIC_HEX" \
  --expected-version "$VERSION" --expected-payload-sha "$PAYLOAD_SHA" >/dev/null
( cd "$OUT" && sha256sum -c SHA256SUMS >/dev/null )

cat > "$OUT/RELEASE-MANIFEST.txt" <<EOF
product: VGT GeDefense
version: $VERSION
channel: $(python3 -c "import sys;sys.path.insert(0,'$ROOT/scripts');import vgt_release_security as s;print(s.channel_for_version('$VERSION'))")
commit: $(git -C "$ROOT" rev-parse HEAD)
tree_clean: true
pqc_hybrid: $([[ $PQC_HYBRID_FLAG == 1 ]] && echo true || echo false)
release_key_sha256: $(python3 -c "import sys;sys.path.insert(0,'$ROOT/scripts');import vgt_release_security as s;print(s.sha256_bytes(bytes.fromhex('$PUBLIC_HEX')))")
source_archive: $SOURCE_NAME
installer: $RUN_NAME
signed_manifest: release-manifest.signed.json
signed_index: release-index.signed.json
sbom: sbom.spdx.json
provenance: build-provenance.json
external_blockers:
  - public CA code-signing identity
  - RFC3161 timestamp
  - CRL/OCSP revocation
  - externally anchored anti-rollback channel
EOF

printf 'Created and verified release assets in %s\n' "$OUT"
printf 'Installer SHA256: %s\n' "$(sha256sum "$OUT/$RUN_NAME" | awk '{print $1}')"
