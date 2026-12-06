#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
#
# Normalize the release Ed25519 public key from a build environment value to the
# canonical 64 lowercase hex characters used by the compile-time updater trust
# pins (-ldflags -X ...PinnedReleasePublicKeyHex=<hex>).
#
# Accepted forms (strict, fail closed on anything else):
#   * 64 hex characters (case-insensitive);
#   * canonical Base64 of a 32-byte Ed25519 public key (standard or URL alphabet,
#     padded or raw);
#   * a path to a regular non-symlink file containing either the raw 32 bytes or
#     one of the textual forms above.
#
# Usage: scripts/release-public-key-hex.sh active|overlap
#   active  reads RELEASE_SIGNING_PUBLIC_KEY
#   overlap reads RELEASE_SIGNING_OVERLAP_PUBLIC_KEY
#
# Unset/empty input prints nothing and exits 0 (release builds without an
# explicit pin use the repository default anchor). Invalid input exits 2 with a
# diagnostic; it is never silently ignored.
set -Eeuo pipefail
umask 0077

mode=${1:-}
case "$mode" in
  active) variable=RELEASE_SIGNING_PUBLIC_KEY ;;
  overlap) variable=RELEASE_SIGNING_OVERLAP_PUBLIC_KEY ;;
  -h|--help)
    sed -n '2,26p' "${BASH_SOURCE[0]}"
    exit 0
    ;;
  *)
    echo "usage: $0 active|overlap" >&2
    exit 2
    ;;
esac

value=${!variable:-}
if [[ -z ${value//[[:space:]]/} ]]; then
  exit 0
fi

python3 - "$mode" "$value" <<'PY'
import base64
import os
import pathlib
import sys

mode, value = sys.argv[1], sys.argv[2]
label = "RELEASE_SIGNING_PUBLIC_KEY" if mode == "active" else "RELEASE_SIGNING_OVERLAP_PUBLIC_KEY"
KEY_BYTES = 32


def fail(message):
    print(f"release-public-key-hex: {label}: {message}", file=sys.stderr)
    raise SystemExit(2)


def decode_text(text):
    compact = "".join(text.split())
    if not compact:
        return None
    if len(compact) == KEY_BYTES * 2:
        try:
            raw = bytes.fromhex(compact)
        except ValueError:
            raw = None
        if raw is not None:
            return raw
    for decoder in (
        base64.b64decode,
        base64.urlsafe_b64decode,
    ):
        for candidate in (compact, compact + "=" * ((4 - len(compact) % 4) % 4)):
            try:
                raw = decoder(candidate, validate=True)
            except Exception:
                continue
            if len(raw) == KEY_BYTES:
                return raw
    return None


raw = None
path = pathlib.Path(value)
try:
    info = os.lstat(path)
except OSError:
    info = None
if info is not None:
    if not os.path.isfile(path) or os.path.islink(path):
        fail("key path must be a regular non-symlink file")
    blob = path.read_bytes()
    if len(blob) == KEY_BYTES:
        raw = blob
    else:
        try:
            raw = decode_text(blob.decode("utf-8", errors="strict"))
        except UnicodeDecodeError:
            raw = None
else:
    raw = decode_text(value)

if raw is None or len(raw) != KEY_BYTES:
    fail("value is not a 32-byte Ed25519 public key (accepts 64 hex, Base64, or a key file)")
print(raw.hex())
PY
