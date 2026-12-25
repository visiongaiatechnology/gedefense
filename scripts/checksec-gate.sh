#!/usr/bin/env bash
# GF-009 (Welle 7) - ELF hardening gate for the shipped userland Go daemons.
#
# Verifies gedefense-control and gedefense-access are PIE, Full RELRO, NX and
# stripped (checksec: pie=yes, relro=full, nx=yes, symbols=no). canary and
# fortify_source are reported but not required for Go binaries.
#
# Usage: scripts/checksec-gate.sh [--no-build] [--dist DIR] [--checksec PATH]
#
#   --no-build       verify the binaries already present in DIST (CI: the
#                    previous step built them with the canonical Makefile).
#   --dist DIR       binary directory (default: <repo>/dist).
#   --checksec PATH  checksec command or script. Defaults to CHECKSEC, then
#                    `checksec` from PATH. A checksec version is pinned in CI
#                    (Ubuntu 24.04 package checksec=2.6.0-2); the local
#                    security-lab/redhard-gedefense/artifacts/checksec (2.5.0)
#                    also produces the same JSON. A missing checksec is a hard
#                    failure: this gate never degrades to flag assertions.
#
# The script builds with `make go gateway` unless --no-build is given, runs
# checksec's JSON report, independently cross-checks the ELF mechanics with
# readelf (ET_DYN, DF_1_PIE, BIND_NOW/NOW, PT_GNU_RELRO covering .got/.dynamic,
# non-executable GNU_STACK, no .symtab) and smoke-tests both binaries
# (--version matches VERSION, -h works, the cgo gateway hashes via libargon2).
#
# Exit status: 0 = PASS, non-zero = gate or setup failure.
set -Eeuo pipefail
umask 022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
DIST="$ROOT/dist"
CHECKSEC=${CHECKSEC:-}
DO_BUILD=1

usage() {
  sed -n '2,26p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//'
}

die() {
  echo "checksec-gate: FAIL: $*" >&2
  exit 1
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --no-build) DO_BUILD=0; shift ;;
    --dist)
      [[ $# -ge 2 ]] || die "--dist requires a directory"
      DIST=$2; shift 2 ;;
    --checksec)
      [[ $# -ge 2 ]] || die "--checksec requires a path or command"
      CHECKSEC=$2; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "checksec-gate: unknown argument: $1" >&2; exit 2 ;;
  esac
done

command -v python3 >/dev/null 2>&1 || die "python3 is required"
command -v readelf >/dev/null 2>&1 || die "readelf (binutils) is required"
command -v timeout >/dev/null 2>&1 || die "timeout (coreutils) is required"

# Resolve checksec: explicit path/command, CHECKSEC, then PATH.
if [[ -z $CHECKSEC ]]; then
  if command -v checksec >/dev/null 2>&1; then
    CHECKSEC=$(command -v checksec)
  else
    die "checksec not found; install the pinned Ubuntu package (checksec=2.6.0-2) or pass --checksec PATH"
  fi
fi
if [[ -f $CHECKSEC ]]; then
  if [[ -x $CHECKSEC ]]; then
    CHECK=( "$CHECKSEC" )
  else
    CHECK=( bash "$CHECKSEC" )
  fi
elif command -v "$CHECKSEC" >/dev/null 2>&1; then
  CHECK=( "$CHECKSEC" )
else
  die "checksec executable not found: $CHECKSEC"
fi

TMP=$(mktemp -d "${TMPDIR:-/tmp}/gedefense-checksec-gate.XXXXXX")
cleanup() { rm -rf -- "$TMP"; }
trap cleanup EXIT

if [[ -f $ROOT/VERSION ]]; then
  VERSION=$(tr -d '\r\n' < "$ROOT/VERSION")
else
  die "VERSION file missing: $ROOT/VERSION"
fi
[[ -n $VERSION ]] || die "VERSION is empty"

if [[ $DO_BUILD -eq 1 ]]; then
  command -v make >/dev/null 2>&1 || die "make is required to build the gate targets"
  echo "== building hardened Go daemons: make go gateway =="
  ( cd "$ROOT" && make go gateway )
fi

[[ -d $DIST ]] || die "dist directory does not exist: $DIST (run without --no-build or build first)"
DIST=$(cd "$DIST" && pwd -P)

for name in gedefense-control gedefense-access; do
  [[ -f $DIST/$name && -x $DIST/$name ]] || die "missing built binary: $DIST/$name (run 'make go gateway' or the gate without --no-build)"
done

CHECK_VERSION=$("${CHECK[@]}" --version 2>/dev/null | head -n 1 || true)
[[ -n $CHECK_VERSION ]] || die "checksec --version produced no output (${CHECK[*]})"
echo "== ${CHECK_VERSION} =="
echo "== artifacts: $DIST (VERSION $VERSION) =="

for name in gedefense-control gedefense-access; do
  bin="$DIST/$name"
  json="$TMP/$name.checksec.json"
  err="$TMP/$name.checksec.err"
  if ! "${CHECK[@]}" --format=json --file="$bin" >"$json" 2>"$err"; then
    die "checksec failed for $name: $(tr '\n' ' ' < "$err")"
  fi

  # checksec JSON + independent readelf cross-check for the same binary.
  # The JSON is authoritative for the four required properties; the readelf
  # checks prove the mechanism (PIE flags, BIND_NOW, RELRO coverage, stripped)
  # so the result is not a bare flag claim.
  python3 - "$name" "$bin" "$json" <<'PY'
import json
import re
import subprocess
import sys
from pathlib import Path

name, binary, checksec_json = sys.argv[1:4]


def fail(message):
    raise SystemExit(f"checksec-gate: FAIL: {name}: {message}")


try:
    data = json.loads(Path(checksec_json).read_text(encoding="utf-8"))
except Exception as exc:  # noqa: BLE001 - fail closed on any unreadable report
    fail(f"checksec JSON unreadable: {exc}")
if not isinstance(data, dict) or len(data) != 1:
    fail("unexpected checksec JSON shape (expected exactly one file record)")
entry_key, record = next(iter(data.items()))
if not isinstance(record, dict):
    fail("unexpected checksec JSON record")
if Path(str(entry_key)).name != name:
    fail(f"checksec report is for a different file: {entry_key!r}")

required = {"pie": "yes", "relro": "full", "nx": "yes", "symbols": "no"}
violations = [
    f"{key}={record.get(key)!r} (required {want!r})"
    for key, want in required.items()
    if record.get(key) != want
]
if violations:
    fail("checksec requirement not met: " + ", ".join(violations))


def readelf(*arguments):
    result = subprocess.run(
        ["readelf", *arguments, binary],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        fail(f"readelf {' '.join(arguments)} failed: {result.stderr.strip()}")
    return result.stdout


header = readelf("-hW")
dynamic = readelf("-dW")
segments = readelf("-lW")
sections = readelf("-SW")

if not re.search(r"^\s*Type:\s+DYN\b", header, re.MULTILINE):
    fail("ELF type is not ET_DYN (PIE)")

dynamic_lines = dynamic.splitlines()
bind_now = any(
    "BIND_NOW" in line and ("(FLAGS)" in line or "(BIND_NOW)" in line)
    for line in dynamic_lines
)
flags_1 = next((line for line in dynamic_lines if "(FLAGS_1)" in line), "")
if not bind_now:
    fail("dynamic section lacks BIND_NOW / DF_BIND_NOW")
if "NOW" not in flags_1:
    fail("dynamic FLAGS_1 lacks NOW (immediate binding)")
if "PIE" not in flags_1:
    fail("dynamic FLAGS_1 lacks PIE (DF_1_PIE)")

relro = None
stack_flags = None
has_interp = False
for line in segments.splitlines():
    parts = line.split()
    if not parts:
        continue
    if parts[0] == "INTERP":
        has_interp = True
    if parts[0] not in {"GNU_RELRO", "GNU_STACK"}:
        continue
    match = re.match(
        r"^\s*(GNU_RELRO|GNU_STACK)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+"
        r"(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+)\s+(.*?)\s+"
        r"(0x[0-9a-fA-F]+)\s*$",
        line,
    )
    if not match:
        fail(f"cannot parse program header: {line.strip()}")
    if match.group(1) == "GNU_RELRO":
        relro = (int(match.group(3), 16), int(match.group(6), 16))
    else:
        stack_flags = match.group(7).replace(" ", "")
if not has_interp:
    fail("no PT_INTERP segment (not a dynamically linked PIE executable)")
if relro is None:
    fail("no PT_GNU_RELRO segment")
if not stack_flags or "E" in stack_flags:
    fail(f"GNU_STACK is executable or unparsed (flags={stack_flags!r})")

sections_by_name = {}
for line in sections.splitlines():
    match = re.match(
        r"^\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"
        r"([0-9a-fA-F]+)\s+(\S+)",
        line,
    )
    if match:
        sections_by_name[match.group(1)] = {
            "type": match.group(2),
            "addr": int(match.group(3), 16),
            "size": int(match.group(5), 16),
        }
if ".symtab" in sections_by_name:
    fail("ELF still carries .symtab (not stripped)")

start, size = relro
end = start + size
covered = []
for section in (".got", ".got.plt", ".dynamic"):
    if section not in sections_by_name:
        continue
    info = sections_by_name[section]
    if info["size"] == 0:
        covered.append(section)
        continue
    if info["addr"] < start or info["addr"] + info["size"] > end:
        fail(
            f"{section} [0x{info['addr']:x}, +0x{info['size']:x}) is outside "
            f"PT_GNU_RELRO [0x{start:x}, 0x{end:x})"
        )
    covered.append(section)
if ".got" not in covered or ".dynamic" not in covered:
    fail("PT_GNU_RELRO coverage cannot be proven (.got/.dynamic missing)")

print(
    f"[PASS] {name}: checksec pie=yes relro=full nx=yes symbols=no "
    f"(canary={record.get('canary')}, fortify_source={record.get('fortify_source')})"
)
print(
    f"[PASS] {name}: readelf ET_DYN + DF_1_PIE/NOW + DF_BIND_NOW; "
    f"GNU_RELRO 0x{start:x}-0x{end:x} covers {', '.join(covered)}; "
    f"GNU_STACK={stack_flags}; no .symtab"
)
PY

  # Runtime smoke: the hardened binaries must actually start and keep their
  # version/CLI contract. The gateway additionally exercises its cgo libargon2
  # path (relocations are resolved eagerly with BIND_NOW).
  if ! version_out=$(timeout 20 "$bin" --version 2>"$TMP/$name.version.err"); then
    die "$name --version failed: $(tr '\n' ' ' < "$TMP/$name.version.err")"
  fi
  if [[ $name == gedefense-control ]]; then
    [[ $version_out == "$VERSION" ]] || die "control --version mismatch: got '$version_out', want '$VERSION'"
  else
    [[ $version_out == "${VERSION}-access" ]] || die "access --version mismatch: got '$version_out', want '${VERSION}-access'"
  fi
  if ! timeout 20 "$bin" -h >"$TMP/$name.help.out" 2>&1; then
    die "$name -h exited non-zero"
  fi
  grep -q 'Usage of ' "$TMP/$name.help.out" || die "$name -h printed no usage text"
  echo "[PASS] $name: --version=$version_out; -h ok"

  if [[ $name == gedefense-access ]]; then
    if ! hash_out=$(printf 'gedefense-checksec-gate-sentinel\n' | timeout 20 "$bin" --hash-password-stdin 2>"$TMP/$name.argon2.err"); then
      die "access --hash-password-stdin failed: $(tr '\n' ' ' < "$TMP/$name.argon2.err")"
    fi
    [[ $hash_out == *'argon2'* && ${#hash_out} -ge 40 ]] || die "access --hash-password-stdin did not return an argon2 hash"
    echo "[PASS] $name: cgo libargon2 hash-password smoke ok"
  fi
done

echo "ELF hardening gate: PASS (gedefense-control, gedefense-access: PIE, Full RELRO, NX, stripped; runtime smoke ok)"
