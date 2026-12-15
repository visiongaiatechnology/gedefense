#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
# Local equivalent of the CI supply-chain gate. Runs the release-security unit
# tests, offline positive/negative CLI rehearsals (keygen, sign/verify, tamper
# rejection, downgrade rejection, content gate) and the shell regression tests
# from scripts/tests.
#
# SKIP contract: this script is also executed inside published source packages.
# Those intentionally contain no .git directory and no prebuilt cross-check
# binary, so every check that needs git HEAD metadata, a Go control binary or
# git+ssh-keygen is reported as an explicit "SKIP:" line with its concrete
# reason - never as PASS. Executed checks must all pass; the script exits 0
# with documented SKIPs, or non-zero on the first real failure. Run it inside a
# real git checkout (optionally with GEDEFENSE_CONTROL_BINARY pointing at a
# built gedefense-control) for the complete gate.
set -Eeuo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)
PYTHON=${PYTHON:-python3}
allow_missing_dist=0
for arg in "$@"; do
  case "$arg" in
    --allow-missing-dist) allow_missing_dist=1 ;;
    *) echo "FAIL: unknown option $arg" >&2; exit 2 ;;
  esac
done

work=$(mktemp -d "${TMPDIR:-/tmp}/vgt-release-tests.XXXXXX")
cleanup(){ rm -rf -- "$work"; }
trap cleanup EXIT

skips=0
skip(){ printf 'SKIP: %s\n' "$*"; skips=$((skips + 1)); }

# A published source package has no .git; the release rehearsals below are
# git-bound (HEAD tree and commit metadata) and are skipped in that case.
have_git=0
if command -v git >/dev/null 2>&1 && git -C "$ROOT" rev-parse --verify HEAD >/dev/null 2>&1; then
  have_git=1
fi

# Launch long-running independent checks concurrently and collect their logs in order.
unittest_log="$work/unittest.log"
"$PYTHON" -m unittest discover -s "$ROOT/scripts/tests" -p 'test_*.py' -v >"$unittest_log" 2>&1 &
unittest_pid=$!

pack_log="$work/pack_verify.log"
pack_pid=""
if (( have_git == 1 )); then
  (
    "$PYTHON" "$ROOT/scripts/release-tool.py" pack-source --repo "$ROOT" --out-dir "$work/pack" --epoch 1785110400 --verify-twice --allow-dirty >"$work/pack.json"
    "$PYTHON" "$ROOT/scripts/release-tool.py" verify-archive --archive "$work/pack/VGT_GeDefense_V6_$(tr -d '\r\n' < "$ROOT/VERSION")_Source.zip" >/dev/null
    archive=$(find "$work/pack" -name '*_Source.zip' -print -quit)
    "$PYTHON" - "$archive" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    names = archive.namelist()
    assert names == sorted(names), "archive member order is not deterministic"
    assert not any("/control/webtools/" in name for name in names), "gitignored webtools data leaked"
    assert not any(name.endswith("/wsl-verify.sh") for name in names), "gitignored tooling leaked"
    assert any(name.endswith("/SOURCE-MANIFEST.sha256") for name in names), "source manifest missing"
print("PASS: archive contains tracked files only and is deterministic")
PY
  ) >"$pack_log" 2>&1 &
  pack_pid=$!
fi

echo "== unit tests =="
unittest_rc=0
wait "$unittest_pid" || unittest_rc=$?
cat "$unittest_log"
if (( unittest_rc != 0 )); then
  exit "$unittest_rc"
fi

# CHAIN-002/FIND-NEW-01: a working tree with prebuilt artifacts must ship one
# coherent V6.4.0/VGT4 dist tree and an updater whose --version is wired from
# VERSION (including the `make updater` path). A published source package has no
# dist/ and keeps its documented skip reason.
echo "== release public-key normalisation (task 28) =="
pin_helper="$ROOT/scripts/release-public-key-hex.sh"
if [[ -x $pin_helper ]]; then
  pin_work=$(mktemp -d "${TMPDIR:-/tmp}/vgt-pin-test.XXXXXX")
  pin_key_hex=$(printf '11%.0s' {1..32})
  pin_key_b64=$(python3 -c 'import base64; print(base64.b64encode(bytes.fromhex("11"*32)).decode())')
  printf '%s' "$pin_key_hex" > "$pin_work/release-public.key"
  if [[ $(RELEASE_SIGNING_PUBLIC_KEY="$pin_key_hex" "$pin_helper" active) != "$pin_key_hex" ]]; then
    echo "FAIL: hex release public key was not normalized" >&2; exit 1
  fi
  if [[ $(RELEASE_SIGNING_PUBLIC_KEY="$pin_key_b64" "$pin_helper" active) != "$pin_key_hex" ]]; then
    echo "FAIL: base64 release public key was not normalized" >&2; exit 1
  fi
  if [[ $(RELEASE_SIGNING_PUBLIC_KEY="$pin_work/release-public.key" "$pin_helper" active) != "$pin_key_hex" ]]; then
    echo "FAIL: raw-key file path was not normalized" >&2; exit 1
  fi
  if [[ $(RELEASE_SIGNING_OVERLAP_PUBLIC_KEY="$pin_key_hex" "$pin_helper" overlap) != "$pin_key_hex" ]]; then
    echo "FAIL: overlap release public key was not normalized" >&2; exit 1
  fi
  if RELEASE_SIGNING_PUBLIC_KEY="not-a-valid-key" "$pin_helper" active >/dev/null 2>&1; then
    echo "FAIL: invalid release public key was silently accepted" >&2; exit 1
  fi
  rm -rf "$pin_work"
  echo "PASS: release public-key normalisation (hex/base64/path, invalid fail-closed)"
else
  echo "FAIL: missing scripts/release-public-key-hex.sh" >&2
  exit 1
fi

echo "== dist coherence + updater version (CHAIN-002/FIND-NEW-01) =="
release_version=$(tr -d '\r\n' < "$ROOT/VERSION")
if [[ -d $ROOT/dist ]]; then
  dist_args=()
  if command -v make >/dev/null 2>&1 && command -v go >/dev/null 2>&1; then
    dist_args+=(--verify-make-updater)
  fi
  bash "$ROOT/scripts/verify-dist-consistency.sh" "${dist_args[@]}"
  if [[ ! -x $ROOT/dist/gedefense-updater ]]; then
    echo "FAIL: dist/gedefense-updater is missing or not executable" >&2
    exit 1
  fi
  updater_version=$("$ROOT/dist/gedefense-updater" --version 2>&1 || true)
  if [[ $updater_version != "gedefense-updater $release_version" ]]; then
    echo "FAIL: dist/gedefense-updater --version is '$updater_version', expected 'gedefense-updater $release_version'" >&2
    exit 1
  fi
  echo "PASS: dist is coherent at $release_version and gedefense-updater reports $release_version"
elif [[ $allow_missing_dist -eq 1 ]]; then
  skip "dist/ absent before pre-build supply-chain gate (--allow-missing-dist); release-artifacts validates coherent dist/"
elif [[ -d $ROOT/.git ]]; then
  echo "FAIL: working tree has dist/ absent; run 'make go gateway updater rust' before the release gate" >&2
  exit 1
else
  skip "dist/ absent in a published source package; no prebuilt artifacts to cross-check"
fi

if (( have_git == 1 )); then
  echo "== keygen + sign + verify (offline rehearsal on clean git fixture) =="
  clean_repo="$work/clean-repo"
  mkdir -p "$clean_repo/control" "$clean_repo/gateway" "$clean_repo/rust"
  cp "$ROOT/VERSION" "$clean_repo/VERSION"
  cp "$ROOT/TOOLCHAINS.lock" "$clean_repo/TOOLCHAINS.lock"
  cp "$ROOT/Makefile" "$clean_repo/Makefile"
  cp "$ROOT/control/go.mod" "$clean_repo/control/go.mod"
  cp "$ROOT/gateway/go.mod" "$clean_repo/gateway/go.mod"
  cp "$ROOT/rust/Cargo.lock" "$clean_repo/rust/Cargo.lock"
  git -C "$clean_repo" init -q
  git -C "$clean_repo" config user.email "release-test@example.invalid"
  git -C "$clean_repo" config user.name "Release Test"
  git -C "$clean_repo" add -A
  git -C "$clean_repo" commit -q -m "clean fixture"

  "$PYTHON" "$ROOT/scripts/release-tool.py" keygen --out "$work/keys" >/dev/null
  "$PYTHON" "$ROOT/scripts/release-tool.py" gate-tree --repo "$ROOT" >/dev/null
  "$PYTHON" "$ROOT/scripts/release-tool.py" gate-tree --repo "$clean_repo" --require-clean >/dev/null

  mkdir -p "$work/artifacts"
  for name in gedefense-control gedefense-core gedefense-ebpf; do
    printf 'release fixture %s\n' "$name" > "$work/artifacts/$name"
  done
  printf '{"spdxVersion":"SPDX-2.3"}\n' > "$work/artifacts/sbom.spdx.json"
  printf '{"schema":"vgt.gedefense.build-provenance.v1"}\n' > "$work/artifacts/build-provenance.json"
  printf 'signed payload fixture\n' > "$work/artifacts/payload.tar.gz"

  SOURCE_DATE_EPOCH=1785110400 "$PYTHON" "$ROOT/scripts/release-tool.py" sign-go-manifest \
    --repo "$clean_repo" --artifact-dir "$work/artifacts" --out "$work/artifacts/release-manifest.signed.json" \
    --private-key "$work/keys/release-private.key" >/dev/null
  TOOLCHAINS=$("$PYTHON" "$ROOT/scripts/release-tool.py" toolchains --repo "$clean_repo")
  SOURCE_DATE_EPOCH=1785110400 "$PYTHON" "$ROOT/scripts/release-tool.py" verify-manifest \
    --manifest "$work/artifacts/release-manifest.signed.json" --pubkey "$work/keys/release-public.key" \
    --expected-version "$(tr -d '\r\n' < "$clean_repo/VERSION")" --toolchains-json "$TOOLCHAINS" \
    --artifact-dir "$work/artifacts" >/dev/null

  SOURCE_DATE_EPOCH=1785110400 "$PYTHON" "$ROOT/scripts/release-tool.py" sign-index \
    --repo "$clean_repo" --artifacts-dir "$work/artifacts" --out "$work/artifacts/release-index.signed.json" \
    --private-key "$work/keys/release-private.key" >/dev/null
  "$PYTHON" "$ROOT/scripts/release-tool.py" verify-release \
    --dir "$work/artifacts" --pubkey "$work/keys/release-public.key" \
    --expected-version "$(tr -d '\r\n' < "$clean_repo/VERSION")" --require-manifest --check-manifests-artifacts >/dev/null
  echo "PASS: signed manifest + signed index verify (with artifact-dir binding)"

  echo "== negative: closed PQC legacy window rejects Ed25519-only manifest & index =="
  if GEDEFENSE_PQC_LEGACY_VERIFY=0 "$PYTHON" "$ROOT/scripts/release-tool.py" verify-manifest \
      --manifest "$work/artifacts/release-manifest.signed.json" --pubkey "$work/keys/release-public.key" \
      --expected-version "$(tr -d '\r\n' < "$clean_repo/VERSION")" >/dev/null 2>&1; then
    echo "FAIL: closed legacy window accepted Ed25519-only manifest" >&2
    exit 1
  fi
  if GEDEFENSE_PQC_LEGACY_VERIFY=0 "$PYTHON" "$ROOT/scripts/release-tool.py" verify-index \
      --index "$work/artifacts/release-index.signed.json" --pubkey "$work/keys/release-public.key" \
      --expected-version "$(tr -d '\r\n' < "$clean_repo/VERSION")" >/dev/null 2>&1; then
    echo "FAIL: closed legacy window accepted Ed25519-only index" >&2
    exit 1
  fi
  echo "PASS: closed PQC legacy window rejects legacy-only manifest and index"

  echo "== negative: untracked Go source file fails provenance/clean-tree gates (FIND-007) =="
  printf 'package main\nfunc rogue() {}\n' > "$clean_repo/control/untracked_rogue.go"
  if "$PYTHON" "$ROOT/scripts/release-tool.py" gate-tree --repo "$clean_repo" --require-clean >/dev/null 2>&1; then
    echo "FAIL: gate-tree --require-clean accepted untracked Go source file" >&2
    exit 1
  fi
  if SOURCE_DATE_EPOCH=1785110400 "$PYTHON" "$ROOT/scripts/release-tool.py" sign-go-manifest \
      --repo "$clean_repo" --artifact-dir "$work/artifacts" --out "$work/rogue-manifest.json" \
      --private-key "$work/keys/release-private.key" >/dev/null 2>&1; then
    echo "FAIL: sign-go-manifest signed from repo with untracked Go source file" >&2
    exit 1
  fi
  if SOURCE_DATE_EPOCH=1785110400 "$PYTHON" "$ROOT/scripts/release-tool.py" sign-index \
      --repo "$clean_repo" --artifacts-dir "$work/artifacts" --out "$work/rogue-index.json" \
      --private-key "$work/keys/release-private.key" >/dev/null 2>&1; then
    echo "FAIL: sign-index signed from repo with untracked Go source file" >&2
    exit 1
  fi
  rm -f "$clean_repo/control/untracked_rogue.go"
  echo "PASS: untracked Go source file rejected by clean-tree and signing gates"

  echo "== negative: tampered payload must be rejected =="
  printf 'tampered\n' >> "$work/artifacts/payload.tar.gz"
  if "$PYTHON" "$ROOT/scripts/release-tool.py" verify-release --dir "$work/artifacts" --pubkey "$work/keys/release-public.key" >/dev/null 2>&1; then
    echo "FAIL: tampered release directory was accepted" >&2
    exit 1
  fi
  printf 'signed payload fixture\n' > "$work/artifacts/payload.tar.gz"
  echo "PASS: tampering rejected (fail closed)"

  echo "== negative: unsigned / foreign index must be rejected =="
  "$PYTHON" "$ROOT/scripts/release-tool.py" keygen --out "$work/other-keys" >/dev/null
  if "$PYTHON" "$ROOT/scripts/release-tool.py" verify-release --dir "$work/artifacts" --pubkey "$work/other-keys/release-public.key" >/dev/null 2>&1; then
    echo "FAIL: release verified with a foreign public key" >&2
    exit 1
  fi
  echo "PASS: foreign key rejected"
else
  echo "== keygen + sign + verify (offline rehearsal) =="
  skip "signed manifest/index rehearsal needs git HEAD metadata; no git repository at $ROOT"
  echo "== negative: tampered payload / foreign key must be rejected =="
  skip "tamper/foreign-key negatives replay the signed rehearsal artifacts (needs git HEAD metadata)"
fi

echo "== anti-rollback / version monotonicity =="
"$PYTHON" "$ROOT/scripts/release-tool.py" version-guard --candidate 5.0.0 --installed 5.0.0-beta.1 >/dev/null
if "$PYTHON" "$ROOT/scripts/release-tool.py" version-guard --candidate 5.0.0-beta.1 --installed 5.0.0 >/dev/null 2>&1; then
  echo "FAIL: downgrade was accepted" >&2
  exit 1
fi
if "$PYTHON" "$ROOT/scripts/release-tool.py" version-guard --candidate 5.0.0-beta.1 --installed 5.0.0 --allow-downgrade >/dev/null 2>&1; then
  : # explicit recovery is allowed
else
  echo "FAIL: explicit recovery downgrade was rejected" >&2
  exit 1
fi
if "$PYTHON" "$ROOT/scripts/release-tool.py" version-guard --candidate 5.0.0-beta.1 --floor 5.0.0 --allow-downgrade >/dev/null 2>&1; then
  echo "FAIL: candidate below the release floor was accepted" >&2
  exit 1
fi
echo "PASS: upgrades accepted, downgrades/floor violations rejected"

echo "== content gate: FORBIDDEN_MARKERS detects a synthetic leak =="
mkdir -p "$work/gate"
printf 'clean\n' > "$work/gate/clean.txt"
"$PYTHON" - "$work/gate" "$ROOT" <<'PY'
import sys
sys.path.insert(0, sys.argv[2] + "/scripts")
import vgt_release_security as security
from pathlib import Path
root = Path(sys.argv[1])
(root / "leak.txt").write_bytes(b"prefix" + security.FORBIDDEN_MARKERS[0] + b"suffix")
try:
    security.scan_tree_markers(root)
except security.GateError:
    print("PASS: synthetic forbidden marker rejected")
    raise SystemExit(0)
raise SystemExit("FAIL: marker gate accepted a leak")
PY

if (( have_git == 1 )); then
  echo "== deterministic packaging: two builds byte-identical =="
  pack_rc=0
  wait "$pack_pid" || pack_rc=$?
  cat "$pack_log"
  if (( pack_rc != 0 )); then
    exit "$pack_rc"
  fi
else
  echo "== deterministic packaging: two builds byte-identical =="
  skip "deterministic source packaging needs the git-tracked HEAD tree (pack-source --verify-twice); no git repository at $ROOT"
fi

echo "== no release key inside the repository =="
if find "$ROOT" -path "$ROOT/.git" -prune -o \( -name 'release-private.key' -o -name '*.pem' -o -name '*.key' \) -print -quit | grep -q .; then
  echo "FAIL: release key material found inside the repository" >&2
  find "$ROOT" -path "$ROOT/.git" -prune -o \( -name 'release-private.key' -o -name '*.pem' -o -name '*.key' \) -print >&2
  exit 1
fi
echo "PASS: no release key material in the repository"

echo "== static FIND-003 gate: source bootstrap header =="
bootstrap_header="$ROOT/scripts/oneclick-source-bootstrap-header.sh"
[[ -f $bootstrap_header ]] || { echo "FAIL: missing $bootstrap_header" >&2; exit 1; }
bootstrap_failures=0
bootstrap_forbid(){
  local needle=$1 label=$2
  if grep -Fq -- "$needle" "$bootstrap_header"; then
    echo "FAIL: $label (found: $needle)" >&2
    bootstrap_failures=$((bootstrap_failures + 1))
  fi
}
bootstrap_require(){
  local needle=$1 label=$2
  grep -Fq -- "$needle" "$bootstrap_header" || {
    echo "FAIL: $label (missing: $needle)" >&2
    bootstrap_failures=$((bootstrap_failures + 1))
  }
}
# The source bootstrap hands off to the transactional full-stack installer and
# must enforce the 1770 root:gedefense state contract (FIND-010).
bootstrap_forbid 'install -d -o root -g root -m 0755 "$STATE_DIR"' "bootstrap resets \$STATE_DIR to root:root 0755"
bootstrap_forbid "'gedefense:gedefense:710'" "bootstrap still accepts weak 0710 gedefense:gedefense state contract"
bootstrap_require "'root:gedefense:1770'" "bootstrap no longer asserts the 1770 root:gedefense state contract"
bootstrap_forbid '.tmp.$$' "predictable shell temp file name remains in the bootstrap"
bootstrap_forbid 'with_name(target.name + f".tmp.{os.getpid()}")' "predictable PID-based release-floor temp path remains in the bootstrap"
bootstrap_require 'tempfile.mkstemp' "release floor is not written through an O_EXCL temp file"
bootstrap_require "'root:root:600'" "release floor owner/mode is not verified after persistence"
bootstrap_forbid 'chown root:root "$FLOOR_FILE" 2>/dev/null || true' "release floor chown errors are swallowed (fail open)"
if (( bootstrap_failures > 0 )); then
  echo "FAIL: source bootstrap FIND-003 gate ($bootstrap_failures finding(s))" >&2
  exit 1
fi
echo "PASS: source bootstrap FIND-003 gate (0710 state preserved, atomic 0600 release floor, fail closed)"

echo "== shell regression tests (offline) =="
run_shell_test(){
  local name=$1 log rc
  shift
  log="$work/$name.log"
  set +e
  "$@" >"$log" 2>&1
  rc=$?
  set -e
  cat "$log"
  if (( rc != 0 )); then
    echo "FAIL: $name exited with status $rc" >&2
    exit 1
  fi
  # A test may declare its own defined SKIP (e.g. key rotation without .git).
  # That is never counted as PASS.
  if grep -Eq '(^|[^A-Za-z])SKIPPED([^A-Za-z]|$)' "$log"; then
    skip "$name reported a defined SKIP (nothing was verified; see output above)"
  else
    echo "PASS: $name (exit 0)"
  fi
}

echo "-- syntax: shell regression scripts"
for shell_test in \
  test_verify_release_toolchains.sh test_sca_gate_status.sh check_installer_templates.sh \
  key_rotation_rehearsal.sh go_manifest_crosscheck.sh tag_signing_rehearsal.sh; do
  bash -n "$ROOT/scripts/tests/$shell_test"
done
# AP 2: packaging regression test for the scoped AIDE canary exclusion helper.
bash -n "$ROOT/packaging/tests/aide-canary-exclusion-test.sh"
echo "PASS: bash -n for all shell regression scripts"

shell_jobs=()
launch_shell_test(){
  local name=$1
  shift
  local log="$work/$name.log"
  "$@" >"$log" 2>&1 &
  shell_jobs+=("$name:$!")
}
collect_shell_tests(){
  local entry name pid log rc
  for entry in "${shell_jobs[@]}"; do
    name=${entry%%:*}
    pid=${entry##*:}
    log="$work/$name.log"
    rc=0
    wait "$pid" || rc=$?
    cat "$log"
    if (( rc != 0 )); then
      echo "FAIL: $name exited with status $rc" >&2
      exit 1
    fi
    if grep -Eq '(^|[^A-Za-z])SKIPPED([^A-Za-z]|$)' "$log"; then
      skip "$name reported a defined SKIP (nothing was verified; see output above)"
    else
      echo "PASS: $name (exit 0)"
    fi
  done
}

launch_shell_test test_verify_release_toolchains.sh bash "$ROOT/scripts/tests/test_verify_release_toolchains.sh"
launch_shell_test test_sca_gate_status.sh bash "$ROOT/scripts/tests/test_sca_gate_status.sh"
launch_shell_test check_installer_templates.sh bash "$ROOT/scripts/tests/check_installer_templates.sh"
launch_shell_test key_rotation_rehearsal.sh bash "$ROOT/scripts/tests/key_rotation_rehearsal.sh"
# AP 2: offline AIDE canary exclusion behavior (staged root, no root required).
launch_shell_test aide-canary-exclusion-test.sh bash "$ROOT/packaging/tests/aide-canary-exclusion-test.sh"

# go_manifest_crosscheck.sh needs an executable control binary (CI builds it
# with `make go`) and git metadata for its signed-index phase. Both are absent
# in a published source package; an operator can opt in via the environment.
control_binary=${GEDEFENSE_CONTROL_BINARY:-}
if [[ -z $control_binary ]]; then
  for candidate in "$ROOT/dist/gedefense-control" "$ROOT/control/gedefense-control"; do
    if [[ -x $candidate ]]; then
      control_binary=$candidate
      break
    fi
  done
fi
crosscheck_launched=0
if [[ -n $control_binary && -x $control_binary && $have_git == 1 ]] && command -v openssl >/dev/null 2>&1; then
  launch_shell_test go_manifest_crosscheck.sh bash "$ROOT/scripts/tests/go_manifest_crosscheck.sh" --control-binary "$control_binary"
  crosscheck_launched=1
fi

# tag_signing_rehearsal.sh clones the repository and therefore needs a real
# git checkout plus ssh-keygen; a published source package cannot run it.
tag_launched=0
if (( have_git == 1 )) && command -v ssh-keygen >/dev/null 2>&1; then
  launch_shell_test tag_signing_rehearsal.sh bash "$ROOT/scripts/tests/tag_signing_rehearsal.sh"
  tag_launched=1
fi

collect_shell_tests

if (( crosscheck_launched == 0 )); then
  echo "== go_manifest_crosscheck.sh =="
  if [[ -n $control_binary && -x $control_binary ]]; then
    skip "Go/Python/OpenSSL manifest interoperability needs git HEAD metadata (no git repository at $ROOT)"
  elif command -v openssl >/dev/null 2>&1; then
    skip "Go/Python/OpenSSL manifest interoperability needs an executable gedefense-control build (set GEDEFENSE_CONTROL_BINARY)"
  else
    skip "Go/Python/OpenSSL manifest interoperability needs openssl and an executable gedefense-control build"
  fi
fi

if (( tag_launched == 0 )); then
  echo "== tag_signing_rehearsal.sh =="
  skip "signed-tag rehearsal needs a real git checkout (it clones $ROOT) and ssh-keygen"
fi

echo
if (( skips > 0 )); then
  printf 'DOCUMENTED SKIPS: %d (see SKIP lines above; no check was silently counted as PASS)\n' "$skips"
  echo "ALL EXECUTED LOCAL RELEASE-SECURITY CHECKS PASSED"
else
  echo "ALL LOCAL RELEASE-SECURITY CHECKS PASSED"
fi
