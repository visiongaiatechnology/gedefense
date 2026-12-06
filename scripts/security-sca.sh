#!/usr/bin/env bash
# STATUS: DIAMANT VGT SUPREME
# FIND-NEW-04 / supply-chain SCA wrapper: attempt a real scanner bootstrap, then
# run the evidence-based SCA gate (scripts/sca-gate.sh). There is no fake PASS:
#   * govulncheck: if absent on PATH, a single dev-only `go install` is attempted
#     with a bounded timeout when Go and network access are available;
#   * cargo audit: never built from source here (no long Rust build); if the
#     binary is absent the gate reports BLOCKED with the exact reason;
#   * every result is recorded in a JSON report; --strict turns a mandatory
#     BLOCKED scanner into a non-zero exit.
#
# This wrapper only bootstraps dev tools; it never adds a runtime dependency to
# the shipped product and never writes into the repository.
set -Eeuo pipefail
umask 0022

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
STRICT=0
REPORT=""
TIMEOUT=${VGT_SCA_BOOTSTRAP_TIMEOUT:-600}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --strict) STRICT=1 ;;
    --report) REPORT=${2:?--report requires a path}; shift ;;
    --timeout) TIMEOUT=${2:?--timeout requires seconds}; shift ;;
    -h|--help)
      sed -n '2,22p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vgt-security-sca.XXXXXX")
cleanup(){ rm -rf -- "$WORK"; }
trap cleanup EXIT
REPORT=${REPORT:-"$WORK/sca-report.json"}

echo "== SCA scanner bootstrap =="
BOOTSTRAP_TOOLS="$WORK/tools"
mkdir -p "$BOOTSTRAP_TOOLS"

govulncheck_state="already-installed"
if ! command -v govulncheck >/dev/null 2>&1; then
  govulncheck_state="blocked"
  if ! command -v go >/dev/null 2>&1; then
    echo "BLOCKED: govulncheck absent and Go toolchain not available for a dev-only go install"
  else
    echo "ATTEMPT: installing govulncheck via go install golang.org/x/vuln/cmd/govulncheck@latest (bounded ${TIMEOUT}s)"
    if ( cd "$ROOT/control" && GOBIN="$BOOTSTRAP_TOOLS" GOTOOLCHAIN=auto \
         timeout "$TIMEOUT" go install golang.org/x/vuln/cmd/govulncheck@latest ) >"$WORK/govulncheck-install.log" 2>&1; then
      if [[ -x $BOOTSTRAP_TOOLS/govulncheck ]]; then
        PATH="$BOOTSTRAP_TOOLS:$PATH"
        export PATH
        govulncheck_state="installed-now"
        echo "PASS: govulncheck installed into the temporary tool dir"
      else
        echo "BLOCKED: go install exited 0 but produced no govulncheck binary"
      fi
    else
      tail -5 "$WORK/govulncheck-install.log" >&2 || true
      echo "BLOCKED: govulncheck go install failed (network/proxy or module unavailable); see install log above"
    fi
  fi
else
  echo "PASS: govulncheck already available on PATH"
fi

if command -v cargo-audit >/dev/null 2>&1; then
  cargo_audit_state="already-installed"
  echo "PASS: cargo-audit already available on PATH"
else
  cargo_audit_state="blocked"
  echo "BLOCKED: cargo-audit not installed; security-sca.sh deliberately does not build it from source (long Rust build), so the Rust half stays BLOCKED/NOT_TESTED with this exact reason"
fi

echo "== evidence-based SCA gate (scripts/sca-gate.sh) =="
gate_rc=0
if (( STRICT == 1 )); then
  bash "$ROOT/scripts/sca-gate.sh" --strict --report "$REPORT" || gate_rc=$?
else
  bash "$ROOT/scripts/sca-gate.sh" --report "$REPORT" || gate_rc=$?
fi

echo "== bootstrap summary =="
printf 'govulncheck=%s\n' "$govulncheck_state"
printf 'cargo-audit=%s\n' "$cargo_audit_state"
if [[ -f $REPORT ]]; then
  python3 - "$REPORT" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1], encoding='utf-8'))
except (OSError, ValueError) as error:
    print(f"SCA report unreadable: {error}", file=sys.stderr)
    raise SystemExit(0)
print(f"sca status={report.get('status')} mandatory_blockers={report.get('mandatory_blockers')} failed_checks={report.get('failed_checks')}")
PY
fi

if (( gate_rc != 0 )); then
  echo "SECURITY-SCA: FAIL (gate exit $gate_rc)" >&2
  exit "$gate_rc"
fi
echo "SECURITY-SCA: no finding claimed as PASS while a mandatory scanner is blocked (see JSON status above)"
