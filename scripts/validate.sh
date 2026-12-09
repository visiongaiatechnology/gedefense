#!/usr/bin/env bash
set -Eeuo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$ROOT"
tmpdir=$(mktemp -d)
trap 'rm -rf -- "$tmpdir"' EXIT
make test >"$tmpdir/test.log" 2>&1 & p_test=$!
(
  bash -n scripts/oneclick-installer-header.sh
  bash -n integration/linux/gedefense-app integration/linux/gedefense-ensure-ready
  python3 scripts/validate-linux-integration.py
  python3 scripts/validate-github-release.py
) >"$tmpdir/static.log" 2>&1 & p_static=$!
rc=0
wait "$p_test" || rc=$?
cat "$tmpdir/test.log"
wait "$p_static" || rc=$?
cat "$tmpdir/static.log"
if (( rc != 0 )); then exit "$rc"; fi
make test-race
printf 'GeDefense source validation passed.\n'
