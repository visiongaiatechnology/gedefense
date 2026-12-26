#!/usr/bin/env bash
# GeDefense Linux Rollback & Qt6/Systemlib-ABI Verification Utility
set -Eeuo pipefail

readonly BASE="/opt/vgt/gedefense"
readonly CURRENT="${BASE}/current"
readonly PREVIOUS="${BASE}/previous"
readonly SNAPSHOT_DIR="${GEDEFENSE_SNAPSHOT_DIR:-/var/lib/vgt/gedefense-snapshots}"
readonly PKGLIST_SNAPSHOT="${SNAPSHOT_DIR}/pre-gedefense-pkglist.txt"

log(){ printf '[gedefense-rollback] %s\n' "$*"; }
warn(){ printf '[gedefense-rollback] WARN: %s\n' "$*" >&2; }

stop_gedefense_units(){
  local unit
  for unit in "$@"; do
    systemctl is-active --quiet "$unit" 2>/dev/null || systemctl is-failed --quiet "$unit" 2>/dev/null || continue
    systemctl stop "$unit" 2>/dev/null || true
  done
}

snapshot_packages(){
  if command -v pacman >/dev/null 2>&1; then
    if [[ -z ${GEDEFENSE_SNAPSHOT_DIR:-} && ${EUID:-0} -ne 0 ]]; then
      warn "Package snapshot requires root."
      exit 1
    fi
    umask 0077
    [[ ! -L $SNAPSHOT_DIR ]] || { warn "Refusing symlink snapshot directory: $SNAPSHOT_DIR"; exit 1; }
    if [[ ${EUID:-0} -eq 0 ]]; then
      install -d -o root -g root -m 0755 /var/lib/vgt
      install -d -o root -g root -m 0700 "$SNAPSHOT_DIR"
      [[ $(stat -c '%u:%g:%a' -- "$SNAPSHOT_DIR") == '0:0:700' ]] || {
        warn "Snapshot directory $SNAPSHOT_DIR has unsafe ownership/mode."
        exit 1
      }
    else
      install -d -m 0700 "$SNAPSHOT_DIR"
    fi
    [[ ! -L $PKGLIST_SNAPSHOT ]] || { warn "Refusing symlink snapshot target: $PKGLIST_SNAPSHOT"; exit 1; }
    local tmp_snapshot
    tmp_snapshot=$(mktemp -- "${SNAPSHOT_DIR}/pre-gedefense-pkglist.XXXXXXXXXX")
    pacman -Q > "$tmp_snapshot"
    chmod 0600 -- "$tmp_snapshot"
    mv -T -- "$tmp_snapshot" "$PKGLIST_SNAPSHOT"
    log "Saved pacman package snapshot to $PKGLIST_SNAPSHOT"
  else
    log "pacman not present; skipping Arch package snapshot."
  fi
}

check_abi(){
  local failures=0
  if command -v pacman >/dev/null 2>&1; then
    local qt6_base pkg ver
    qt6_base=$(pacman -Q qt6-base 2>/dev/null | awk '{print $2}' | cut -d- -f1 || true)
    if [[ -n $qt6_base ]]; then
      for pkg in qt6-svg qt6-tools qt6-declarative qt6-wayland; do
        ver=$(pacman -Q "$pkg" 2>/dev/null | awk '{print $2}' | cut -d- -f1 || true)
        if [[ -n $ver && $ver != "$qt6_base" ]]; then
          warn "Qt6 ABI version skew detected: qt6-base=${qt6_base} vs ${pkg}=${ver} (Qt_6_PRIVATE_API breaks on patch mismatches; run 'sudo pacman -Syu')"
          failures=$((failures + 1))
        fi
      done
    fi
  fi
  if command -v ldd >/dev/null 2>&1; then
    local bin
    for bin in /usr/bin/sddm /usr/bin/kwin_wayland /usr/local/bin/gedefense-tray "${CURRENT}/bin/gedefense-control" "${CURRENT}/bin/gedefense-access"; do
      [[ -x $bin ]] || continue
      if ldd "$bin" 2>/dev/null | grep -q 'not found'; then
        warn "Missing dynamic library dependency in ${bin}:"
        ldd "$bin" 2>/dev/null | grep 'not found' >&2 || true
        failures=$((failures + 1))
      fi
    done
  fi
  if (( failures == 0 )); then
    log "Qt6/Systemlib ABI check PASS (no missing libraries or Qt6 version skew detected)."
    return 0
  fi
  warn "Qt6/Systemlib ABI check detected ${failures} issue(s); remediate before rebooting."
  return 1
}

perform_rollback(){
  [[ ${EUID:-0} -eq 0 ]] || { warn "Rollback requires root."; exit 1; }
  [[ -L $PREVIOUS && -d $PREVIOUS ]] || { warn "No previous release symlink found at $PREVIOUS."; exit 1; }
  local prev_target
  prev_target=$(readlink -f -- "$PREVIOUS")
  log "Rolling back GeDefense current release -> $prev_target"
  stop_gedefense_units gedefense-access.service gedefense-observe.service gedefense-control.service gedefense-capture-helper.service gedefense-core.service gedefense-cell-helper.service
  ln -sfn -- "$prev_target" "$CURRENT"
  systemctl daemon-reload
  systemctl start gedefense-bpffs.service gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service || true
  log "Rollback complete."
  check_abi || true
}

usage(){
  cat <<'USAGE'
Usage: rollback-gedefense.sh [--snapshot | --check-abi | --rollback]
  --snapshot   Capture current pacman package versions before install/upgrade
  --check-abi  Verify full Qt6 upstream version consistency (incl. patch) and ldd shared libraries
  --rollback   Stop active units cleanly and switch /opt/vgt/gedefense/current -> previous
USAGE
}

case ${1:-} in
  --snapshot) snapshot_packages ;;
  --check-abi) check_abi ;;
  --rollback) perform_rollback ;;
  -h|--help|'') usage ;;
  *) usage >&2; exit 2 ;;
esac
