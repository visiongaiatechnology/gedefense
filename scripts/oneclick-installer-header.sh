#!/usr/bin/env bash
# VGT GeDefense 6.4.5 Universal Linux One-Click Installer
set -Eeuo pipefail
umask 0077

readonly SETUP_VERSION="6.4.5"
readonly PRODUCT_VERSION="6.4.5"
readonly PAYLOAD_SHA256="__PAYLOAD_SHA256__"
readonly CONTROL_SHA256="__CONTROL_SHA256__"
readonly ACCESS_SHA256="__ACCESS_SHA256__"
# POINT 2: privileged ephemeral parser-cell helper (own root unit).
readonly HELPER_SHA256="__HELPER_SHA256__"
readonly RUST_STABLE_TOOLCHAIN="1.97.1"
readonly RUST_NIGHTLY_TOOLCHAIN="nightly-2026-07-16"
readonly BPF_LINKER_VERSION="0.10.3"
readonly BASE="/opt/vgt/gedefense"
readonly RELEASES="${BASE}/releases"
readonly RELEASE="${RELEASES}/${PRODUCT_VERSION}"
readonly CURRENT="${BASE}/current"
readonly PREVIOUS="${BASE}/previous"
readonly STATE="/var/lib/vgt/gedefense"
readonly QUARANTINE_DIR="${STATE}/quarantine"
readonly QUARANTINE_OBJECT_DIR="${QUARANTINE_DIR}/objects"
readonly CONFIG_DIR="/etc/vgt/gedefense"
readonly CONFIG_FILE="${CONFIG_DIR}/gedefense.toml"
readonly BASELINE_FILE="${CONFIG_DIR}/xdr-baseline.json"
readonly MALWARE_HASH_FILE="${CONFIG_DIR}/malware-hashes.sha256"
# The internet-facing gateway owns its own material and its own copy of the token, so that it can never
# read the trust root. These directories exist for that separation only.
readonly ACCESS_DIR="/etc/vgt/gedefense-access"
readonly ACCESS_STATE_PARENT="/var/lib/vgt/gedefense-access"
readonly ACCESS_STATE_DIR="${ACCESS_STATE_PARENT}/state"
readonly ACCESS_CREDENTIALS_DIR="${ACCESS_STATE_PARENT}/credentials"
readonly PASSWORD_FILE="${ACCESS_DIR}/access-password"
readonly TLS_DIR="${CONFIG_DIR}/tls"
readonly SECRETS_DIR="${CONFIG_DIR}/secrets"
readonly PQC_ROOT_KEYS_FILE="${CONFIG_DIR}/pqc-root-keys.json"
readonly CERT_FILE="${TLS_DIR}/access.crt"
readonly TLS_KEY_FILE="${TLS_DIR}/access.key"
readonly TOKEN_FILE="${ACCESS_STATE_PARENT}/dashboard.token"
readonly CORE_KEY_FILE="${SECRETS_DIR}/core-ipc.key"
readonly STORAGE_KEY_FILE="${SECRETS_DIR}/storage-master.key"
readonly XDR_KEY_FILE="${STATE}/xdr-log.key"
readonly RUNTIME_KEY_FILE="${STATE}/runtime-settings.key"
readonly SESSION_KEY_FILE="${ACCESS_STATE_DIR}/access-session.key"
# POINT 2 ephemeral parser cells (docs/POINT2-PARSER-CELLS.md §7): the root
# helper owns spawning/burning; control only orchestrates over VGTGC2.
readonly CELL_HELPER_KEY="${SECRETS_DIR}/cell-helper.key"
readonly PARSER_INPUTS_DIR="${STATE}/parser-inputs"
readonly PARSER_EXPORTS_DIR="${STATE}/parser-exports"
# T5 fix: untrusted export/import copy is owned by the unprivileged control
# plane; the helper never writes here (parser-exports stays root:gedefense).
readonly PARSER_IMPORTS_DIR="${STATE}/parser-imports"
readonly PARSER_BURN_LEDGER="${STATE}/parser-burn-ledger.jsonl"
readonly PARSER_PROFILE_FILE="${CONFIG_DIR}/parser-profiles.conf"
readonly PARSER_PROFILE_TEMPLATE="/usr/share/gedefense/parser-profiles.conf"
readonly CELL_HELPER_SOCKET="/run/vgt-gedefense/cell-helper.sock"
readonly CELL_HELPER_UNIT="gedefense-cell-helper.service"
CORE_SOCKET="/run/vgt-gedefense/core.sock"
readonly CAPTURE_HELPER_SOCKET="/run/vgt-gedefense-capture/capture.sock"
readonly CAPTURE_HELPER_UNIT="gedefense-capture-helper.service"
readonly POLICY_STATE_FILE="${STATE}/policy.json"
readonly POLICY_FLOOR_FILE="${STATE}/policy.json.floor"
readonly POLICY_LASTGOOD_FILE="${STATE}/policy.json.lastgood"
readonly RELEASE_QUALIFICATION_FILE="${STATE}/release-qualification.json"
readonly POLICY_PRIVATE_KEY_FILE="${STATE}/policy.ed25519"
readonly POLICY_PUBLIC_KEY_FILE="${STATE}/policy.ed25519.pub"
readonly INCIDENT_LOG_FILE="${STATE}/incidents.jsonl"
readonly INCIDENT_HEAD_FILE="${STATE}/incidents.jsonl.head"
readonly BEHAVIOR_FILE="${STATE}/behavior-profiles.json"
readonly RUNTIME_SETTINGS_FILE="${STATE}/runtime-settings.json"
readonly L7_RUNTIME_DIR="/run/vgt-gedefense-l7"
readonly L7_TMPFILES_CONFIG="/etc/tmpfiles.d/vgt-gedefense-l7.conf"
readonly PUBLIC_PORT_DEFAULT="9843"
readonly BACKEND_PORT="9844"
readonly LOG_FILE="/var/log/vgt-gedefense-install.log"
# AP 2 (v6.4.0): scoped AIDE canary exclusion. dailyaidecheck.service reads the
# Nemesis canary decoys and is then (correctly) frozen by
# CANARY_SUSPICIOUS_SYSTEM_ACCESS/FREEZE_EXECUTION; the managed rule excludes
# only /var/lib/vgt/gedefense/canaries from the AIDE scan. The access protection
# itself stays unchanged. The helper is installed for later repair/removal.
readonly AIDE_CANARY_HELPER="/usr/libexec/gedefense/gedefense-aide-canary-exclusion"
# FIND-002: root-owned O_NOFOLLOW credential copier used by the gateway unit's
# ExecStartPre. The signed payload carries it; the installer validates and
# installs it before any unit is enabled.
readonly ACCESS_SECRET_COPY="/usr/libexec/gedefense/gedefense-access-secret-copy"
# AP 6 B2: privileged A/B offline updater worker (systemd oneshot triggered by
# the staged *.vgtupdate queue; applies verified bundles and rolls back when the
# post-swap health gate fails).
readonly UPDATER_BIN="/usr/libexec/gedefense/gedefense-updater"
readonly SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
# Rendered by scripts/render-installer-header.py; unfilled placeholders fail closed.
readonly RELEASE_PUBKEY_HEX="__RELEASE_PUBKEY_HEX__"
readonly RELEASE_INDEX_B64="__RELEASE_INDEX_B64__"
readonly RELEASE_VERIFIER_B64="__RELEASE_VERIFIER_B64__"
readonly RELEASE_TRUST_MODE="__RELEASE_TRUST_MODE__"
readonly RELEASE_PQC_ROOT_KEYS_B64="__RELEASE_PQC_ROOT_KEYS_B64__"
readonly RELEASE_PQC_HYBRID="__RELEASE_PQC_HYBRID__"
readonly FLOOR_FILE="${STATE}/release-floor.json"

WORK=""
TRUST_WORK=""
PAYLOAD=""
BUILD_ROOT=""
CORE_BUILT_BIN=""
EBPF_BUILT_BIN=""
CELL_HELPER_BIN=""
BUILD_RUST_FROM_SOURCE=0
ALLOW_SYSTEM_UPGRADE="${GEDEFENSE_ALLOW_SYSTEM_UPGRADE:-0}"
ACTIVATING=0
BACKUP_DIR=""
OLD_CURRENT=""
OLD_OBSERVE_ACTIVE=0
OLD_ACCESS_ACTIVE=0
OLD_CORE_ACTIVE=0
OLD_CONTROL_ACTIVE=0
OLD_CAPTURE_HELPER_ACTIVE=0
OLD_BPFFS_ACTIVE=0
OLD_PREVIOUS=""
ARCHIVED_RELEASE=""
NEW_RELEASE_STAGED=0
OLD_STATE_LATCH=0
OLD_CONFIG_LATCH=0
PUBLIC_HOST=""
PUBLIC_PORT="${PUBLIC_PORT_DEFAULT}"
INTERFACE=""
MANAGEMENT_ALLOWLIST=""
ALLOW_DOWNGRADE=0
ENABLE_CHAMELEON=${GEDEFENSE_CHAMELEON:-0}
INSTALLED_VERSION=""
NEXT_FLOOR=""
EFFECTIVE_TRUST_MODE=""
PRE_UPGRADE_PHASE=""
PRE_UPGRADE_KERNEL_POLICY_STATE=""
PRE_UPGRADE_POLICY_QUARANTINED=0
PRE_UPGRADE_POLICY_ERROR=""
FINAL_RELEASE_PHASE="observe"
FINAL_PROTECTION_SUMMARY=""

log(){ printf '[%s] %s\n' "$(date -Is 2>/dev/null || date)" "$*" | tee -a "$LOG_FILE"; }
have(){ command -v "$1" >/dev/null 2>&1; }
cleanup(){ [[ -n ${WORK:-} && -d ${WORK:-} ]] && rm -rf -- "$WORK" || true; [[ -n ${TRUST_WORK:-} && -d ${TRUST_WORK:-} ]] && rm -rf -- "$TRUST_WORK" || true; }

backup_path(){
  local source=$1 name=$2
  if [[ -e $source || -L $source ]]; then
    cp -a -- "$source" "$BACKUP_DIR/$name"
  else
    : > "$BACKUP_DIR/${name}.absent"
  fi
}

restore_backup_path(){
  local target=$1 name=$2 parent
  rm -rf -- "$target"
  if [[ -e "$BACKUP_DIR/$name" || -L "$BACKUP_DIR/$name" ]]; then
    parent=$(dirname "$target")
    if [[ ! -d $parent ]]; then
      case "$target" in
        "$STATE"/*) install -d -m 1770 -o root -g gedefense "$parent" ;;
        "$ACCESS_DIR"/*) install -d -m 0750 -o gedefense-access -g gedefense-access "$parent" ;;
        "$ACCESS_CREDENTIALS_DIR"/*) install -d -m 0750 -o root -g gedefense-access "$parent" ;;
        "$ACCESS_STATE_DIR"/*) install -d -m 0700 -o gedefense-access -g gedefense-access "$parent" ;;
        "$ACCESS_STATE_PARENT"/*) install -d -m 0750 -o gedefense -g gedefense-access "$parent" ;;
        *) install -d -m 0750 -o root -g gedefense "$parent" ;;
      esac
    fi
    cp -a -- "$BACKUP_DIR/$name" "$target"
  fi
}

stop_gedefense_units(){
  local unit
  for unit in "$@"; do
    systemctl is-active --quiet "$unit" 2>/dev/null || systemctl is-failed --quiet "$unit" 2>/dev/null || continue
    systemctl stop "$unit" 2>/dev/null || true
  done
}

rollback(){
  local rc=${1:-$?}
  trap - ERR
  if (( ACTIVATING == 1 )); then
    set +e
    log "Aktivierung fehlgeschlagen. Automatischer Rollback beginnt."
    stop_gedefense_units gedefense-access.service gedefense-observe.service gedefense-control.service "${CAPTURE_HELPER_UNIT}" gedefense-core.service "${CELL_HELPER_UNIT}"

    for unit in gedefense-bpffs.service gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service gedefense-cell-helper.service; do
      rm -rf -- "/etc/systemd/system/${unit}.d"
      if [[ -f "$BACKUP_DIR/$unit" ]]; then
        cp -f -- "$BACKUP_DIR/$unit" "/etc/systemd/system/$unit"
      else
        rm -f -- "/etc/systemd/system/$unit"
      fi
      if [[ -d "$BACKUP_DIR/${unit}.d" ]]; then
        cp -a -- "$BACKUP_DIR/${unit}.d" "/etc/systemd/system/${unit}.d"
      fi
    done

    rm -f -- "$CURRENT" "$PREVIOUS"
    if (( NEW_RELEASE_STAGED == 1 )); then
      rm -rf -- "$RELEASE"
    fi
    if [[ -n $OLD_CURRENT ]]; then ln -s -- "$OLD_CURRENT" "$CURRENT"; fi
    if [[ -n $OLD_PREVIOUS ]]; then ln -s -- "$OLD_PREVIOUS" "$PREVIOUS"; fi

    restore_backup_path "$CONFIG_FILE" config.toml
    restore_backup_path "$BASELINE_FILE" xdr-baseline.json
    restore_backup_path "$MALWARE_HASH_FILE" malware-hashes.sha256
    restore_backup_path "$PQC_ROOT_KEYS_FILE" pqc-root-keys.json
    restore_backup_path "$CERT_FILE" access.crt
    restore_backup_path "$TLS_KEY_FILE" access.key
    restore_backup_path "$CORE_KEY_FILE" core-ipc.key
    restore_backup_path "$STORAGE_KEY_FILE" storage-master.key
    restore_backup_path "$PASSWORD_FILE" access-password
    restore_backup_path "$TOKEN_FILE" dashboard.token
    restore_backup_path "$XDR_KEY_FILE" xdr-log.key
    restore_backup_path "$RUNTIME_KEY_FILE" runtime-settings.key
    restore_backup_path "$SESSION_KEY_FILE" access-session.key
    restore_backup_path "$POLICY_STATE_FILE" policy.json
    restore_backup_path "$POLICY_FLOOR_FILE" policy.json.floor
    restore_backup_path "$POLICY_LASTGOOD_FILE" policy.json.lastgood
    restore_backup_path "$RELEASE_QUALIFICATION_FILE" release-qualification.json
    restore_backup_path "$POLICY_PRIVATE_KEY_FILE" policy.ed25519
    restore_backup_path "$POLICY_PUBLIC_KEY_FILE" policy.ed25519.pub
    restore_backup_path "$INCIDENT_LOG_FILE" incidents.jsonl
    restore_backup_path "$INCIDENT_HEAD_FILE" incidents.jsonl.head
    restore_backup_path "$BEHAVIOR_FILE" behavior-profiles.json
    restore_backup_path "$RUNTIME_SETTINGS_FILE" runtime-settings.json
    # POINT 2 material: restore pre-update helper key/profile (absent marker
    # removes a file this failed activation created for the first time).
    restore_backup_path "$CELL_HELPER_KEY" cell-helper.key
    restore_backup_path "$PARSER_PROFILE_FILE" parser-profiles.conf
    restore_backup_path "$ACCESS_SECRET_COPY" gedefense-access-secret-copy

    if (( OLD_STATE_LATCH == 1 )) && [[ -f "$BACKUP_DIR/EMERGENCY_STOP.state" ]]; then
      install -o gedefense -g gedefense -m 0600 "$BACKUP_DIR/EMERGENCY_STOP.state" "$STATE/EMERGENCY_STOP"
    fi
    if (( OLD_CONFIG_LATCH == 1 )) && [[ -f "$BACKUP_DIR/EMERGENCY_STOP.config" ]]; then
      install -o root -g gedefense -m 0640 "$BACKUP_DIR/EMERGENCY_STOP.config" "$CONFIG_DIR/EMERGENCY_STOP"
    fi

    systemctl daemon-reload || true
    (( OLD_BPFFS_ACTIVE == 1 )) && systemctl start gedefense-bpffs.service 2>/dev/null || true
    (( OLD_CORE_ACTIVE == 1 )) && systemctl start gedefense-core.service 2>/dev/null || true
    (( OLD_CAPTURE_HELPER_ACTIVE == 1 )) && systemctl start "${CAPTURE_HELPER_UNIT}" 2>/dev/null || true
    (( OLD_CONTROL_ACTIVE == 1 )) && systemctl start gedefense-control.service 2>/dev/null || true
    (( OLD_OBSERVE_ACTIVE == 1 )) && systemctl start gedefense-observe.service 2>/dev/null || true
    (( OLD_ACCESS_ACTIVE == 1 )) && systemctl start gedefense-access.service 2>/dev/null || true
    log "Rollback abgeschlossen. Details: $LOG_FILE"
    set -e
  fi
  cleanup
  exit "$rc"
}
fail(){ log "FEHLER: $*"; rollback 1; }
trap 'rollback $?' ERR
trap cleanup EXIT

for _arg in "$@"; do
  if [[ $_arg == "-h" || $_arg == "--help" ]]; then
    printf 'VGT GeDefense %s installer\n\nOptions:\n  --allow-downgrade  explicit recovery downgrade (still blocked below the release floor)\n  --help\n' "$PRODUCT_VERSION"
    exit 0
  fi
done

[[ ${EUID} -eq 0 ]] || fail "Bitte als root ausführen."
mkdir -p "$(dirname "$LOG_FILE")"
touch "$LOG_FILE"
chmod 0600 "$LOG_FILE"

release_placeholder_ok(){
  local value=$1 name=$2
  [[ -n $value && $value != __*__ ]] || fail "Installer wurde ohne signierten Release-Kontext gebaut ($name fehlt)."
}

resolve_installed_version(){
  INSTALLED_VERSION=""
  if [[ -r "$CURRENT/share/VERSION" && ! -L "$CURRENT/share/VERSION" ]]; then
    INSTALLED_VERSION=$(tr -d '\r\n' < "$CURRENT/share/VERSION")
  fi
}

release_trust_check(){
  release_placeholder_ok "$RELEASE_PUBKEY_HEX" RELEASE_PUBKEY_HEX
  release_placeholder_ok "$RELEASE_INDEX_B64" RELEASE_INDEX_B64
  release_placeholder_ok "$RELEASE_VERIFIER_B64" RELEASE_VERIFIER_B64
  release_placeholder_ok "$RELEASE_TRUST_MODE" RELEASE_TRUST_MODE
  release_placeholder_ok "$RELEASE_PQC_ROOT_KEYS_B64" RELEASE_PQC_ROOT_KEYS_B64
  release_placeholder_ok "$RELEASE_PQC_HYBRID" RELEASE_PQC_HYBRID
  [[ $RELEASE_PUBKEY_HEX =~ ^[0-9a-f]{64}$ ]] || fail "Release-Public-Key ist ungültig."
  [[ $RELEASE_PQC_HYBRID == "0" || $RELEASE_PQC_HYBRID == "1" ]] || fail "Release-PQC-Modus ist ungültig."
  have python3 || fail "python3 ist für die Signaturprüfung erforderlich."
  have sha256sum || fail "sha256sum ist für die Signaturprüfung erforderlich."
  EFFECTIVE_TRUST_MODE=$RELEASE_TRUST_MODE
  case "$EFFECTIVE_TRUST_MODE" in
    prebuilt)
      # A prebuilt installer binds every shipped binary to the signed release
      # index; an unrendered helper hash must fail closed instead of being
      # silently skipped.
      release_placeholder_ok "$HELPER_SHA256" HELPER_SHA256
      [[ $HELPER_SHA256 =~ ^[0-9a-f]{64}$ ]] || fail "Release-Parser-Cell-Helper-Hash ist ungültig."
      ;;
    source-signed)
      # Source mode builds the helper from the signed source payload; there is no
      # prebuilt helper hash to claim (documented trust boundary, see spec §7).
      log "Quell-Trust-Modus: Parser-Cell-Helper wird aus dem signierten Quell-Payload gebaut."
      ;;
    *) fail "Unbekannter Release-Trust-Modus; nur prebuilt/source-signed sind zulässig." ;;
  esac
  TRUST_WORK=$(mktemp -d "${TMPDIR:-/tmp}/gedefense-release-trust.XXXXXX")
  printf '%s' "$RELEASE_INDEX_B64" | base64 -d > "$TRUST_WORK/release-index.signed.json"
  printf '%s' "$RELEASE_VERIFIER_B64" | base64 -d > "$TRUST_WORK/release-verifier.py"
  printf '%s' "$RELEASE_PQC_ROOT_KEYS_B64" | base64 -d > "$TRUST_WORK/pqc-root-keys.json"
  chmod 0600 "$TRUST_WORK/release-index.signed.json" "$TRUST_WORK/release-verifier.py" "$TRUST_WORK/pqc-root-keys.json"
  python3 - "$TRUST_WORK/release-verifier.py" "$TRUST_WORK/pqc-root-keys.json" "$RELEASE_PUBKEY_HEX" "$TRUST_WORK/release-public.key" <<'PYROOT' \
    || fail "Eingebettete PQC-Root-Key-Registry ist ungültig."
import importlib.util, pathlib, sys
verifier_path, reg_path, pub_hex, pub_out = sys.argv[1:]
spec = importlib.util.spec_from_file_location("vgt_release_security", verifier_path)
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
mod.validate_pqc_root_keys_document(mod.read_limited(reg_path))
pathlib.Path(pub_out).write_bytes(bytes.fromhex(pub_hex))
PYROOT
  chmod 0600 "$TRUST_WORK/release-public.key"
  export GEDEFENSE_PQC_ROOT_KEYS="$TRUST_WORK/pqc-root-keys.json"
  local verify_index_args=(
    verify-index
    --index "$TRUST_WORK/release-index.signed.json"
    --pubkey "$RELEASE_PUBKEY_HEX"
    --expected-version "$PRODUCT_VERSION"
  )
  if [[ $RELEASE_PQC_HYBRID == "1" ]]; then
    # Before payload extraction, vgt-release-sign is not yet unpacked; verify
    # Ed25519 + clean-tree + version-guard now and complete full Hybrid PQC
    # verification immediately after extracting the payload before any install step.
    verify_index_args+=(--defer-pqc-bootstrap)
  fi
  python3 "$TRUST_WORK/release-verifier.py" "${verify_index_args[@]}" >/dev/null \
    || fail "Signierte Release-Index-Prüfung fehlgeschlagen (falscher Schlüssel, dirty tree oder Manipulation)."
  log "Signierter Release-Index gültig; Trust-Modus ${EFFECTIVE_TRUST_MODE}."
  resolve_installed_version
  local guard_args=(version-guard --candidate "$PRODUCT_VERSION" --floor-file "$FLOOR_FILE")
  [[ -n $INSTALLED_VERSION ]] && guard_args+=(--installed "$INSTALLED_VERSION")
  (( ALLOW_DOWNGRADE == 1 )) && guard_args+=(--allow-downgrade)
  local decision
  if ! decision=$(python3 "$TRUST_WORK/release-verifier.py" "${guard_args[@]}"); then
    fail "Anti-Rollback-Prüfung abgelehnt: ${decision:-keine Entscheidung}"
  fi
  NEXT_FLOOR=$(python3 -c 'import json,sys;print(json.load(sys.stdin)["next_floor"])' <<< "$decision")
  log "Anti-Rollback: ${decision}"
}

verify_release_payload(){
  if [[ $EFFECTIVE_TRUST_MODE == "prebuilt" ]]; then
    local payload_pqc_keys="$PAYLOAD/templates/pqc-root-keys.json"
    [[ -f $payload_pqc_keys && ! -L $payload_pqc_keys ]] || fail "PQC-Root-Key-Registry fehlt im Payload."
    cmp -s "$payload_pqc_keys" "$TRUST_WORK/pqc-root-keys.json" \
      || fail "Payload PQC-Root-Key-Registry weicht vom gepinnten Header ab."
    if [[ $RELEASE_PQC_HYBRID == "1" ]]; then
      [[ -f "$PAYLOAD/bin/vgt-release-sign" && ! -L "$PAYLOAD/bin/vgt-release-sign" ]] \
        || fail "Hybrid-PQC-Verifier (vgt-release-sign) fehlt im Payload."
      chmod 0755 "$PAYLOAD/bin/vgt-release-sign"
      export GEDEFENSE_PQC_SIGN_TOOL="$PAYLOAD/bin/vgt-release-sign"
      export GEDEFENSE_PQC_ROOT_KEYS="$TRUST_WORK/pqc-root-keys.json"
      export GEDEFENSE_PQC_LEGACY_VERIFY=0
    fi
    python3 "$TRUST_WORK/release-verifier.py" verify-index \
      --index "$TRUST_WORK/release-index.signed.json" --pubkey "$RELEASE_PUBKEY_HEX" \
      --expected-version "$PRODUCT_VERSION" \
      --artifact-file "payload.tar.gz=$WORK/payload.tar.gz" \
      --artifact-file "gedefense-control=$PAYLOAD/bin/gedefense-control" \
      --artifact-file "gedefense-access=$PAYLOAD/bin/gedefense-access" \
      --artifact-file "gedefense-updater=$PAYLOAD/bin/gedefense-updater" \
      --artifact-file "gedefense-cell-helper=$PAYLOAD/bin/gedefense-cell-helper" \
      --artifact-file "gedefense-core=$PAYLOAD/libexec/gedefense-core" \
      --artifact-file "gedefense-ebpf=$PAYLOAD/lib/gedefense/gedefense-ebpf" \
      --artifact-file "pqc-root-keys.json=$payload_pqc_keys" \
      --artifact-file "release-manifest.signed.json=$PAYLOAD/share/release-manifest.signed.json" >/dev/null \
      || fail "Payload/Artefakte sind nicht durch den signierten Release-Index gedeckt."
    local manifest="$PAYLOAD/share/release-manifest.signed.json"
    [[ -f $manifest && ! -L $manifest ]] || fail "Signiertes Release-Manifest fehlt im Payload."
    # FIND-009: assemble a regular-file artifact view (no symlinks) and bind
    # EVERY artifact in the signed manifest via --artifact-dir.
    local manifest_dir="$WORK/manifest-artifacts"
    rm -rf -- "$manifest_dir"
    mkdir -m 0700 "$manifest_dir"
    cp -p -- "$PAYLOAD/bin/gedefense-control" "$manifest_dir/gedefense-control"
    cp -p -- "$PAYLOAD/bin/gedefense-access" "$manifest_dir/gedefense-access"
    cp -p -- "$PAYLOAD/bin/gedefense-updater" "$manifest_dir/gedefense-updater"
    cp -p -- "$PAYLOAD/bin/gedefense-cell-helper" "$manifest_dir/gedefense-cell-helper"
    cp -p -- "$PAYLOAD/libexec/gedefense-core" "$manifest_dir/gedefense-core"
    cp -p -- "$PAYLOAD/lib/gedefense/gedefense-ebpf" "$manifest_dir/gedefense-ebpf"
    cp -p -- "$PAYLOAD/share/sbom.spdx.json" "$manifest_dir/sbom.spdx.json"
    cp -p -- "$PAYLOAD/share/build-provenance.json" "$manifest_dir/build-provenance.json"
    python3 "$TRUST_WORK/release-verifier.py" verify-manifest \
      --manifest "$manifest" --pubkey "$RELEASE_PUBKEY_HEX" \
      --expected-version "$PRODUCT_VERSION" \
      --artifact-dir "$manifest_dir" >/dev/null \
      || fail "Signiertes Release-Manifest oder Artefaktbindung ist ungültig."
    chmod 0755 "$PAYLOAD/bin/gedefense-control"
    "$PAYLOAD/bin/gedefense-control" --verify-release-manifest "$manifest" \
      --release-public-key "$TRUST_WORK/release-public.key" \
      --release-artifact-dir "$manifest_dir" >/dev/null \
      || fail "Go-Manifest-Verifikation (inkl. PQC-Hybrid/Artefaktbindung) ist fehlgeschlagen."
    rm -rf -- "$manifest_dir"
    log "Payload, Manifest-Artefakte und Hybrid-PQC-Signatur verifiziert."
  else
    log "Quell-basierter Trust-Modus: Quell-Payload wurde beim Bootstrap signiert verifiziert; lokale Build-Artefakte sind nicht remote attestiert (dokumentierte Grenze)."
  fi
}

persist_release_floor(){
  [[ -n ${NEXT_FLOOR:-} ]] || fail "Release-Floor ist nicht bestimmt; Signaturprüfung wurde übersprungen."
  # FIND-010: never re-create or downgrade $STATE to 0710; enforce the sticky
  # root:gedefense 1770 contract so control cannot unlink/replace root files.
  [[ -d $STATE && ! -L $STATE ]] || fail "Runtime-State-Verzeichnis fehlt: $STATE"
  local state_perms
  state_perms=$(stat -c '%U:%G:%a' "$STATE")
  case $state_perms in
    'root:gedefense:1770') ;;
    *) fail "Runtime-State-Rechte unerwartet ($state_perms); erwartet root:gedefense:1770." ;;
  esac
  python3 - "$FLOOR_FILE" "$NEXT_FLOOR" <<'PY'
import json, os, pathlib, sys, tempfile, time
path, highest = sys.argv[1:]
document = {
    "schema": "vgt.gedefense.release-floor.v1",
    "highest_version": highest,
    "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
}
target = pathlib.Path(path)
# O_EXCL temp file in the target directory (no predictable ".tmp.<pid>" name and
# no symlink following), 0600 from creation, atomically renamed into place.
handle, temporary = tempfile.mkstemp(prefix=target.name + ".tmp.", dir=str(target.parent))
try:
    os.fchmod(handle, 0o600)
    with os.fdopen(handle, "w", encoding="utf-8") as stream:
        stream.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)
except BaseException:
    try:
        os.unlink(temporary)
    except OSError:
        pass
    raise
PY
  chown root:root "$FLOOR_FILE"
  chmod 0600 "$FLOOR_FILE"
  [[ $(stat -c '%U:%G:%a' "$FLOOR_FILE") == 'root:root:600' ]] \
    || fail "Release-Floor-Datei hat unerwartete Rechte: $(stat -c '%U:%G:%a' "$FLOOR_FILE")."
  log "Release-Floor persistiert: $NEXT_FLOOR"
}

parse_args(){
  local argument
  for argument in "$@"; do
    case $argument in
      --allow-downgrade) ALLOW_DOWNGRADE=1 ;;
      --allow-system-upgrade) ALLOW_SYSTEM_UPGRADE=1 ;;
      --build-rust-from-source) BUILD_RUST_FROM_SOURCE=1 ;;
      --chameleon) ENABLE_CHAMELEON=1 ;;
      -h|--help)
        printf 'VGT GeDefense %s installer\n\nOptions:\n  --allow-downgrade         explicit recovery downgrade (still blocked below the release floor)\n  --allow-system-upgrade    allow full pacman -Syu when missing Arch dependencies require install\n  --build-rust-from-source  compile Rust core/eBPF on host instead of installing signed prebuilt binaries\n  --chameleon               enable opt-in Chameleon Identity Mode with neutral local installation names\n  --help\n' "$PRODUCT_VERSION"
        exit 0 ;;
      *) fail "Unknown argument: $argument" ;;
    esac
  done
}
platform_check(){
  [[ $(uname -s) == Linux ]] || fail "Nur Linux wird unterstützt."
  [[ $(uname -m) == x86_64 || $(uname -m) == amd64 ]] || fail "Diese Beta unterstützt x86_64."
  have systemctl || fail "systemctl fehlt."
  [[ -d /run/systemd/system ]] || fail "systemd ist nicht das aktive Init-System."
  [[ -r /proc/net/route ]] || fail "/proc ist nicht vollständig verfügbar."
}

install_build_dependencies(){
  # FIND-002: this runs only AFTER release_trust_check verified the signed release
  # index and extract_and_verify_payload bound the payload to it. The packages
  # themselves come from the distribution's signed package repositories; the
  # installer performs no ad-hoc `curl | sh` downloads of executable code.
  log "Signaturprüfung erfolgreich; installiere Build-Abhängigkeiten aus den Distributions-Repositories."
  if have apt-get; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update >>"$LOG_FILE" 2>&1
    apt-get install -y ca-certificates curl build-essential pkg-config clang llvm libelf-dev zlib1g-dev libargon2-1 git python3 iproute2 coreutils tar gzip openssl >>"$LOG_FILE" 2>&1
  elif have dnf; then
    dnf install -y ca-certificates curl gcc gcc-c++ make pkgconf-pkg-config clang llvm elfutils-libelf-devel zlib-devel libargon2 git python3 iproute coreutils tar gzip openssl >>"$LOG_FILE" 2>&1
  elif have yum; then
    yum install -y ca-certificates curl gcc gcc-c++ make pkgconfig clang llvm elfutils-libelf-devel zlib-devel libargon2 git python3 iproute coreutils tar gzip openssl >>"$LOG_FILE" 2>&1
  elif have pacman; then
    local -a req_pkgs=(ca-certificates curl base-devel pkgconf clang llvm libelf zlib argon2 git python iproute2 coreutils tar gzip openssl polkit)
    local -a missing_pkgs=()
    local pkg
    for pkg in "${req_pkgs[@]}"; do
      pacman -Q "$pkg" >/dev/null 2>&1 || missing_pkgs+=("$pkg")
    done
    if (( ${#missing_pkgs[@]} == 0 )); then
      log "Arch/pacman: Alle benötigten Abhängigkeiten bereits installiert (kein pacman-Aufruf)."
    elif [[ $ALLOW_SYSTEM_UPGRADE == "1" ]]; then
      # Never perform a partial sync-without-upgrade on Arch/pacman (protects Qt6/glibc ABI).
      pacman -Syu --needed --noconfirm "${missing_pkgs[@]}" >>"$LOG_FILE" 2>&1
    else
      fail "Fehlende Arch-Pakete (${missing_pkgs[*]}). Zur Vermeidung eines Partial Upgrades wird kein isoliertes Repo-Sync-Install ausgeführt. Bitte zuerst 'sudo pacman -Syu --needed ${missing_pkgs[*]}' ausführen oder '--allow-system-upgrade' übergeben."
    fi
  elif have zypper; then
    zypper --non-interactive install ca-certificates curl gcc gcc-c++ make pkg-config clang llvm-devel libelf-devel zlib-devel libargon2-1 git python3 iproute2 coreutils tar gzip openssl polkit pkexec >>"$LOG_FILE" 2>&1
  else
    fail "Kein unterstützter Paketmanager gefunden."
  fi
  for cmd in curl python3 tar sha256sum ip clang systemctl systemd-analyze; do have "$cmd" || fail "Werkzeug fehlt: $cmd"; done
}

extract_and_verify_payload(){
  # AP-1 titan_exec pins stay attached in the kernel across core stops and deny
  # direct execution from /tmp, /var/tmp, and /dev/shm; stage inside /opt/vgt.
  install -d -o root -g root -m 0755 /opt /opt/vgt
  WORK=$(mktemp -d /opt/vgt/.install-work.XXXXXX)
  chmod 0700 "$WORK"
  local line archive actual
  line=$(awk '/^__VGT_PAYLOAD_BELOW__$/{print NR+1; exit}' "$SELF")
  [[ $line =~ ^[0-9]+$ ]] || fail "Payload-Marker fehlt."
  # FIND-001/FIND-002: buffer the appended payload into a private 0600 file and
  # verify SHA-256 plus the Ed25519-signed release index binding BEFORE a single
  # byte is extracted. The signed index was already verified in release_trust_check.
  archive="$WORK/payload.tar.gz"
  (umask 0077; tail -n +"$line" "$SELF" > "$archive")
  chmod 0600 "$archive"
  actual=$(sha256sum "$archive" | awk '{print $1}')
  [[ $actual == "$PAYLOAD_SHA256" ]] || fail "Payload-Prüfsumme stimmt nicht."
  if [[ $EFFECTIVE_TRUST_MODE == "prebuilt" ]]; then
    local payload_index_args=(
      verify-index
      --index "$TRUST_WORK/release-index.signed.json" --pubkey "$RELEASE_PUBKEY_HEX"
      --expected-version "$PRODUCT_VERSION"
      --artifact-file "payload.tar.gz=$archive"
    )
    if [[ $RELEASE_PQC_HYBRID == "1" ]]; then
      payload_index_args+=(--defer-pqc-bootstrap)
    fi
    python3 "$TRUST_WORK/release-verifier.py" "${payload_index_args[@]}" >/dev/null \
      || fail "Payload ist nicht durch den signierten Release-Index gedeckt."
    log "Payload-SHA-256 und Ed25519-Signatur des signierten Release-Index vor der Extraktion verifiziert."
  else
    log "Quell-basierter Trust-Modus: Payload-SHA-256 geprüft; die Signaturbindung erfolgte über den signierten Quell-Payload des Bootstraps."
  fi
  mkdir -m 0700 "$WORK/payload"
  # Validate every tar member (path escape, symlinks, hardlinks, devices) before
  # extraction and then extract with GNU tar protections so that payload metadata
  # can never override host ownership/permissions.
  python3 - "$archive" "$WORK/payload" <<'PY'
import pathlib, sys, tarfile
archive, dst = sys.argv[1:]
root = pathlib.Path(dst).resolve()
with tarfile.open(archive, 'r:gz') as tf:
    members = tf.getmembers()
    if not members:
        raise SystemExit('empty payload')
    for member in members:
        p = pathlib.PurePosixPath(member.name)
        if p.is_absolute() or '..' in p.parts or member.issym() or member.islnk() or member.isdev():
            raise SystemExit('unsafe payload member: %s' % member.name)
        target = (root / pathlib.Path(*p.parts)).resolve()
        if target != root and root not in target.parents:
            raise SystemExit('payload path escape: %s' % member.name)
PY
  tar --no-same-owner --no-same-permissions --no-overwrite-dir -xzf "$archive" -C "$WORK/payload" \
    || fail "Payload-Extraktion fehlgeschlagen."
  PAYLOAD="$WORK/payload"
  [[ -f "$PAYLOAD/bin/gedefense-control" && ! -L "$PAYLOAD/bin/gedefense-control" ]] || fail "Control-Binary fehlt im Payload."
  [[ -f "$PAYLOAD/bin/gedefense-access" && ! -L "$PAYLOAD/bin/gedefense-access" ]] || fail "Gateway-Binary fehlt im Payload."
  [[ $(sha256sum "$PAYLOAD/bin/gedefense-control" | awk '{print $1}') == "$CONTROL_SHA256" ]] || fail "Control-Binary ist beschädigt."
  [[ $(sha256sum "$PAYLOAD/bin/gedefense-access" | awk '{print $1}') == "$ACCESS_SHA256" ]] || fail "Gateway-Binary ist beschädigt."
  if [[ $EFFECTIVE_TRUST_MODE == "prebuilt" ]]; then
    [[ -f "$PAYLOAD/bin/gedefense-cell-helper" && ! -L "$PAYLOAD/bin/gedefense-cell-helper" ]] || fail "Parser-Cell-Helper fehlt im Payload."
    [[ $(sha256sum "$PAYLOAD/bin/gedefense-cell-helper" | awk '{print $1}') == "$HELPER_SHA256" ]] || fail "Parser-Cell-Helper-Binary ist beschädigt."
    [[ -f "$PAYLOAD/libexec/gedefense-core" && ! -L "$PAYLOAD/libexec/gedefense-core" ]] || fail "Rust-Core-Binary fehlt im Payload."
    [[ -f "$PAYLOAD/lib/gedefense/gedefense-ebpf" && ! -L "$PAYLOAD/lib/gedefense/gedefense-ebpf" ]] || fail "eBPF-Objekt fehlt im Payload."
  else
    [[ -f "$PAYLOAD/rust/gedefense-cell-helper/Cargo.toml" ]] || fail "Quell-Payload enthält das Parser-Cell-Helper-Crate nicht."
  fi
  [[ -f "$PAYLOAD/bin/gedefense-updater" && ! -L "$PAYLOAD/bin/gedefense-updater" ]] || fail "A/B-Updater-Worker fehlt im Payload."
  [[ -f "$PAYLOAD/systemd/gedefense-updater.service" && -f "$PAYLOAD/systemd/gedefense-updater.path" ]] || fail "A/B-Updater-Units fehlen im Payload."
  # FIND-002: the gateway credential copier is part of the signed payload and
  # must be a regular, non-symlink file before the installer executes it as root.
  [[ -f "$PAYLOAD/scripts/gedefense-access-secret-copy" && ! -L "$PAYLOAD/scripts/gedefense-access-secret-copy" ]] || fail "Gateway-Credential-Copy-Helper fehlt im Payload."
  verify_release_payload
}

validate_payload_binaries(){
  # Executed only after install_build_dependencies provided the pinned
  # distribution runtime libraries, and always after the cryptographic payload
  # verification above - never as a substitute for it.
  chmod 0755 "$PAYLOAD/bin/gedefense-control" "$PAYLOAD/bin/gedefense-access"
  [[ -f "$PAYLOAD/bin/gedefense-cell-helper" ]] && chmod 0755 "$PAYLOAD/bin/gedefense-cell-helper"
  ldd "$PAYLOAD/bin/gedefense-access" 2>/dev/null | grep -q 'libargon2.so.1' || fail "Gateway benötigt libargon2.so.1."
  ! ldd "$PAYLOAD/bin/gedefense-access" 2>/dev/null | grep -q 'not found' || fail "Gateway-Runtimebibliothek fehlt."
  if [[ -f "$PAYLOAD/bin/gedefense-cell-helper" ]]; then
    ! ldd "$PAYLOAD/bin/gedefense-cell-helper" 2>/dev/null | grep -q 'not found' || fail "Parser-Cell-Helper-Runtimebibliothek fehlt."
  fi
  [[ $("$PAYLOAD/bin/gedefense-control" --version) == "$PRODUCT_VERSION" ]] || fail "Control-Version ist falsch."
  [[ $("$PAYLOAD/bin/gedefense-access" --version) == "${PRODUCT_VERSION}-access" ]] || fail "Gateway-Version ist falsch."
  chmod 0755 "$PAYLOAD/bin/gedefense-updater"
  [[ $("$PAYLOAD/bin/gedefense-updater" --version) == "gedefense-updater ${PRODUCT_VERSION}" ]] || fail "Updater-Worker-Version ist falsch."
}

detect_interface(){
  local iface existing_iface
  iface=${GEDEFENSE_INTERFACE:-}
  if [[ -z $iface && -r $CONFIG_FILE ]]; then
    existing_iface=$(awk -F= '/^[[:space:]]*interface[[:space:]]*=/{gsub(/["[:space:]]/,"",$2);print $2;exit}' "$CONFIG_FILE" || true)
    if [[ -n $existing_iface && $existing_iface != "auto" && $existing_iface != "lo" && -d /sys/class/net/$existing_iface ]]; then
      iface=$existing_iface
    fi
  fi
  [[ -n $iface ]] || iface=$(ip -4 route show default 2>/dev/null | awk 'NR==1{for(i=1;i<=NF;i++)if($i=="dev"){print $(i+1);exit}}')
  [[ -n $iface ]] || iface=$(find /sys/class/net -mindepth 1 -maxdepth 1 -printf '%f\n' | grep -v '^lo$' | head -n1 || true)
  [[ -n $iface && -d /sys/class/net/$iface ]] || fail "Aktives Netzwerkinterface konnte nicht erkannt werden."
  INTERFACE=$iface
}

existing_exec(){ systemctl show gedefense-access.service -p ExecStart --value 2>/dev/null || true; }

collect_access_settings(){
  local exec_line existing default_host answer existing_allow
  exec_line=$(existing_exec)
  existing=$(printf '%s\n' "$exec_line" | sed -n 's/.*--public-host=\([^ ;}]*\).*/\1/p' | head -n1)
  if [[ $existing =~ ^(.+):([0-9]+)$ ]]; then
    default_host=${BASH_REMATCH[1]}
    PUBLIC_PORT=${BASH_REMATCH[2]}
  else
    default_host=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++)if($i=="src"){print $(i+1);exit}}')
  fi
  PUBLIC_PORT=${PUBLIC_PORT:-$PUBLIC_PORT_DEFAULT}
  if [[ -t 0 ]]; then
    if [[ -n $default_host ]]; then
      read -r -p "Öffentliche IP oder Domain (Enter = vorhandenen/erkannten Wert übernehmen): " answer
    else
      read -r -p "Öffentliche IP oder Domain: " answer
    fi
    PUBLIC_HOST=${answer:-$default_host}
    read -r -p "HTTPS-Port [$PUBLIC_PORT]: " answer
    PUBLIC_PORT=${answer:-$PUBLIC_PORT}
  else
    PUBLIC_HOST=$default_host
  fi
  [[ -n $PUBLIC_HOST ]] || fail "Öffentlicher Host fehlt."
  [[ $PUBLIC_PORT =~ ^[0-9]+$ ]] && (( PUBLIC_PORT >= 1024 && PUBLIC_PORT <= 65535 )) || fail "Ungültiger Port."
  python3 - "$PUBLIC_HOST" <<'PY' || fail "Ungültige öffentliche IP/Domain."
import ipaddress, re, sys
value=sys.argv[1].strip().strip('[]')
try:
    ip=ipaddress.ip_address(value)
    assert ip.version == 4 and not ip.is_unspecified and not ip.is_multicast
except ValueError:
    assert len(value) <= 253 and re.fullmatch(r'(?i)(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value)
PY
  existing_allow=""
  [[ -r $CONFIG_FILE ]] && existing_allow=$(awk -F= '/^[[:space:]]*allowlist[[:space:]]*=/{gsub(/["[:space:]]/,"",$2);print $2;exit}' "$CONFIG_FILE" || true)
  if [[ -z $existing_allow && -n ${SSH_CLIENT:-} ]]; then existing_allow="${SSH_CLIENT%% *}/32"; fi
  if [[ -t 0 ]]; then
    if [[ -n $existing_allow ]]; then
      read -r -p "Management-IP/CIDR (/32 oder /24, Enter = vorhandenen/SSH-Wert übernehmen): " answer
    else
      read -r -p "Management-IP/CIDR für den Dashboard-Zugriff (/32 oder /24, leer = später im Dashboard setzen): " answer
    fi
    MANAGEMENT_ALLOWLIST=${answer:-$existing_allow}
  else
    MANAGEMENT_ALLOWLIST=$existing_allow
  fi
  if [[ -n $MANAGEMENT_ALLOWLIST ]]; then
    MANAGEMENT_ALLOWLIST=$(python3 - "$MANAGEMENT_ALLOWLIST" <<'PY'
import ipaddress, sys
out=[]
for raw in sys.argv[1].split(','):
    raw=raw.strip()
    if not raw: continue
    if '/' not in raw:
        ip=ipaddress.ip_address(raw); raw=f'{ip}/{32 if ip.version==4 else 128}'
    net=ipaddress.ip_network(raw, strict=False)
    if net.is_unspecified: raise SystemExit('unspecified management network')
    # The dashboard exposes the management plane; a broad prefix would defeat the
    # purpose of the allowlist. Users choose either a single host (/32, /128) or a
    # site network (/24, /64). The value is installation input, never hard-coded.
    if net.version == 4:
        if net.prefixlen not in (24, 32):
            raise SystemExit('management network must be a /24 or /32')
    elif net.prefixlen not in (64, 128):
        raise SystemExit('management network must be a /64 or /128')
    value=str(net)
    if value not in out: out.append(value)
print(','.join(out))
PY
    ) || fail "Management-Allowlist ist ungültig."
  fi
}

valid_password_record(){
  [[ -f $PASSWORD_FILE && ! -L $PASSWORD_FILE ]] || return 1
  grep -Eq '^(v1\$pbkdf2-sha256\$[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|v2\$argon2id\$v=19\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+)$' "$PASSWORD_FILE"
}

create_password_record(){
  local first second tmp
  [[ -t 0 ]] || fail "Bei einer Neuinstallation wird ein interaktives Passwort benötigt."
  while true; do
    read -r -s -p "GeDefense Dashboard-Passwort (mindestens 14 Zeichen): " first; printf '\n'
    read -r -s -p "Passwort wiederholen: " second; printf '\n'
    [[ $first == "$second" ]] || { log "Passwörter stimmen nicht überein."; continue; }
    (( ${#first} >= 14 && ${#first} <= 128 )) || { log "Passwort muss 14 bis 128 Zeichen lang sein."; continue; }
    # FIND-003: no shell redirection into a predictable PID-based temp path; the
    # record is written to an O_EXCL mktemp file with 0600, chowned, then renamed atomically.
    tmp=$(mktemp -- "${PASSWORD_FILE}.new.XXXXXXXX")
    if ! printf '%s\n' "$first" | "$PAYLOAD/bin/gedefense-access" --hash-password-stdin > "$tmp"; then
      rm -f -- "$tmp"
      fail "Dashboard-Passwort konnte nicht gehasht werden."
    fi
    chown gedefense-access:gedefense-access "$tmp"; chmod 0600 "$tmp"
    mv -fT -- "$tmp" "$PASSWORD_FILE"
    unset first second
    log "Dashboard-Passwort mit Argon2id (64 MiB, t=3, p=1) gespeichert."
    break
  done
}
# FIND-002: every service identity is created/validated with systemd-sysusers
# (the packaged source of truth, packaging/sysusers/vgt-gedefense.conf) BEFORE any
# install -o/chown references it. groupadd/useradd are only a fallback for hosts
# without systemd-sysusers; the accounts are re-asserted afterwards either way.
ensure_service_accounts(){
  local candidate nologin="" sysusers_conf
  for candidate in /usr/sbin/nologin /sbin/nologin /usr/bin/nologin /bin/false; do
    if [[ -x $candidate ]]; then nologin=$candidate; break; fi
  done
  [[ -n $nologin ]] || fail "Keine nologin/false-Shell gefunden; Dienstkonten können nicht sicher angelegt werden."
  if have systemd-sysusers; then
    sysusers_conf=$(mktemp "${TMPDIR:-/tmp}/vgt-gedefense-sysusers.XXXXXX")
    chmod 0600 "$sysusers_conf"
    cat > "$sysusers_conf" <<EOF
g gedefense - -
g gedefense-l7 - -
g gedefense-access - -
g gedefense-capture - -
g gedefense-desktop - -
u gedefense - "VGT GeDefense control plane" /var/lib/vgt/gedefense ${nologin}
u gedefense-access - "VGT GeDefense HTTPS gateway" /var/lib/vgt/gedefense-access ${nologin}
u gedefense-capture - "VGT GeDefense capture helper" /run/vgt-gedefense-capture ${nologin}
EOF
    if systemd-sysusers "$sysusers_conf" >>"$LOG_FILE" 2>&1; then
      log "Dienstkonten über systemd-sysusers angelegt/abgeglichen."
    else
      log "systemd-sysusers fehlgeschlagen; Fallback auf groupadd/useradd."
    fi
    rm -f -- "$sysusers_conf"
  fi
  getent group gedefense >/dev/null 2>&1 || groupadd --system gedefense
  getent group gedefense-l7 >/dev/null 2>&1 || groupadd --system gedefense-l7
  getent group gedefense-access >/dev/null 2>&1 || groupadd --system gedefense-access
  getent group gedefense-capture >/dev/null 2>&1 || groupadd --system gedefense-capture
  getent group gedefense-desktop >/dev/null 2>&1 || groupadd --system gedefense-desktop
  id gedefense >/dev/null 2>&1 || useradd --system --gid gedefense --home-dir "$STATE" --shell "$nologin" gedefense
  id gedefense-access >/dev/null 2>&1 || useradd --system --gid gedefense-access --home-dir "$ACCESS_STATE_PARENT" --shell "$nologin" gedefense-access
  id gedefense-capture >/dev/null 2>&1 || useradd --system --gid gedefense-capture --home-dir /run/vgt-gedefense-capture --shell "$nologin" gedefense-capture
  getent group gedefense-desktop >/dev/null 2>&1 || fail "Dienstgruppe gedefense-desktop fehlt nach der Anlage."
  id gedefense >/dev/null 2>&1 || fail "Dienstkonto gedefense fehlt nach der Anlage."
  id gedefense-access >/dev/null 2>&1 || fail "Dienstkonto gedefense-access fehlt nach der Anlage."
  id gedefense-capture >/dev/null 2>&1 || fail "Dienstkonto gedefense-capture fehlt nach der Anlage."
  if id -nG gedefense-capture 2>/dev/null | tr ' ' '\n' | grep -qx 'gedefense'; then
    fail "Dienstkonto gedefense-capture darf nicht Mitglied der Gruppe gedefense sein."
  fi
}

ensure_user_and_dirs(){
  ensure_service_accounts
  install -d -o root -g root -m 0755 /opt /opt/vgt "$BASE" "$RELEASES"
  # FIND-010: always provision the runtime state root as root:gedefense 1770
  # (sticky bit prevents the unprivileged control plane from unlinking/replacing
  # root-owned artifacts such as release-floor.json or parser-burn-ledger.jsonl).
  install -d -o root -g gedefense -m 1770 "$STATE"
  # Gateway credentials/TLS are prepared before install_units runs. Create the
  # separated gateway directories early with their exact final ownership.
  install -d -o gedefense -g gedefense-access -m 0750 "$ACCESS_STATE_PARENT"
  install -d -o gedefense-access -g gedefense-access -m 0750 "$ACCESS_DIR"
  install -d -o gedefense-access -g gedefense-access -m 0700 "$ACCESS_STATE_DIR"
  install -d -o root -g gedefense-access -m 0750 "$ACCESS_CREDENTIALS_DIR"
  install -d -o root -g gedefense -m 0700 "$QUARANTINE_DIR" "$QUARANTINE_OBJECT_DIR"
  install -d -o root -g gedefense -m 0750 "$CONFIG_DIR" "$TLS_DIR" "$SECRETS_DIR" "$STATE/canaries"
  # POINT 2: helper staging roots. parser-inputs is control-owned
  # (0730 gedefense:gedefense, helper staging-dir contract: Owner=Control-UID);
  # parser-exports stays root:gedefense 0750 (helper-only originals);
  # parser-imports is the control-owned untrusted import copy (T5 fix).
  install -d -o gedefense -g gedefense -m 0730 "$PARSER_INPUTS_DIR"
  install -d -o root -g gedefense -m 0750 "$PARSER_EXPORTS_DIR"
  install -d -o gedefense -g gedefense -m 0750 "$PARSER_IMPORTS_DIR"
  # Pre-boot runtime & cgroup directories required by systemd ReadWritePaths
  # before a reboot executes tmpfiles.d/vgt-gedefense.conf (and before
  # gedefense-cell-helper starts ahead of gedefense-control).
  install -d -o root -g gedefense -m 0750 /run/gedefense-scan
  install -d -o gedefense -g gedefense-desktop -m 2750 /run/gedefense
  if [[ -d /sys/fs/cgroup ]]; then
    install -d -o gedefense -g gedefense -m 0775 /sys/fs/cgroup/vgt-cells
    [[ $(stat -c '%U:%G:%a' /sys/fs/cgroup/vgt-cells) == 'gedefense:gedefense:775' ]] ||
      fail "Cgroup-Zellenverzeichnis /sys/fs/cgroup/vgt-cells konnte nicht sicher angelegt werden."
  fi
  [[ $(stat -c '%U:%G:%a' /run/gedefense-scan) == 'root:gedefense:750' ]] ||
    fail "Scan-Runtime-Verzeichnis /run/gedefense-scan konnte nicht sicher angelegt werden."
  [[ $(stat -c '%U:%G:%a' /run/gedefense) == 'gedefense:gedefense-desktop:2750' ]] ||
    fail "Desktop-IPC-Verzeichnis /run/gedefense konnte nicht sicher angelegt werden."
  [[ $(stat -c '%U:%G:%a' "$PARSER_INPUTS_DIR") == 'gedefense:gedefense:730' ]] ||
    fail "Parser-Inputs-Rechte konnten nicht sicher gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$PARSER_EXPORTS_DIR") == 'root:gedefense:750' ]] ||
    fail "Parser-Exports-Rechte konnten nicht sicher gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$PARSER_IMPORTS_DIR") == 'gedefense:gedefense:750' ]] ||
    fail "Parser-Imports-Rechte konnten nicht sicher gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$STATE/canaries") == 'root:gedefense:750' ]] ||
    fail "Canary-Verzeichnisrechte konnten nicht sicher gesetzt werden."
  install -d -o gedefense -g gedefense-l7 -m 0750 "$L7_RUNTIME_DIR"
  [[ $(stat -c '%U:%G:%a' "$STATE") == 'root:gedefense:1770' ]] ||
    fail "Runtime-State-Rechte konnten nicht sicher auf root:gedefense:1770 gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$ACCESS_CREDENTIALS_DIR") == 'root:gedefense-access:750' ]] ||
    fail "Gateway-Credential-Verzeichnis $ACCESS_CREDENTIALS_DIR hat unerwartete Rechte."
  [[ $(stat -c '%U:%G:%a' "$QUARANTINE_DIR") == 'root:gedefense:700' ]] ||
    fail "Quarantäne-Vault-Rechte konnten nicht sicher gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$QUARANTINE_OBJECT_DIR") == 'root:gedefense:700' ]] ||
    fail "Quarantäne-Objektrechte konnten nicht sicher gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$L7_RUNTIME_DIR") == 'gedefense:gedefense-l7:750' ]] ||
    fail "L7-Runtime-Rechte konnten nicht sicher gesetzt werden."
}

ensure_raw_key(){
  local path=$1 bytes=$2 owner=${3:-gedefense} tmp
  # FIND-003: generate into an O_EXCL mktemp file (umask 0077 => 0600), set owner
  # and mode there, then rename atomically. No direct ">" redirection into the
  # final secret path and no predictable PID-based temp name.
  if [[ ! -f $path || -L $path || $(stat -c %s "$path" 2>/dev/null || echo 0) -ne $bytes ]]; then
    [[ -e $path || -L $path ]] && mv -f -- "$path" "${path}.invalid.$(date +%s)" || true
    tmp=$(mktemp -- "${path}.new.XXXXXXXX")
    head -c "$bytes" /dev/urandom > "$tmp"
    chown "$owner:$owner" "$tmp"; chmod 0600 "$tmp"
    mv -fT -- "$tmp" "$path"
  fi
  chown "$owner:$owner" "$path"; chmod 0600 "$path"
  [[ $(stat -c '%U:%G:%a' "$path") == "$owner:$owner:600" ]] || fail "Schlüsselrechte für $path konnten nicht gesetzt werden."
}

# Shared only by the root Rust broker and the unprivileged gedefense control
# plane. It lives outside the private 0700 runtime-state directory so both
# sandboxed services can traverse the parent path without DAC-bypass powers.
# Exact root:gedefense 0640 avoids broad CAP_DAC_OVERRIDE/CAP_DAC_READ_SEARCH.
ensure_core_ipc_key(){
  local path=$CORE_KEY_FILE tmp
  # FIND-003: atomic mktemp+rename instead of redirecting random bytes directly
  # into the final root:gedefense key path.
  if [[ ! -f $path || -L $path || $(stat -c %s "$path" 2>/dev/null || echo 0) -ne 32 ]]; then
    [[ -e $path || -L $path ]] && mv -f -- "$path" "${path}.invalid.$(date +%s)" || true
    tmp=$(mktemp -- "${path}.new.XXXXXXXX")
    head -c 32 /dev/urandom > "$tmp"
    chown root:gedefense "$tmp"
    chmod 0640 "$tmp"
    mv -fT -- "$tmp" "$path"
  fi
  chown root:gedefense "$path"
  chmod 0640 "$path"
  [[ $(stat -c '%U:%G:%a:%s' "$path") == 'root:gedefense:640:32' ]] || fail "Core-IPC-Schlüsselrechte konnten nicht sicher gesetzt werden."
  log "Core-IPC-Schlüsselprofil: $(stat -c '%U:%G mode=%a bytes=%s' "$path")"
}

ensure_storage_key(){
  local path=$STORAGE_KEY_FILE tmp
  # FIND-003: atomic mktemp+rename instead of redirecting random bytes directly
  # into the final root:gedefense key path.
  if [[ ! -f $path || -L $path || $(stat -c %s "$path" 2>/dev/null || echo 0) -ne 32 ]]; then
    [[ -e $path || -L $path ]] && mv -f -- "$path" "${path}.invalid.$(date +%s)" || true
    tmp=$(mktemp -- "${path}.new.XXXXXXXX")
    head -c 32 /dev/urandom > "$tmp"
    chown root:gedefense "$tmp"
    chmod 0640 "$tmp"
    mv -fT -- "$tmp" "$path"
  fi
  chown root:gedefense "$path"
  chmod 0640 "$path"
  [[ $(stat -c '%U:%G:%a:%s' "$path") == 'root:gedefense:640:32' ]] || fail "Storage-Master-Key konnte nicht sicher gesetzt werden."
  log "AES-256-GCM Storage-Key: root:gedefense mode=640 bytes=32"
}

# POINT 2: provision the privileged parser-cell helper material exactly once.
# - VGTGC2 HMAC key: 32 bytes, 0640 root:gedefense (helper reads it as root, the
#   control plane signs its requests with it),
# - append-only burn ledger: 0640 root:gedefense regular file (the helper appends
#   to it; the unit's ReadWritePaths contract requires it to exist),
# - /etc/vgt/gedefense/parser-profiles.conf: header-only packaged default, only
#   created when missing so operator-added verified profiles are never touched.
ensure_cell_helper_material(){
  local tmp
  if [[ ! -f $CELL_HELPER_KEY || -L $CELL_HELPER_KEY || $(stat -c %s "$CELL_HELPER_KEY" 2>/dev/null || echo 0) -ne 32 ]]; then
    [[ -e $CELL_HELPER_KEY || -L $CELL_HELPER_KEY ]] && mv -f -- "$CELL_HELPER_KEY" "${CELL_HELPER_KEY}.invalid.$(date +%s)" || true
    tmp=$(mktemp -- "${CELL_HELPER_KEY}.new.XXXXXXXX")
    head -c 32 /dev/urandom > "$tmp"
    chown root:gedefense "$tmp"; chmod 0640 "$tmp"
    mv -fT -- "$tmp" "$CELL_HELPER_KEY"
  fi
  chown root:gedefense "$CELL_HELPER_KEY"; chmod 0640 "$CELL_HELPER_KEY"
  [[ $(stat -c '%U:%G:%a:%s' "$CELL_HELPER_KEY") == 'root:gedefense:640:32' ]] ||
    fail "Cell-Helper-Schlüsselrechte konnten nicht sicher gesetzt werden."

  if [[ ! -f $PARSER_BURN_LEDGER || -L $PARSER_BURN_LEDGER ]]; then
    [[ -e $PARSER_BURN_LEDGER || -L $PARSER_BURN_LEDGER ]] && mv -f -- "$PARSER_BURN_LEDGER" "${PARSER_BURN_LEDGER}.invalid.$(date +%s)" || true
    tmp=$(mktemp -- "${PARSER_BURN_LEDGER}.new.XXXXXXXX")
    : > "$tmp"
    chown root:gedefense "$tmp"; chmod 0640 "$tmp"
    mv -fT -- "$tmp" "$PARSER_BURN_LEDGER"
  fi
  chown root:gedefense "$PARSER_BURN_LEDGER"; chmod 0640 "$PARSER_BURN_LEDGER"
  [[ $(stat -c '%U:%G:%a' "$PARSER_BURN_LEDGER") == 'root:gedefense:640' ]] ||
    fail "Parser-Burn-Ledger-Rechte konnten nicht sicher gesetzt werden."

  [[ -f "$PAYLOAD/templates/parser-profiles.conf" && ! -L "$PAYLOAD/templates/parser-profiles.conf" ]] ||
    fail "Parser-Profil-Template fehlt im Payload."
  install -d -o root -g root -m 0755 /usr/share/gedefense
  install -o root -g root -m 0644 "$PAYLOAD/templates/parser-profiles.conf" "$PARSER_PROFILE_TEMPLATE"
  if [[ -L $PARSER_PROFILE_FILE ]]; then
    fail "Parser-Profilpfad ist ein Symlink: $PARSER_PROFILE_FILE"
  fi
  if [[ ! -f $PARSER_PROFILE_FILE ]]; then
    install -o root -g root -m 0640 "$PARSER_PROFILE_TEMPLATE" "$PARSER_PROFILE_FILE"
  fi
  chown root:root "$PARSER_PROFILE_FILE"; chmod 0640 "$PARSER_PROFILE_FILE"
  [[ $(stat -c '%U:%G:%a' "$PARSER_PROFILE_FILE") == 'root:root:640' ]] ||
    fail "Parser-Profil-Dateirechte konnten nicht sicher gesetzt werden."
  if grep -Eq '^\[profile ' "$PARSER_PROFILE_FILE"; then
    log "Parser-Profile: $(grep -c '^\[profile ' "$PARSER_PROFILE_FILE") operator-/paketverwaltete Profile vorhanden."
  else
    log "Parser-Profile: Default ohne Profil (header-only); CELL_CREATE bleibt bis zur Profilpflege profile-unknown."
  fi
}

ensure_token(){
  local tmp
  if [[ ! -f $TOKEN_FILE || -L $TOKEN_FILE ]] || ! python3 - "$TOKEN_FILE" <<'PY' >/dev/null 2>&1
import base64, pathlib, sys
raw=pathlib.Path(sys.argv[1]).read_text().strip(); pad='='*((4-len(raw)%4)%4)
assert len(base64.urlsafe_b64decode(raw+pad))==32
PY
  then
    # FIND-003: create the secret in a 0600 mktemp file and rename it into place.
    tmp=$(mktemp -- "${TOKEN_FILE}.new.XXXXXXXX")
    if ! python3 - "$tmp" <<'PY'
import base64, pathlib, secrets, sys
pathlib.Path(sys.argv[1]).write_text(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip('=')+'\n')
PY
    then
      rm -f -- "$tmp"
      fail "Gateway-Token konnte nicht erzeugt werden."
    fi
    chown gedefense:gedefense "$tmp"; chmod 0600 "$tmp"
    mv -fT -- "$tmp" "$TOKEN_FILE"
  fi
  chown gedefense:gedefense "$TOKEN_FILE"; chmod 0600 "$TOKEN_FILE"
  [[ $(stat -c '%U:%G:%a' "$TOKEN_FILE") == 'gedefense:gedefense:600' ]] || fail "Gateway-Token-Rechte konnten nicht gesetzt werden."

  local claim_file="${TOKEN_FILE}.gateway-claim"
  if [[ ! -f $claim_file || -L $claim_file || $(stat -c %s -- "$claim_file" 2>/dev/null || echo 0) -lt 32 ]]; then
    tmp=$(mktemp -- "${claim_file}.new.XXXXXXXX")
    if ! head -c 32 /dev/urandom > "$tmp" || [[ $(stat -c %s -- "$tmp" 2>/dev/null || echo 0) -ne 32 ]]; then
      rm -f -- "$tmp"
      fail "Gateway-Claim-Schlüssel konnte nicht erzeugt werden."
    fi
    chown gedefense:gedefense "$tmp"; chmod 0600 "$tmp"
    mv -fT -- "$tmp" "$claim_file"
  fi
  chown gedefense:gedefense "$claim_file"; chmod 0600 "$claim_file"
  [[ $(stat -c '%U:%G:%a' "$claim_file") == 'gedefense:gedefense:600' ]] || fail "Gateway-Claim-Schlüssel-Rechte konnten nicht gesetzt werden."
}

prepare_secrets(){
  ensure_token
  ensure_core_ipc_key
  ensure_storage_key
  ensure_cell_helper_material
  ensure_raw_key "$XDR_KEY_FILE" 32
  ensure_raw_key "$RUNTIME_KEY_FILE" 32
  ensure_raw_key "$SESSION_KEY_FILE" 32 gedefense-access
  if valid_password_record; then
    log "Bestehendes Dashboard-Passwort wird übernommen."
  else
    create_password_record
  fi
  # The gateway runs as gedefense-access and intentionally cannot read the
  # control-plane user's files. This record is its own credential, not a shared
  # file: root prepares it and the dedicated service owner reads it as 0600.
  chown gedefense-access:gedefense-access "$PASSWORD_FILE"; chmod 0600 "$PASSWORD_FILE"
  [[ $(stat -c '%U:%G:%a' "$PASSWORD_FILE") == 'gedefense-access:gedefense-access:600' ]] || fail "Gateway-Passwortdatei hat falsche Rechte."
}

install_rust_toolchains(){
  export RUSTUP_HOME=${RUSTUP_HOME:-/root/.rustup}
  export CARGO_HOME=${CARGO_HOME:-/root/.cargo}
  export PATH="$CARGO_HOME/bin:$PATH"
  # FIND-002: the installer never downloads executable toolchains or crates from
  # the network (`curl | sh`, `cargo install` are removed). The pinned Rust
  # toolchains, rust-src and bpf-linker must come from the signed release or an
  # offline toolchain archive pinned in TOOLCHAINS.lock; otherwise fail closed
  # with an explicit operator instruction instead of executing remote code.
  have rustup \
    || fail "rustup fehlt. Der Installer lädt keine Toolchains aus dem Netz: Rust ${RUST_STABLE_TOOLCHAIN}, ${RUST_NIGHTLY_TOOLCHAIN} (mit rust-src) und bpf-linker ${BPF_LINKER_VERSION} aus dem signierten Release-/Offline-Toolchain-Archiv installieren (TOOLCHAINS.lock) und erneut starten."
  rustc +"$RUST_STABLE_TOOLCHAIN" --version >/dev/null 2>&1 \
    || fail "Rust-Toolchain ${RUST_STABLE_TOOLCHAIN} fehlt (gepinnte Offline-/Release-Toolchain erforderlich)."
  rustc +"$RUST_NIGHTLY_TOOLCHAIN" --version >/dev/null 2>&1 \
    || fail "Rust-Toolchain ${RUST_NIGHTLY_TOOLCHAIN} fehlt (gepinnte Offline-/Release-Toolchain erforderlich)."
  rustup component list --toolchain "$RUST_NIGHTLY_TOOLCHAIN" --installed 2>/dev/null | grep -qx 'rust-src' \
    || fail "rust-src für ${RUST_NIGHTLY_TOOLCHAIN} fehlt (rust-src aus der gepinnten Toolchain-Installation erforderlich)."
  have bpf-linker \
    || fail "bpf-linker fehlt. bpf-linker ${BPF_LINKER_VERSION} aus dem signierten Release-/Offline-Toolchain-Archiv installieren (kein cargo install im Installer)."
  [[ $(bpf-linker --version 2>/dev/null | awk '{print $2}') == "$BPF_LINKER_VERSION" ]] \
    || fail "bpf-linker ${BPF_LINKER_VERSION} erforderlich (gepinnt in TOOLCHAINS.lock); installierte Version ist $(bpf-linker --version 2>/dev/null || echo unbekannt)."
  rustc +"$RUST_STABLE_TOOLCHAIN" --version | tee -a "$LOG_FILE"
  rustc +"$RUST_NIGHTLY_TOOLCHAIN" --version | tee -a "$LOG_FILE"
  bpf-linker --version | tee -a "$LOG_FILE"
}

build_rust_stack(){
  BUILD_ROOT="$WORK/build"
  mkdir -p "$BUILD_ROOT"
  cp -a -- "$PAYLOAD/rust" "$BUILD_ROOT/rust"
  if [[ $EFFECTIVE_TRUST_MODE == "prebuilt" && $BUILD_RUST_FROM_SOURCE -eq 0 ]]; then
    CORE_BUILT_BIN="$PAYLOAD/libexec/gedefense-core"
    EBPF_BUILT_BIN="$PAYLOAD/lib/gedefense/gedefense-ebpf"
    CELL_HELPER_BIN="$PAYLOAD/bin/gedefense-cell-helper"
    chmod 0755 "$CORE_BUILT_BIN" "$CELL_HELPER_BIN"
    [[ -s $EBPF_BUILT_BIN ]] || fail "Signiertes eBPF-Artefakt fehlt im Payload."
    [[ $("$CORE_BUILT_BIN" --version) == "$PRODUCT_VERSION" ]] || fail "Signierte Rust-Core-Version ist falsch."
    log "Rust Core, eBPF und Parser-Cell-Helper: signierte Prebuilt-Artefakte aus dem verifizierten Payload."
    return 0
  fi
  export RUSTUP_HOME=${RUSTUP_HOME:-/root/.rustup}
  export CARGO_HOME=${CARGO_HOME:-/root/.cargo}
  export PATH="$CARGO_HOME/bin:$PATH"
  # FIND-002: every cargo invocation is --locked, so crate downloads are integrity
  # pinned by the Cargo.lock that is itself covered by the signed release payload
  # (the lock file is not re-generated and no unpinned version can be pulled in).
  log "Kompiliere Rust eBPF/XDP für den Zielkernel. Das kann einige Minuten dauern."
  [[ -f "$BUILD_ROOT/rust/Cargo.lock" ]] || fail "Gepinntes Rust Cargo.lock fehlt."
  cargo +"$RUST_NIGHTLY_TOOLCHAIN" build --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-ebpf --release --target bpfel-unknown-none -Z build-std=core >>"$LOG_FILE" 2>&1
  log "Kompiliere privilegierten Rust Response Broker."
  cargo +"$RUST_STABLE_TOOLCHAIN" test --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-common -p gedefense-core >>"$LOG_FILE" 2>&1
  if rustup +"$RUST_STABLE_TOOLCHAIN" target list --installed 2>/dev/null | grep -qx 'x86_64-unknown-linux-musl'; then
    log "Baue static-PIE musl Core-Binary (LD_PRELOAD-resistent)."
    RUSTFLAGS='-C target-feature=+crt-static' cargo +"$RUST_STABLE_TOOLCHAIN" build --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-core --release --target x86_64-unknown-linux-musl >>"$LOG_FILE" 2>&1
    CORE_BUILT_BIN="$BUILD_ROOT/rust/target/x86_64-unknown-linux-musl/release/gedefense-core"
  else
    log "Hinweis: x86_64-unknown-linux-musl Target nicht lokal installiert; kompiliere gedefense-core gegen Host-glibc."
    cargo +"$RUST_STABLE_TOOLCHAIN" build --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-core --release >>"$LOG_FILE" 2>&1
    CORE_BUILT_BIN="$BUILD_ROOT/rust/target/release/gedefense-core"
  fi
  EBPF_BUILT_BIN="$BUILD_ROOT/rust/target/bpfel-unknown-none/release/gedefense-ebpf"
  [[ -s "$EBPF_BUILT_BIN" ]] || fail "eBPF-Artefakt fehlt."
  [[ -x "$CORE_BUILT_BIN" ]] || chmod 0755 "$CORE_BUILT_BIN"
  [[ $("$CORE_BUILT_BIN" --version) == "$PRODUCT_VERSION" ]] || fail "Rust-Core-Version ist falsch."
  # POINT 2: prebuilt trust mode ships a hash-bound helper in the payload; source
  # trust mode builds it from the signed source tree (same cargo invocation
  # discipline as core/eBPF, --locked against the payload Cargo.lock).
  if [[ -f "$PAYLOAD/bin/gedefense-cell-helper" && ! -L "$PAYLOAD/bin/gedefense-cell-helper" ]]; then
    CELL_HELPER_BIN="$PAYLOAD/bin/gedefense-cell-helper"
    log "Parser-Cell-Helper: signiertes Prebuilt-Artefakt aus dem Payload."
  else
    log "Kompiliere privilegierten Parser-Cell-Helper aus dem Quell-Payload."
    cargo +"$RUST_STABLE_TOOLCHAIN" test --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-cell-helper >>"$LOG_FILE" 2>&1
    cargo +"$RUST_STABLE_TOOLCHAIN" build --locked --manifest-path "$BUILD_ROOT/rust/Cargo.toml" -p gedefense-cell-helper --release >>"$LOG_FILE" 2>&1
    CELL_HELPER_BIN="$BUILD_ROOT/rust/target/release/gedefense-cell-helper"
    [[ -x "$CELL_HELPER_BIN" ]] || fail "Parser-Cell-Helper-Build fehlgeschlagen."
    log "Parser-Cell-Helper aus dem Quell-Payload gebaut (nicht remote attestiert, dokumentierte Grenze)."
  fi
}

write_config_and_baseline(){
  install -o root -g root -m 0644 "$TRUST_WORK/pqc-root-keys.json" "$PQC_ROOT_KEYS_FILE"
  [[ $(stat -c '%U:%G:%a' "$PQC_ROOT_KEYS_FILE") == 'root:root:644' ]] \
    || fail "PQC-Root-Key-Registry-Rechte konnten nicht auf root:root:644 gesetzt werden."
  install -o root -g gedefense -m 0640 "$PAYLOAD/templates/malware-hashes.sha256" "$MALWARE_HASH_FILE"
  if [[ -f "$PAYLOAD/templates/geoip.csv" ]]; then
    install -o gedefense -g gedefense -m 0640 "$PAYLOAD/templates/geoip.csv" "$STATE/geoip.csv"
  fi
  if [[ -f "$PAYLOAD/templates/geoip.csv.sha256" ]]; then
    install -o gedefense -g gedefense -m 0640 "$PAYLOAD/templates/geoip.csv.sha256" "$STATE/geoip.csv.sha256"
  fi
  python3 - "$PAYLOAD/templates/gedefense.toml" "$CONFIG_FILE" "$INTERFACE" "$MANAGEMENT_ALLOWLIST" "$(hostname -s)" <<'PY'
import pathlib, re, sys
template,out,iface,allowlist,hostname=sys.argv[1:]
prev_path=pathlib.Path(out)
prev_vals={}
if prev_path.is_file() and not prev_path.is_symlink():
    sec=""
    preserve={
        ("l7","mode"),("l7","inline_enabled"),("l7","inline_upstream"),("l7","inline_max_response_bytes"),
        ("kinetic","syn_threshold"),("kinetic","ban_ttl_seconds"),
        ("feeds","trusted_signing_keys"),("feeds","local_signing"),("feeds","signing_key_file"),
    }
    for raw in prev_path.read_text(errors="replace").splitlines():
        s=raw.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("[") and s.endswith("]"):
            sec=s[1:-1].strip()
            continue
        m=re.match(r'^([A-Za-z0-9_]+)\s*=\s*(.+)$', s)
        if m and (sec,m.group(1)) in preserve:
            prev_vals[(sec,m.group(1))]=raw
text=pathlib.Path(template).read_text()
name='VGT-Beta-'+re.sub(r'[^A-Za-z0-9_.-]','-',hostname)[:48]
text=text.replace('name = "VGT-Beta-Node"', f'name = "{name}"')
text=text.replace('interface = "auto"', f'interface = "{iface}"')
text=text.replace('listen = "127.0.0.1:9843"', 'listen = "127.0.0.1:9844"')
text=text.replace('allowlist = ""', f'allowlist = "{allowlist}"')
if prev_vals:
    lines=text.splitlines()
    out_lines=[]
    sec=""
    applied=set()
    for line in lines:
        s=line.strip()
        if s.startswith("[") and s.endswith("]"):
            if ("kinetic","syn_threshold") in prev_vals and sec=="kinetic" and ("kinetic","syn_threshold") not in applied:
                out_lines.append(prev_vals[("kinetic","syn_threshold")])
                applied.add(("kinetic","syn_threshold"))
            sec=s[1:-1].strip()
            out_lines.append(line)
            continue
        m=re.match(r'^([A-Za-z0-9_]+)\s*=\s*.+$', s)
        if m and (sec,m.group(1)) in prev_vals:
            out_lines.append(prev_vals[(sec,m.group(1))])
            applied.add((sec,m.group(1)))
        else:
            out_lines.append(line)
    text="\n".join(out_lines)+"\n"
pathlib.Path(out).write_text(text)
PY
  chown root:gedefense "$CONFIG_FILE"; chmod 0640 "$CONFIG_FILE"
  local control_hash core_hash access_hash
  control_hash=$(sha256sum "$RELEASE/bin/gedefense-control" | awk '{print $1}')
  core_hash=$(sha256sum "$RELEASE/libexec/gedefense-core" | awk '{print $1}')
  access_hash=$(sha256sum "$RELEASE/bin/gedefense-access" | awk '{print $1}')
  python3 - "$BASELINE_FILE" "$control_hash" "$core_hash" "$access_hash" <<'PY'
import json, pathlib, sys
out, control, core, access=sys.argv[1:]
doc={"version":1,"profiles":[
 {"executable":"/opt/vgt/gedefense/current/bin/gedefense-control","sha256":control,"allowed_parents":["/usr/lib/systemd/systemd"],"allow_external_network":True,"allowed_remote_ports":[53,443]},
 {"executable":"/opt/vgt/gedefense/current/libexec/gedefense-core","sha256":core,"allowed_uids":[0],"allowed_parents":["/usr/lib/systemd/systemd"],"allow_external_network":False},
 {"executable":"/opt/vgt/gedefense/current/bin/gedefense-access","sha256":access,"allowed_parents":["/usr/lib/systemd/systemd"],"allow_external_network":True}
]}
pathlib.Path(out).write_text(json.dumps(doc,indent=2)+'\n')
PY
  chown root:gedefense "$BASELINE_FILE"; chmod 0640 "$BASELINE_FILE"
}

stage_release(){
  local staging="${RELEASE}.staging.$$" stamp
  rm -rf -- "$staging"
  install -d -o root -g root -m 0755 "$staging/bin" "$staging/libexec" "$staging/lib/gedefense" "$staging/share" "$staging/share/integration/nginx"
  install -o root -g root -m 0755 "$PAYLOAD/bin/gedefense-control" "$staging/bin/gedefense-control"
  install -o root -g root -m 0755 "$PAYLOAD/bin/gedefense-access" "$staging/bin/gedefense-access"
  install -o root -g root -m 0755 "$CORE_BUILT_BIN" "$staging/libexec/gedefense-core"
  # POINT 2: the helper is prebuilt in the signed payload or built from the
  # signed source payload above; it is never rebuilt from untrusted input.
  install -o root -g root -m 0755 "$CELL_HELPER_BIN" "$staging/libexec/gedefense-cell-helper"
  install -o root -g root -m 0644 "$EBPF_BUILT_BIN" "$staging/lib/gedefense/gedefense-ebpf"
  install -o root -g root -m 0644 "$BUILD_ROOT/rust/Cargo.lock" "$staging/share/Cargo.lock"
  if [[ $EFFECTIVE_TRUST_MODE != "prebuilt" || $BUILD_RUST_FROM_SOURCE -eq 1 ]]; then
    python3 - "$staging/share/host-build-attestation.json" "$PRODUCT_VERSION" "$EFFECTIVE_TRUST_MODE" "$CORE_BUILT_BIN" "$EBPF_BUILT_BIN" "$CELL_HELPER_BIN" <<'PYATT'
import hashlib, json, pathlib, sys
out, version, mode, core_p, ebpf_p, helper_p = sys.argv[1:]
def digest(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
doc = {
    "schema": "vgt.gedefense.host-build-attestation.v1",
    "version": version,
    "trust_mode": mode,
    "host_rebuilt": True,
    "remote_attested": False,
    "artifacts": {
        "gedefense-core": digest(core_p),
        "gedefense-ebpf": digest(ebpf_p),
        "gedefense-cell-helper": digest(helper_p),
    },
}
pathlib.Path(out).write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYATT
    chmod 0644 "$staging/share/host-build-attestation.json"
  fi
  install -o root -g root -m 0644 "$PAYLOAD/share/README.md" "$staging/share/README.md"
  # POINT 2 deployment-gate input: the signed release manifest travels with the
  # deployed release so scripts/validate-installed-linux-host.sh can prove that
  # core/control/eBPF/helper bytes still match the signed manifest.
  if [[ -f "$PAYLOAD/share/release-manifest.signed.json" ]]; then
    install -o root -g root -m 0644 "$PAYLOAD/share/release-manifest.signed.json" "$staging/share/release-manifest.signed.json"
  fi
  if [[ -f "$PAYLOAD/share/sbom.spdx.json" ]]; then
    install -o root -g root -m 0644 "$PAYLOAD/share/sbom.spdx.json" "$staging/share/sbom.spdx.json"
  fi
  if [[ -f "$PAYLOAD/share/build-provenance.json" ]]; then
    install -o root -g root -m 0644 "$PAYLOAD/share/build-provenance.json" "$staging/share/build-provenance.json"
  fi
  install -o root -g root -m 0644 "$PAYLOAD/integration/nginx/gedefense-l7.conf.example" "$staging/share/integration/nginx/gedefense-l7.conf.example"
  install -o root -g root -m 0644 "$PAYLOAD/integration/nginx/README.md" "$staging/share/integration/nginx/README.md"
  # Track B 6.4.0: the updater slot contract publishes the release version in
  # the release root (<release>/VERSION). share/VERSION remains for the existing
  # resolve_installed_version compatibility; both files are covered by
  # share/SHA256SUMS (written below, after both VERSION files exist).
  printf '%s\n' "$PRODUCT_VERSION" > "$staging/VERSION"
  printf '%s\n' "$PRODUCT_VERSION" > "$staging/share/VERSION"
  (cd "$staging" && find . -type f -print0 | sort -z | xargs -0 sha256sum > share/SHA256SUMS)
  chmod 0644 "$staging/VERSION" "$staging/share/VERSION" "$staging/share/SHA256SUMS"
  find "$staging" -type d -exec chmod 0755 {} +

  if [[ -e $RELEASE || -L $RELEASE ]]; then
    stamp=$(date +%s)
    ARCHIVED_RELEASE="${RELEASE}.preupgrade.${stamp}"
    mv -- "$RELEASE" "$ARCHIVED_RELEASE"
    [[ $OLD_CURRENT == "$RELEASE" ]] && OLD_CURRENT=$ARCHIVED_RELEASE
    [[ $OLD_PREVIOUS == "$RELEASE" ]] && OLD_PREVIOUS=$ARCHIVED_RELEASE
    log "Vorhandenes gleichnamiges Release archiviert: $ARCHIVED_RELEASE"
  fi
  mv -- "$staging" "$RELEASE"
  NEW_RELEASE_STAGED=1
}

tls_identity_compatible(){
  [[ -f $CERT_FILE && -f $TLS_KEY_FILE && ! -L $CERT_FILE && ! -L $TLS_KEY_FILE ]] || return 1
  openssl x509 -in "$CERT_FILE" -noout -checkend 86400 >/dev/null 2>&1 || return 1
  local certificate_public key_public
  if [[ $PUBLIC_HOST == *:* || $PUBLIC_HOST =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    openssl x509 -in "$CERT_FILE" -noout -checkip "$PUBLIC_HOST" >/dev/null 2>&1 || return 1
  else
    openssl x509 -in "$CERT_FILE" -noout -checkhost "$PUBLIC_HOST" >/dev/null 2>&1 || return 1
  fi
  certificate_public=$(openssl x509 -in "$CERT_FILE" -pubkey -noout | sha256sum | cut -d' ' -f1) || return 1
  key_public=$(openssl pkey -in "$TLS_KEY_FILE" -pubout 2>/dev/null | sha256sum | cut -d' ' -f1) || return 1
  [[ -n $certificate_public && $certificate_public == "$key_public" ]]
}

generate_tls(){
  if [[ ! -e $CERT_FILE && -f "${ACCESS_DIR}/access.crt" && ! -L "${ACCESS_DIR}/access.crt" ]]; then
    install -o root -g gedefense -m 0644 "${ACCESS_DIR}/access.crt" "$CERT_FILE"
  fi
  if tls_identity_compatible; then
    log "Bestehende kompatible TLS-Identität wird übernommen."
  else
    rm -f -- "$CERT_FILE" "$TLS_KEY_FILE"
    "$RELEASE/bin/gedefense-access" --generate-self-signed --public-host="${PUBLIC_HOST}:${PUBLIC_PORT}" --tls-cert="$CERT_FILE" --tls-key="$TLS_KEY_FILE"
    tls_identity_compatible || fail "Neu erzeugte TLS-Identität ist ungültig."
  fi
  chown root:gedefense "$CERT_FILE"; chmod 0644 "$CERT_FILE"
  install -o gedefense-access -g gedefense-access -m 0644 "$CERT_FILE" "${ACCESS_DIR}/access.crt"
  # FIND-003: the TLS private key is root-only 0600. The gateway runs as
  # gedefense-access and receives it as a systemd LoadCredential; neither the
  # control-plane account nor the gateway account may read the canonical file.
  chown root:root "$TLS_KEY_FILE"; chmod 0600 "$TLS_KEY_FILE"
  [[ $(stat -c '%U:%G:%a' "$TLS_KEY_FILE") == 'root:root:600' ]] \
    || fail "TLS-Key-Rechte konnten nicht auf root:root:600 gesetzt werden."
  [[ $(stat -c '%U:%G:%a' "$CERT_FILE") == 'root:gedefense:644' ]] \
    || fail "TLS-Zertifikatsrechte konnten nicht auf root:gedefense:644 gesetzt werden."
}
capture_pre_upgrade_status(){
  [[ -f $TOKEN_FILE && ! -L $TOKEN_FILE && -r $TOKEN_FILE ]] || return 0
  local tok raw
  tok=$(tr -d '\r\n' < "$TOKEN_FILE" 2>/dev/null || true)
  [[ -n $tok ]] || return 0
  raw=$(curl -fsS --max-time 3 -H "Authorization: Bearer $tok" "http://127.0.0.1:${BACKEND_PORT}/api/v1/status" 2>/dev/null || true)
  [[ -n $raw ]] || return 0
  local parsed
  parsed=$(printf '%s' "$raw" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
rel = d.get("release") or {}
pol = d.get("policy") or {}
phase = str(rel.get("phase") or "").strip().lower()
kstate = str(rel.get("kernel_policy_state") or "").strip().lower()
pq = "1" if rel.get("policy_quarantined") else "0"
perr = str(pol.get("error") or "").replace("\t", " ").replace("\n", " ").strip()
print(f"{phase}\t{kstate}\t{pq}\t{perr}")
'
  ) || true
  if [[ -n $parsed ]]; then
    IFS=$'\t' read -r PRE_UPGRADE_PHASE PRE_UPGRADE_KERNEL_POLICY_STATE PRE_UPGRADE_POLICY_QUARANTINED PRE_UPGRADE_POLICY_ERROR <<< "$parsed"
    log "Vor-Upgrade-Status: phase=${PRE_UPGRADE_PHASE:-unbekannt} kernel=${PRE_UPGRADE_KERNEL_POLICY_STATE:-unbekannt} policy_quarantined=${PRE_UPGRADE_POLICY_QUARANTINED}"
  fi
}

backup_activation_state(){
  BACKUP_DIR="$WORK/activation-backup"
  mkdir -p "$BACKUP_DIR"
  for unit in gedefense-bpffs.service gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service gedefense-cell-helper.service; do
    [[ -f /etc/systemd/system/$unit ]] && cp -a -- "/etc/systemd/system/$unit" "$BACKUP_DIR/$unit" || true
    [[ -d /etc/systemd/system/${unit}.d ]] && cp -a -- "/etc/systemd/system/${unit}.d" "$BACKUP_DIR/${unit}.d" || true
  done
  [[ -L $CURRENT ]] && OLD_CURRENT=$(readlink -f -- "$CURRENT" 2>/dev/null || readlink "$CURRENT") || true
  [[ -L $PREVIOUS ]] && OLD_PREVIOUS=$(readlink -f -- "$PREVIOUS" 2>/dev/null || readlink "$PREVIOUS") || true
  systemctl is-active --quiet gedefense-observe.service && OLD_OBSERVE_ACTIVE=1 || true
  systemctl is-active --quiet gedefense-access.service && OLD_ACCESS_ACTIVE=1 || true
  systemctl is-active --quiet gedefense-core.service && OLD_CORE_ACTIVE=1 || true
  systemctl is-active --quiet "${CAPTURE_HELPER_UNIT}" && OLD_CAPTURE_HELPER_ACTIVE=1 || true
  systemctl is-active --quiet gedefense-control.service && OLD_CONTROL_ACTIVE=1 || true
  systemctl is-active --quiet gedefense-bpffs.service && OLD_BPFFS_ACTIVE=1 || true
  capture_pre_upgrade_status
  # Quiesce running services before snapshotting state or overwriting config/baseline
  # so policy.json, policy.json.floor and policy.json.lastgood share one consistent generation
  # and the previous daemon never fires spurious xdr degraded events on gedefense.toml writes.
  stop_gedefense_units gedefense-access.service gedefense-observe.service gedefense-control.service "${CAPTURE_HELPER_UNIT}" gedefense-core.service "${CELL_HELPER_UNIT}"
  backup_path "$CONFIG_FILE" config.toml
  backup_path "$BASELINE_FILE" xdr-baseline.json
  backup_path "$MALWARE_HASH_FILE" malware-hashes.sha256
  backup_path "$PQC_ROOT_KEYS_FILE" pqc-root-keys.json
  backup_path "$CERT_FILE" access.crt
  backup_path "$TLS_KEY_FILE" access.key
  backup_path "$CORE_KEY_FILE" core-ipc.key
  backup_path "$STORAGE_KEY_FILE" storage-master.key
  backup_path "$PASSWORD_FILE" access-password
  backup_path "$TOKEN_FILE" dashboard.token
  backup_path "${TOKEN_FILE}.gateway-claim" dashboard.token.gateway-claim
  backup_path "$XDR_KEY_FILE" xdr-log.key
  backup_path "$RUNTIME_KEY_FILE" runtime-settings.key
  backup_path "$SESSION_KEY_FILE" access-session.key
  # POINT 2: helper key/profile are only created when missing; back them up so a
  # failed activation restores the pre-update state instead of rotating trust.
  backup_path "$CELL_HELPER_KEY" cell-helper.key
  backup_path "$PARSER_PROFILE_FILE" parser-profiles.conf
  backup_path "$POLICY_STATE_FILE" policy.json
  backup_path "$POLICY_FLOOR_FILE" policy.json.floor
  backup_path "$POLICY_LASTGOOD_FILE" policy.json.lastgood
  backup_path "$RELEASE_QUALIFICATION_FILE" release-qualification.json
  backup_path "$ACCESS_SECRET_COPY" gedefense-access-secret-copy
  backup_path "$POLICY_PRIVATE_KEY_FILE" policy.ed25519
  backup_path "$POLICY_PUBLIC_KEY_FILE" policy.ed25519.pub
  backup_path "$INCIDENT_LOG_FILE" incidents.jsonl
  backup_path "$INCIDENT_HEAD_FILE" incidents.jsonl.head
  backup_path "$BEHAVIOR_FILE" behavior-profiles.json
  backup_path "$RUNTIME_SETTINGS_FILE" runtime-settings.json
  ACTIVATING=1
}

install_units(){
  # Remove stale RC/hotfix drop-ins that could override the full-stack binaries.
  rm -rf -- /etc/systemd/system/gedefense-bpffs.service.d /etc/systemd/system/gedefense-core.service.d /etc/systemd/system/gedefense-capture-helper.service.d /etc/systemd/system/gedefense-control.service.d /etc/systemd/system/gedefense-access.service.d /etc/systemd/system/gedefense-cell-helper.service.d
  install -o root -g root -m 0644 "$PAYLOAD/systemd/gedefense-bpffs.service" /etc/systemd/system/gedefense-bpffs.service
  sed "s#--interface=auto#--interface=${INTERFACE}#" "$PAYLOAD/systemd/gedefense-core.service" > /etc/systemd/system/gedefense-core.service
  install -o root -g root -m 0644 "$PAYLOAD/systemd/gedefense-capture-helper.service" "/etc/systemd/system/${CAPTURE_HELPER_UNIT}"
  install -o root -g root -m 0644 "$PAYLOAD/systemd/gedefense-control.service" /etc/systemd/system/gedefense-control.service
  # POINT 2: root helper unit; @RELEASE@ is rendered to the release symlink like
  # gedefense-access.service in this installer.
  sed -e "s#@RELEASE@#${BASE}/current#g" "$PAYLOAD/systemd/gedefense-cell-helper.service" > "/etc/systemd/system/${CELL_HELPER_UNIT}"
  chmod 0644 "/etc/systemd/system/${CELL_HELPER_UNIT}"
  if grep -q '@RELEASE@' "/etc/systemd/system/${CELL_HELPER_UNIT}"; then
    fail "Parser-Cell-Helper-Unit enthält einen unaufgelösten @RELEASE@-Platzhalter."
  fi
  # FIND-002: install the O_NOFOLLOW credential copier that the access unit's
  # ExecStartPre invokes as root. It is root-owned 0755 and never writable by the
  # gateway/control accounts; a missing or symlinked payload entry fails closed.
  install -d -o root -g root -m 0755 /usr/libexec/gedefense
  [[ -f "$PAYLOAD/scripts/gedefense-access-secret-copy" && ! -L "$PAYLOAD/scripts/gedefense-access-secret-copy" ]] \
    || fail "Gateway-Credential-Copy-Helper fehlt im Payload."
  install -o root -g root -m 0755 "$PAYLOAD/scripts/gedefense-access-secret-copy" "$ACCESS_SECRET_COPY"
  [[ $(stat -c '%U:%G:%a' "$ACCESS_SECRET_COPY") == 'root:root:755' ]] \
    || fail "Gateway-Credential-Copy-Helper-Rechte sind inkonsistent."
  # AP 6 B2: native A/B offline updater worker + path trigger. The worker is
  # installed root-only; releases/, current and previous are runtime layout and
  # are never modified here beyond the normal activation swap above.
  install -o root -g root -m 0755 "$PAYLOAD/bin/gedefense-updater" "$UPDATER_BIN"
  [[ $("$UPDATER_BIN" --version) == "gedefense-updater ${PRODUCT_VERSION}" ]] || fail "Updater-Worker-Version ist falsch."
  install -o root -g root -m 0644 "$PAYLOAD/systemd/gedefense-updater.service" /etc/systemd/system/gedefense-updater.service
  install -o root -g root -m 0644 "$PAYLOAD/systemd/gedefense-updater.path" /etc/systemd/system/gedefense-updater.path
  install -d -o root -g gedefense -m 0750 "$STATE/updates"
  install -d -o root -g gedefense -m 0770 "$STATE/updates/staged" "$STATE/updates/rejected"
  if [[ -f "$PAYLOAD/share/UPDATER.md" && ! -L "$PAYLOAD/share/UPDATER.md" ]]; then
    install -d -o root -g root -m 0755 /usr/share/gedefense
    install -o root -g root -m 0644 "$PAYLOAD/share/UPDATER.md" /usr/share/gedefense/UPDATER.md
  fi
  install -o root -g root -m 0644 "$PAYLOAD/tmpfiles/vgt-gedefense-l7.conf" "$L7_TMPFILES_CONFIG"
  systemd-tmpfiles --create "$L7_TMPFILES_CONFIG"
  [[ $(stat -c '%U:%G:%a' "$L7_RUNTIME_DIR") == 'gedefense:gedefense-l7:750' ]] || fail "L7-Runtime-Provisionierung ist inkonsistent."
  # POINT 2: install the packaged tmpfiles contract so a later boot keeps the
  # helper staging roots, ledger and header-only profile default provisioned (C
  # only copies the profile when missing). Not run here: the installer already
  # provisioned the exact ownership/modes above and must not flip the existing
  # STATE contract underneath the running control plane.
  install -o root -g root -m 0644 "$PAYLOAD/tmpfiles/vgt-gedefense.conf" /etc/tmpfiles.d/vgt-gedefense.conf
  # The gateway is internet-facing and runs under its own account, so that it can reach neither the
  # core IPC key nor the storage master key. It refuses any backend token that is not 0600 and its own
  # property, while the control plane's sandbox forbids handing the file over - the unit's root
  # pre-step therefore copies the token into the gateway's own state directory. Both directories must
  # exist with exactly this ownership before the unit starts, and the assertion below is what makes a
  # half-provisioned installation fail here instead of at the next reboot.
  # The parent belongs to the control plane, which writes the token there; the gateway only needs group
  # access to read it. Its own directories belong to the gateway, so it can hold the copied token and
  # its session key without ever touching the trust root.
  install -d -o gedefense -g gedefense-access -m 0750 "$ACCESS_STATE_PARENT"
  install -d -o gedefense-access -g gedefense-access -m 0750 "$ACCESS_DIR"
  install -d -o gedefense-access -g gedefense-access -m 0700 "$ACCESS_STATE_DIR"
  install -d -o root -g gedefense-access -m 0750 "$ACCESS_CREDENTIALS_DIR"
  [[ $(stat -c '%U:%G:%a' "$ACCESS_STATE_PARENT") == 'gedefense:gedefense-access:750' ]] || fail "Gateway-Ablage $ACCESS_STATE_PARENT ist inkonsistent."
  [[ $(stat -c '%U:%G:%a' "$ACCESS_DIR") == 'gedefense-access:gedefense-access:750' ]] || fail "Gateway-Ablage $ACCESS_DIR ist inkonsistent."
  [[ $(stat -c '%U:%G:%a' "$ACCESS_STATE_DIR") == 'gedefense-access:gedefense-access:700' ]] || fail "Gateway-Zustand $ACCESS_STATE_DIR ist inkonsistent."
  [[ $(stat -c '%U:%G:%a' "$ACCESS_CREDENTIALS_DIR") == 'root:gedefense-access:750' ]] || fail "Gateway-Credential-Ablage $ACCESS_CREDENTIALS_DIR ist inkonsistent."
  # The whole point of the separation: the internet-facing account must not reach the trust root. If any
  # of these reads succeeds, the separation is broken and the gateway can sign core commands or decrypt
  # the evidence store. su is used instead of sudo because it is present on a minimal target.
  # FIND-002: the account is created in ensure_service_accounts; a missing account is a hard failure
  # instead of silently skipping the separation proof.
  id -u gedefense-access >/dev/null 2>&1 || fail "Dienstkonto gedefense-access fehlt; Diensttrennung kann nicht geprüft werden."
  id -u gedefense-capture >/dev/null 2>&1 || fail "Dienstkonto gedefense-capture fehlt; Diensttrennung kann nicht geprüft werden."
  for secret in "$CORE_KEY_FILE" "$STORAGE_KEY_FILE" "$POLICY_PRIVATE_KEY_FILE" "$XDR_KEY_FILE" "$RUNTIME_KEY_FILE"; do
    if [[ -n $secret ]] && su -s /bin/sh gedefense-access -c "test -r '$secret'" 2>/dev/null; then
      fail "Trennungsprüfung: gedefense-access kann $secret lesen - die Diensttrennung ist unwirksam."
    fi
  done
  for secret in "$CORE_KEY_FILE" "$STORAGE_KEY_FILE" "$POLICY_PRIVATE_KEY_FILE" "$XDR_KEY_FILE" "$RUNTIME_KEY_FILE" "$CELL_HELPER_KEY" "$TOKEN_FILE"; do
    if [[ -n $secret ]] && su -s /bin/sh gedefense-capture -c "test -r '$secret'" 2>/dev/null; then
      fail "Trennungsprüfung: gedefense-capture kann $secret lesen - die Capture-Isolation ist unwirksam."
    fi
  done
  log "Trennungsprüfung: gedefense-access und gedefense-capture erreichen die Vertrauenswurzel nicht."
  sed -e "s#@RELEASE@#/opt/vgt/gedefense/current#g" -e "s#@PUBLIC_PORT@#${PUBLIC_PORT}#g" -e "s#@PUBLIC_HOST@#${PUBLIC_HOST}:${PUBLIC_PORT}#g" "$PAYLOAD/systemd/gedefense-access.service.in" > /etc/systemd/system/gedefense-access.service
  chmod 0644 /etc/systemd/system/gedefense-core.service /etc/systemd/system/gedefense-access.service
}

verify_units(){
  log "Validiere systemd-Sandbox und Service-Syntax."
  systemd-analyze verify \
    /etc/systemd/system/gedefense-bpffs.service \
    /etc/systemd/system/gedefense-core.service \
    "/etc/systemd/system/${CAPTURE_HELPER_UNIT}" \
    /etc/systemd/system/gedefense-control.service \
    /etc/systemd/system/gedefense-access.service \
    /etc/systemd/system/gedefense-updater.service \
    /etc/systemd/system/gedefense-updater.path \
    "/etc/systemd/system/${CELL_HELPER_UNIT}" >>"$LOG_FILE" 2>&1
}

reconcile_post_upgrade_posture(){
  local token=$1
  local raw info phase kstate pq perr core_ok em_stop fim_health req_id recovery_http
  local recovered_quarantine=0

  raw=$(curl -fsS --max-time 5 -H "Authorization: Bearer $token" "http://127.0.0.1:${BACKEND_PORT}/api/v1/status" 2>/dev/null || true)
  [[ -n $raw ]] || return 0

  info=$(printf '%s' "$raw" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
rel = d.get("release") or {}
pol = d.get("policy") or {}
fim = d.get("fim") or {}
print("\t".join([
    str(rel.get("phase") or "").strip().lower(),
    str(rel.get("kernel_policy_state") or "").strip().lower(),
    "1" if rel.get("policy_quarantined") else "0",
    str(pol.get("error") or "").replace("\t", " ").replace("\n", " ").strip(),
    "1" if d.get("core_connected") else "0",
    "1" if rel.get("emergency_stop") else "0",
    str(fim.get("health") or "").strip().upper(),
]))
'
  ) || return 0
  IFS=$'\t' read -r phase kstate pq perr core_ok em_stop fim_health <<< "$info"

  # 1. Recover strictly upgrade-induced policy rollback quarantine (e.g., prior installer
  # rollback that left policy.json below policy.json.floor), never genuine tampering.
  if [[ $pq == 1 && $core_ok == 1 && $em_stop == 0 && $fim_health != "TAMPERED" ]] && \
     [[ "$perr" == *"policy rollback detected"* || ( $PRE_UPGRADE_POLICY_QUARANTINED == 1 && "$PRE_UPGRADE_POLICY_ERROR" == *"policy rollback detected"* ) ]]; then
    log "Upgrade-bedingte Policy-Rollback-Quarantäne erkannt (${perr:-floor mismatch}); bereinige Quarantäne über RETURN:OBSERVE."
    req_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
    recovery_http=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' \
      -X POST "http://127.0.0.1:${BACKEND_PORT}/api/v1/release/transition" \
      -H "Authorization: Bearer $token" \
      -H "X-VGT-Request-ID: $req_id" \
      -H 'Content-Type: application/json' \
      --data-binary '{"target":"observe","confirmation":"RETURN:OBSERVE","reason":"OneClick upgrade automatic recovery of upgrade-induced policy rollback quarantine"}' 2>/dev/null || echo 000)
    if [[ $recovery_http == 200 ]]; then
      recovered_quarantine=1
      log "Upgrade-Policy-Quarantäne erfolgreich aufgehoben und Policy neu signiert."
    else
      log "WARNUNG: Automatische Bereinigung der Policy-Quarantäne lieferte HTTP ${recovery_http}."
    fi
  fi

  # 2. Wait briefly for StartupSupervisor self-check to auto-rearm an already-qualified
  # enforce host out of initial degraded startup retention (up to ~36s).
  for _ in $(seq 1 18); do
    raw=$(curl -fsS --max-time 5 -H "Authorization: Bearer $token" "http://127.0.0.1:${BACKEND_PORT}/api/v1/status" 2>/dev/null || true)
    [[ -n $raw ]] || break
    info=$(printf '%s' "$raw" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(1)
rel = d.get("release") or {}
pol = d.get("policy") or {}
fim = d.get("fim") or {}
prot = d.get("protection") or {}
print("\t".join([
    str(rel.get("phase") or "").strip().lower(),
    str(rel.get("kernel_policy_state") or "").strip().lower(),
    "1" if rel.get("policy_quarantined") else "0",
    "1" if pol.get("verified") else "0",
    "1" if rel.get("fail_safe_verified") else "0",
    str(fim.get("health") or "").strip().upper(),
    str(prot.get("summary") or "").replace("\t", " ").replace("\n", " ").strip(),
]))
'
    ) || break
    IFS=$'\t' read -r phase kstate pq pol_verified fs_verified fim_health prot_summary <<< "$info"
    if [[ $phase != "degraded" || $pq == 1 || $kstate != "verified-enforce" ]]; then
      break
    fi
    sleep 2
  done

  # 3. Clean stale upgrade-rollback forensic copies only once signed policy is verified again.
  if (( recovered_quarantine == 1 )) && [[ ${pq:-1} == 0 && ${pol_verified:-0} == 1 ]]; then
    local cleaned=0 f
    for f in "${STATE}"/policy.json.tampered.*; do
      [[ -e $f ]] || continue
      rm -f -- "$f"
      log "Bereinigtes Upgrade-Rollback-Quarantäne-Artefakt entfernt: $f"
      cleaned=$((cleaned + 1))
    done
    (( cleaned > 0 )) && log "Bereinigung abgeschlossen: ${cleaned} upgrade-bedingte policy.json.tampered.* Datei(en) entfernt." || true
  fi

  # 4. Keep FIM/Titan baseline aligned with the newly upgraded release binaries/config when enforcing.
  if [[ ${phase:-} == "enforce" && ${fs_verified:-0} == 1 && ${kstate:-} == "verified-enforce" && ${fim_health:-} != "VERIFIED" ]]; then
    req_id=$(python3 -c 'import uuid; print(uuid.uuid4())')
    local rebaseline_http rebaseline_body rebaseline_summary
    rebaseline_body=$(curl -sS --max-time 15 -w $'\n%{http_code}' \
      -X POST "http://127.0.0.1:${BACKEND_PORT}/api/v1/fim/baseline" \
      -H "Authorization: Bearer $token" \
      -H "X-VGT-Request-ID: $req_id" \
      -H 'Content-Type: application/json' \
      --data-binary '{"scope":"release","reason":"OneClick upgrade automatic release baseline synchronization","confirm":"REBASELINE RELEASE"}' 2>/dev/null || printf '\n000')
    rebaseline_http="${rebaseline_body##*$'\n'}"
    rebaseline_body="${rebaseline_body%$'\n'*}"
    if [[ $rebaseline_http == 200 ]]; then
      rebaseline_summary=$(printf '%s' "$rebaseline_body" | python3 -c 'import json,sys; d=json.load(sys.stdin); fim=d.get("fim") or {}; st=fim.get("status") or {}; print(f"health={st.get(\"health\",\"?\")} accepted={len(fim.get(\"accepted\") or [])} remaining_deviations={fim.get(\"remaining_deviations\",\"?\")}")' 2>/dev/null || echo "ok")
      log "Autorisiertes Release-FIM-Rebaseline nach Upgrade: ${rebaseline_summary}."
    else
      log "Hinweis: Release-FIM-Rebaseline nach Upgrade lieferte HTTP ${rebaseline_http}."
    fi
  fi

  FINAL_RELEASE_PHASE="${phase:-observe}"
  FINAL_PROTECTION_SUMMARY="${prot_summary:-}"
  log "Post-Upgrade-Schutzstatus: phase=${FINAL_RELEASE_PHASE} kernel=${kstate:-unbekannt} summary=${FINAL_PROTECTION_SUMMARY}"
}

# Track B 6.4.0: the previous slot may only point at a real release directory
# (<releases>/<version>), never at an archived "<version>.preupgrade.<stamp>"
# tree. updater.Current() fails closed on a non-version slot target and the whole
# status projection would drop to source=unavailable; a valid release slot keeps
# the existing symlink behaviour unchanged.
release_slot_path_is_linkable(){
  local candidate=$1 name
  [[ -n $candidate && -d $candidate && ! -L $candidate ]] || return 1
  [[ $candidate == "$RELEASES/"* ]] || return 1
  name=${candidate##*/}
  [[ $name != *.preupgrade.* ]] || return 1
  [[ $name =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]
}

activate_release(){
  archive_old_latch
  stop_gedefense_units gedefense-access.service gedefense-observe.service gedefense-control.service "${CAPTURE_HELPER_UNIT}" gedefense-core.service "${CELL_HELPER_UNIT}"
  local previous_target="$OLD_CURRENT"
  if [[ -n $previous_target ]] && ! release_slot_path_is_linkable "$previous_target"; then
    log "WARNUNG: vorheriges Release ${previous_target} ist kein gültiger Release-Slot (archiviert oder entfernt); previous-Slot bleibt leer und ein automatischer Rollback auf dieses Release ist nicht möglich."
    previous_target=""
    if release_slot_path_is_linkable "$OLD_PREVIOUS" && [[ $OLD_PREVIOUS != "$RELEASE" ]]; then
      previous_target="$OLD_PREVIOUS"
    fi
  fi
  rm -f -- "$PREVIOUS"
  if [[ -n $previous_target ]]; then ln -s -- "$previous_target" "$PREVIOUS"; fi
  rm -f -- "$CURRENT"; ln -s -- "$RELEASE" "$CURRENT"
  install_units
  apply_chameleon_opt_in
  systemctl daemon-reload
  verify_units
  systemctl reset-failed gedefense-bpffs.service gedefense-core.service "${CAPTURE_HELPER_UNIT}" gedefense-control.service gedefense-access.service "${CELL_HELPER_UNIT}" gedefense-updater.service gedefense-updater.path || true
  systemctl enable gedefense-bpffs.service gedefense-core.service "${CAPTURE_HELPER_UNIT}" gedefense-control.service gedefense-access.service "${CELL_HELPER_UNIT}" gedefense-updater.path >/dev/null
  # Track B FIND A (6.4.0): enable alone does not activate a path unit; without an
  # explicit start the update watcher stays inactive until reboot and new A/B
  # bundles are never noticed. The activation is bounded and non-fatal: the
  # installation must not roll back for the optional watcher, but the operator
  # gets an honest warning plus the exact journal command.
  if systemctl start gedefense-updater.path; then
    local updater_path_active=0
    for _ in $(seq 1 3); do
      if systemctl is-active --quiet gedefense-updater.path; then updater_path_active=1; break; fi
      sleep 1
    done
    if (( updater_path_active == 1 )); then
      log "A/B-Update-Watcher aktiv (gedefense-updater.path ist active/waiting)."
    else
      log "WARNUNG: gedefense-updater.path wurde gestartet, ist aber nicht aktiv; neue A/B-Bundles werden erst nach manueller Aktivierung erkannt (journalctl -u gedefense-updater.path -n 80 --no-pager)."
      journalctl -u gedefense-updater.path -n 80 --no-pager 2>&1 | tee -a "$LOG_FILE" || true
    fi
  else
    log "WARNUNG: gedefense-updater.path konnte nicht gestartet werden; A/B-Updates warten bis zur manuellen Aktivierung (systemctl start gedefense-updater.path; journalctl -u gedefense-updater.path)."
  fi
  systemctl start gedefense-bpffs.service
  systemctl start gedefense-core.service
  for _ in $(seq 1 40); do [[ -S $CORE_SOCKET ]] && break; sleep .5; done
  [[ -S $CORE_SOCKET ]] || { journalctl -u gedefense-core.service -n 100 --no-pager | tee -a "$LOG_FILE"; fail "Rust-Core-Socket wurde nicht erstellt ($CORE_SOCKET)."; }
  # POINT 2: the helper is optional infrastructure (default parser_cells.enabled=
  # false). Start it, but never roll back the whole stack when the sandbox cannot
  # start on this host: parser cells then stay runtime-unavailable (fail-closed)
  # and the operator sees the warning + journal. Never claim a working sandbox.
  if systemctl start "${CELL_HELPER_UNIT}"; then
    for _ in $(seq 1 20); do [[ -S $CELL_HELPER_SOCKET ]] && break; sleep .5; done
    if [[ -S $CELL_HELPER_SOCKET ]]; then
      log "Parser-Cell-Helper aktiv (${CELL_HELPER_SOCKET}); parser_cells bleibt bis zur Operator-Aktivierung inert (enabled=false)."
    else
      log "WARNUNG: Parser-Cell-Helper gestartet, aber VGTGC2-Socket ${CELL_HELPER_SOCKET} fehlt; Parser-Zellen bleiben runtime-unavailable."
    fi
    chmod 0660 "$CELL_HELPER_SOCKET" 2>/dev/null || true
    chown root:gedefense "$CELL_HELPER_SOCKET" 2>/dev/null || true
  else
    log "WARNUNG: Parser-Cell-Helper konnte nicht starten; Parser-Zellen bleiben runtime-unavailable (Details: journalctl -u ${CELL_HELPER_UNIT})."
  fi
  # FIND-008: start the isolated capture helper before gedefense-control so passive
  # AF_PACKET (Module C) and CN_PROC fallback (Module B) work while the control
  # plane keeps zero Linux capabilities. Failure is non-fatal for the core stack
  # (sensors degrade honestly to unavailable if the helper cannot start).
  if systemctl start "${CAPTURE_HELPER_UNIT}"; then
    for _ in $(seq 1 20); do [[ -S $CAPTURE_HELPER_SOCKET ]] && break; sleep .5; done
    if [[ -S $CAPTURE_HELPER_SOCKET ]]; then
      log "Isolierter Capture-Helper aktiv (${CAPTURE_HELPER_SOCKET}); Control Plane bleibt capability-frei."
    else
      log "WARNUNG: Capture-Helper gestartet, aber Socket ${CAPTURE_HELPER_SOCKET} fehlt; TLS-Sensor/CN_PROC-Fallback bleiben inaktiv."
    fi
  else
    log "WARNUNG: Capture-Helper konnte nicht starten; Control Plane bleibt capability-frei, TLS-Sensor/CN_PROC-Fallback bleiben inaktiv (Details: journalctl -u ${CAPTURE_HELPER_UNIT})."
  fi
  if ! systemctl start gedefense-control.service; then
    systemctl --no-pager --full status gedefense-control.service 2>&1 | tee -a "$LOG_FILE" || true
    journalctl -u gedefense-control.service -n 160 --no-pager 2>&1 | tee -a "$LOG_FILE" || true
    fail "Control Plane konnte nicht gestartet werden; Diagnose wurde in $LOG_FILE geschrieben."
  fi
  for _ in $(seq 1 60); do curl -fsS http://127.0.0.1:${BACKEND_PORT}/livez >/dev/null 2>&1 && break; sleep .5; done
  if ! curl -fsS http://127.0.0.1:${BACKEND_PORT}/livez | tee -a "$LOG_FILE"; then
    systemctl --no-pager --full status gedefense-control.service 2>&1 | tee -a "$LOG_FILE" || true
    journalctl -u gedefense-control.service -n 160 --no-pager 2>&1 | tee -a "$LOG_FILE" || true
    fail "Control-Liveness blieb nach dem Start unerreichbar."
  fi
  local token status core_ready=0
  token=$(tr -d '\r\n' < "$TOKEN_FILE")
  for _ in $(seq 1 30); do
    status=$(curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:${BACKEND_PORT}/api/v1/status 2>/dev/null || true)
    if [[ -n "$status" ]] && printf '%s\n' "$status" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("core_connected") is True else 1)' >/dev/null 2>&1; then
      core_ready=1
      break
    fi
    sleep .5
  done
  if (( core_ready != 1 )); then
    status=$(curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:${BACKEND_PORT}/api/v1/status || true)
    systemctl --no-pager --full status gedefense-core.service gedefense-control.service 2>&1 | tee -a "$LOG_FILE" || true
    journalctl -u gedefense-core.service -u gedefense-control.service -n 120 --no-pager 2>&1 | tee -a "$LOG_FILE" || true
  fi
  printf '%s\n' "$status" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["core_connected"] is True, d; parts=str(d.get("core_mode") or "").split("+"); assert parts[0] in ("native","generic") and all(p in ("styx-rx","bpf-lsm-cell") or p.startswith(("titan-exec:","lockdown:","link-handoff:","map-pins:")) for p in parts[1:]), d; print("authenticated core/xdp status:",d["core_mode"])' | tee -a "$LOG_FILE"
  "$CURRENT/bin/gedefense-access" --listen="127.0.0.1:0" --backend="http://127.0.0.1:${BACKEND_PORT}" --public-host="${PUBLIC_HOST}:${PUBLIC_PORT}" --password-file="$PASSWORD_FILE" --session-key-file="$SESSION_KEY_FILE" --backend-token-file="$TOKEN_FILE" --tls-cert="$CERT_FILE" --tls-key="$TLS_KEY_FILE" --self-test-backend | tee -a "$LOG_FILE"
  systemctl start gedefense-access.service
  for _ in $(seq 1 40); do curl -fsS --cacert "$CERT_FILE" --resolve "${PUBLIC_HOST}:${PUBLIC_PORT}:127.0.0.1" "https://${PUBLIC_HOST}:${PUBLIC_PORT}/gateway/livez" >/dev/null 2>&1 && break; sleep .5; done
  curl -fsS --cacert "$CERT_FILE" --resolve "${PUBLIC_HOST}:${PUBLIC_PORT}:127.0.0.1" "https://${PUBLIC_HOST}:${PUBLIC_PORT}/gateway/livez" | tee -a "$LOG_FILE"
  systemctl is-active --quiet gedefense-core.service
  systemctl is-active --quiet gedefense-control.service
  systemctl is-active --quiet gedefense-access.service
  systemctl disable gedefense-observe.service >/dev/null 2>&1 || true
  ACTIVATING=0
  reconcile_post_upgrade_posture "$token" || true
}

open_firewall(){
  if have ufw && ufw status 2>/dev/null | grep -q '^Status: active'; then
    ufw allow "${PUBLIC_PORT}/tcp" comment 'VGT GeDefense' >/dev/null || true
  elif have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${PUBLIC_PORT}/tcp" >/dev/null || true
    firewall-cmd --reload >/dev/null || true
  elif have iptables; then
    iptables -C INPUT -p tcp --dport "$PUBLIC_PORT" -j ACCEPT 2>/dev/null || iptables -I INPUT -p tcp --dport "$PUBLIC_PORT" -j ACCEPT
  fi
}

install_manager(){
  cat > /usr/local/sbin/vgt-gedefense <<'MANAGER'
#!/usr/bin/env bash
set -Eeuo pipefail
case ${1:-status} in
  status) systemctl --no-pager --full status gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service gedefense-cell-helper.service ;;
  restart) systemctl restart gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service gedefense-cell-helper.service ;;
  logs) journalctl -u gedefense-core.service -u gedefense-capture-helper.service -u gedefense-control.service -u gedefense-access.service -u gedefense-cell-helper.service -n "${2:-200}" --no-pager ;;
  stop) systemctl stop gedefense-access.service gedefense-control.service gedefense-capture-helper.service gedefense-core.service gedefense-cell-helper.service ;;
  start) systemctl start gedefense-core.service gedefense-capture-helper.service gedefense-control.service gedefense-access.service gedefense-cell-helper.service ;;
  *) echo "Usage: vgt-gedefense {status|restart|logs [N]|start|stop}" >&2; exit 2 ;;
esac
MANAGER
  chmod 0755 /usr/local/sbin/vgt-gedefense
}

install_linux_integration(){
  local integration="$PAYLOAD/integration/linux"
  [[ -d $integration && ! -L $integration ]] || fail "Universal-Linux-Integration fehlt im Payload."
  for file in gedefense-app gedefense-ensure-ready gedefense.desktop org.vgt.gedefense.policy; do
    [[ -f "$integration/$file" && ! -L "$integration/$file" ]] || fail "Ungültige Integrationsdatei: $file"
  done

  install -d -o root -g root -m 0755 /usr/lib/gedefense /usr/local/bin /usr/share/applications
  install -o root -g root -m 0755 "$integration/gedefense-app" /usr/local/bin/gedefense-app
  install -o root -g root -m 0755 "$integration/gedefense-ensure-ready" /usr/lib/gedefense/gedefense-ensure-ready
  install -o root -g root -m 0644 "$integration/gedefense.desktop" /usr/share/applications/gedefense.desktop

  if [[ -d /usr/share/polkit-1/actions ]]; then
    install -o root -g root -m 0644 "$integration/org.vgt.gedefense.policy" /usr/share/polkit-1/actions/org.vgt.gedefense.policy
  else
    log "Polkit-Aktionsverzeichnis fehlt; Desktop-Elevation bleibt deaktiviert."
  fi

  if have update-desktop-database; then
    update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
  fi
  log "Universal-Linux-Integration installiert."
}

# AP 2 (v6.4.0): scoped AIDE canary exclusion. dailyaidecheck.service reads the
# Nemesis canary decoys (/var/lib/vgt/gedefense/canaries/.aws_credentials,
# shadow.bak) and is then correctly frozen by CANARY_SUSPICIOUS_SYSTEM_ACCESS /
# FREEZE_EXECUTION. The shipped helper writes exactly one AIDE include rule that
# removes only that canary directory from the AIDE selection; the canary access
# protection itself stays armed. Deliberately non-fatal: a host without AIDE
# needs no rule, and this hardening must never roll back a working stack.
ensure_aide_canary_exclusion(){
  local helper="$PAYLOAD/scripts/gedefense-aide-canary-exclusion" status=0
  if [[ ! -f $helper || -L $helper ]]; then
    log "WARNUNG: AIDE-Canary-Exclusion-Helper fehlt im Payload; AIDE-Exklusion wird übersprungen."
    return 0
  fi
  if ! install -d -o root -g root -m 0755 /usr/libexec/gedefense ||
     ! install -o root -g root -m 0755 "$helper" "$AIDE_CANARY_HELPER"; then
    log "WARNUNG: AIDE-Canary-Exclusion-Helper konnte nicht installiert werden; dailyaidecheck kann Canary-Reads auslösen."
    return 0
  fi
  "$AIDE_CANARY_HELPER" --apply || status=$?
  case $status in
    0) log "AIDE-Canary-Exclusion aktiv (nur /var/lib/vgt/gedefense/canaries ausgenommen); CANARY_SUSPICIOUS_SYSTEM_ACCESS bleibt aktiv." ;;
    3) log "WARNUNG: AIDE-Canary-Exclusion übersprungen (unsicherer AIDE-Konfigurationspfad, siehe Warnung). dailyaidecheck kann weiterhin durch Canary-Reads blockiert werden." ;;
    *) log "WARNUNG: AIDE-Canary-Exclusion fehlgeschlagen (Exit ${status}). dailyaidecheck kann durch Canary-Reads in FREEZE_EXECUTION laufen. Reparatur: ${AIDE_CANARY_HELPER} --apply" ;;
  esac
  return 0
}

archive_old_latch(){
  local stamp latch backup archive
  stamp=$(date +%s)
  for latch in "$STATE/EMERGENCY_STOP" "$CONFIG_DIR/EMERGENCY_STOP"; do
    [[ -e $latch ]] || continue
    [[ -f $latch && ! -L $latch ]] || fail "Unsichere Emergency-Stop-Datei: $latch"
    if [[ $latch == "$STATE/EMERGENCY_STOP" ]]; then
      backup="$BACKUP_DIR/EMERGENCY_STOP.state"
      OLD_STATE_LATCH=1
    else
      backup="$BACKUP_DIR/EMERGENCY_STOP.config"
      OLD_CONFIG_LATCH=1
    fi
    archive="${latch}.pre-full-stack-beta.${stamp}"
    cp -a -- "$latch" "$backup"
    cp -a -- "$latch" "$archive"
    rm -f -- "$latch"
    log "Alte Control-only-Sperre revisionssicher archiviert: $archive"
  done
}

apply_chameleon_opt_in(){
  [[ $ENABLE_CHAMELEON == 1 ]] || return 0
  local helper="$PAYLOAD/scripts/apply-chameleon-profile.sh"
  [[ -x $helper && ! -L $helper ]] || fail "Chameleon-Installer-Helper fehlt im Payload: $helper"
  local hex_id install_id
  hex_id=$(head -c 6 /dev/urandom | od -An -tx1 | tr -d ' \n')
  [[ ${#hex_id} -eq 12 ]] || fail "Chameleon Install-ID konnte nicht erzeugt werden."
  install_id="gdn-${hex_id}"
  CORE_SOCKET="/run/${install_id}/core.sock"
  "$helper" \
    --install-id="$install_id" \
    --state-dir="$STATE" \
    --config-dir="$CONFIG_DIR" \
    --core-socket="$CORE_SOCKET" \
    --scan-socket="/run/gedefense-scan/${install_id}.sock" \
    --bpf-pin-root="/sys/fs/bpf/${install_id}" \
    --backend-port="$BACKEND_PORT" \
    --public-port="$PUBLIC_PORT" \
    --unit-prefix="$install_id"
  log "Opt-in Chameleon Identity Mode angewendet (install_id=${install_id}, core_socket=${CORE_SOCKET})."
}

main(){
  parse_args "$@"
  log "VGT GeDefense ${PRODUCT_VERSION} Full-Stack Installation startet."
  # FIND-002: the signed release index (Ed25519) and the anti-rollback guard are
  # verified as the very FIRST action. No package manager, no filesystem mutation
  # and no network download may run before the release identity is trusted.
  release_trust_check
  platform_check
  extract_and_verify_payload
  install_build_dependencies
  validate_payload_binaries
  detect_interface
  collect_access_settings
  ensure_user_and_dirs
  if [[ $EFFECTIVE_TRUST_MODE != "prebuilt" || $BUILD_RUST_FROM_SOURCE -eq 1 ]]; then
    install_rust_toolchains
  fi
  build_rust_stack
  backup_activation_state
  prepare_secrets
  stage_release
  write_config_and_baseline
  generate_tls
  activate_release
  open_firewall
  install_manager
  install_linux_integration
  persist_release_floor
  ensure_aide_canary_exclusion
  log "Installation und Zielhost-Validierung erfolgreich. Persistente Betriebsdaten nutzen AES-256-GCM mit AAD-Bindung; neue Passwörter Argon2id."
  printf '\n============================================================\n'
  printf 'VGT GeDefense %s läuft vollständig.\n' "$PRODUCT_VERSION"
  printf 'Rust Core / XDP: ONLINE auf %s\n' "$INTERFACE"
  printf 'Dashboard wurde auf dem konfigurierten HTTPS-Port %s bereitgestellt.\n' "$PUBLIC_PORT"
  printf 'Startmodus: %s%s\n' "${FINAL_RELEASE_PHASE^^}" "${FINAL_PROTECTION_SUMMARY:+ (${FINAL_PROTECTION_SUMMARY})}"
  if [[ -z $MANAGEMENT_ALLOWLIST && ${FINAL_RELEASE_PHASE:-observe} != "enforce" ]]; then
    printf 'Hinweis: Management-Allowlist im Dashboard setzen, bevor Enforce freigegeben wird.\n'
  fi
  printf 'Status: vgt-gedefense status\n'
  printf 'Log: %s\n' "$LOG_FILE"
  printf '============================================================\n'
}

main "$@"
exit 0
__VGT_PAYLOAD_BELOW__
