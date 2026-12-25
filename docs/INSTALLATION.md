# GeDefense Linux 6.4.0 — GeDefense Vasili Edition (CE) Installation Guide

> **Canonical Sources:** [`operations/ONECLICK-INSTALL.md`](operations/ONECLICK-INSTALL.md) · [`operations/OPERATIONS.md`](operations/OPERATIONS.md) · [`../TOOLCHAINS.lock`](../TOOLCHAINS.lock) · [`security/RELEASE-KEYS.md`](security/RELEASE-KEYS.md)

---

## 1. System Requirements

| Component | Requirement |
|---|---|
| **OS & Architecture** | Linux `x86_64` (`amd64`), `systemd` as PID 1 |
| **Package Managers** | `apt` (Debian/Ubuntu), `dnf`/`yum` (Fedora/RHEL), `pacman` (Arch), or `zypper` (openSUSE) |
| **Kernel Capabilities** | eBPF/XDP + `pidfd`; add `lsm=...,bpf` to kernel boot cmdline for full BPF-LSM `Titan Exec Gate` / `CredentialGuard` / `BPF_GUARD` enforcement |
| **Runtime Library** | `libargon2.so.1` (for `gedefense-access` Argon2id auth) |
| **Pinned Build Toolchains** | Go `1.27.5` · Rust `1.97.1` (`musl` target) · Rust `nightly-2026-07-16` · `bpf-linker` `0.10.3` · Node.js `22.16.0` (syntax audit) |

---

## 2. Recommended: Verified One-Click Installer (`v6.4.0`)

Always download artifacts alongside their `.sha256` sidecars and verify integrity before running privileged installation:

```bash
# 1. Download v6.4.0 release installer & checksum
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/VGT_GeDefense_V6_6.4.0_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/VGT_GeDefense_V6_6.4.0_OneClick.run.sha256

# 2. Verify archive digest and inspect options non-destructively
sha256sum --check VGT_GeDefense_V6_6.4.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.0_OneClick.run
./VGT_GeDefense_V6_6.4.0_OneClick.run --help

# 3. Install interactively (verifies the embedded signed release index + manifest offline before
#    extraction; 6.4.0 uses hybrid ML-DSA-87+SLH-DSA signatures, legacy Ed25519 only inside
#    the documented dual-verify window)
sudo ./VGT_GeDefense_V6_6.4.0_OneClick.run
```

### Desktop Tray Client (Linux Workstation · Optional)

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/GeDefense-6.4.0-Desktop-OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/GeDefense-6.4.0-Desktop-OneClick.run.sha256
sha256sum --check GeDefense-6.4.0-Desktop-OneClick.run.sha256
chmod 0700 GeDefense-6.4.0-Desktop-OneClick.run
sudo ./GeDefense-6.4.0-Desktop-OneClick.run
```

---

## 3. Source Archive Installation (`GeDefense-6.4.0-OneClick.run` / `Source.zip`)

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/VGT_GeDefense_V6_6.4.0_Source.zip
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.0/VGT_GeDefense_V6_6.4.0_Source.zip.sha256
sha256sum --check VGT_GeDefense_V6_6.4.0_Source.zip.sha256
unzip VGT_GeDefense_V6_6.4.0_Source.zip
cd VGT_GeDefense_V6_6.4.0
```

---

## 4. Filesystem & Service Layout After Install

| Path | Purpose |
|---|---|
| `/opt/vgt/gedefense/releases/<version>` | Immutable release directory (`bin/`, `libexec/`, `lib/gedefense/`, `share/`) |
| `/opt/vgt/gedefense/current` | Atomic active symlink |
| `/etc/vgt/gedefense/` | Configuration (`gedefense.toml`), TLS certificates, XDR baseline, feed/policy keys |
| `/var/lib/vgt/gedefense/` | Encrypted operational state, FIM DB, AES-256-GCM Quarantine Vault (`quarantine/objects`) |
| `/run/vgt-gedefense/` & `/run/vgt-gedefense-l7/` | Signed Unix IPC sockets (`core.sock`, `inspect.sock`, `edge.sock`) |
| `/sys/fs/bpf/gedefense` | Persistent BPF filesystem pins managed by `gedefense-bpffs.service` |
| `/var/log/vgt-gedefense-install.log` | Installation diagnostics (`0600`) |

---

## 5. A/B Offline-Updater & PQC Migration Notes

- **A/B offline updater (6.4.0):** after installation, signed bundles are uploaded
  through the authenticated gateway/control API (RBAC + Argon2id step-up) and
  applied by the privileged `gedefense-updater` worker. The control plane never
  writes below `/opt/vgt/gedefense`. Build/upload/apply/rollback contract:
  [`UPDATER.md`](UPDATER.md) · [`UPDATER-UPLOAD.md`](UPDATER-UPLOAD.md) ·
  [`UPDATER-WINDOW.md`](UPDATER-WINDOW.md) · [`UPDATER-UI.md`](UPDATER-UI.md).
- **Post-quantum migration:** 6.4.0 writes ML-DSA-87 V2 artifacts (policy,
  evidence, forensics, permits) and hybrid root/offline signatures. Back up the
  encrypted stores, storage master key and the new `*.mldsa87`/`*.pub.mldsa87`
  anchors before upgrading; keep the dual-verify windows
  (`GEDEFENSE_PQC_LEGACY_VERIFY`, `GEDEFENSE_MAC_LEGACY_VERIFY`) open until every
  host has written V2 state. Details: [`operations/MIGRATION-NOTES.md`](operations/MIGRATION-NOTES.md) ·
  [`security/CRYPTOGRAPHY.md`](security/CRYPTOGRAPHY.md) · [`PQC-MIGRATION.md`](PQC-MIGRATION.md).

---

## 6. Post-Install Verification & Rollback

```bash
# 1. Verify active systemd units and bpffs mount
systemctl status gedefense-bpffs gedefense-core gedefense-control gedefense-access --no-pager
mountpoint /sys/fs/bpf

# 2. Check liveness and health endpoints
curl --fail http://127.0.0.1:9844/livez
curl --fail http://127.0.0.1:9844/readyz

# 3. Verify BPF LSM availability for AP-1..AP-5 & Titan Exec Gate
cat /sys/kernel/security/lsm

# 4. AIDE compatibility (only relevant when the distribution ships AIDE):
#    exactly /var/lib/vgt/gedefense/canaries is excluded from the AIDE scan so
#    dailyaidecheck is not frozen by CANARY_SUSPICIOUS_SYSTEM_ACCESS. The canary
#    access protection itself stays active (see docs/operations/ONECLICK-INSTALL.md).
cat /etc/aide/aide.conf.d/99-vgt-gedefense-canaries 2>/dev/null || true
sudo /usr/libexec/gedefense/gedefense-aide-canary-exclusion --check

# Verify Qt6/Systemlib ABI & rollback to prior verified immutable release if host qualification fails
sudo /opt/vgt/gedefense/current/scripts/rollback-gedefense.sh --check-abi
sudo /opt/vgt/gedefense/current/scripts/rollback-gedefense.sh --rollback
```
