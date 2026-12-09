<div align="center">

<img width="320" alt="GeDefense Linux 6.4.0 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.2` — *GeDefense Vasili Edition (Community Edition · CE)*
### Local Sovereign Linux Security Fabric & Anti-Spyware Defense — Your Entenprise System

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.2-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--licensing--editions)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.2-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3_(6.4.1)-96.18%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.1/)
[![HardRed 1.2](https://img.shields.io/badge/VGT_HardRed_1.2-94.95%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.3.0/hardred/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**KERNEL-NEAR NETWORK DEFENSE · HOST XDR · `AP-0`–`AP-9` ANTI-SPYWARE · ENCRYPTED EVIDENCE · REVERSIBLE HARDENING · NO CLOUD CONTROL PLANE**

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
**English** · [Deutsch](README.de.md) · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Official v6.4.2 Installers & Evidence:**  
[**OneClick Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256) · [**Source Archive (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_Source.zip) · [**v6.4.2 Release**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.2) · [**Benchmarks (`6.4.1` Baseline)**](benchmarks/vgt-hardred-6.4.1/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 📋 Changelog `v6.4.2` — Systemd/Panel Stability, Reboot Recovery, BPF-Link Fix & IPv6 Guard (`2026-12-09`)

- **3-Layer `systemd` & Hosting-Panel Stability (`XDR.RANSOM_RENAME_STORM` only, no `comm` bypass):**
  - Core `systemd` infrastructure (`systemd-networkd`, `udevd`, `journald`, `resolved`, `timesyncd`, `logind`) and verified hosting-panel binaries/maintenance tasks (**aaPanel**, **Plesk**, **cPanel/EA4**, **DirectAdmin**, **HestiaCP**, **CyberPanel**, **KeyHelp**, **OpenLiteSpeed**, **ISPConfig**) are protected from `XDR.RANSOM_RENAME_STORM` self-DoS across eBPF inode-trust (`EXEC_INODE_ALLOW_RANSOM_POOL_META`, `RESOLVE_NO_SYMLINKS`), Rust core, and Go control plane via 3-way proof (`euid 0` + kernel-owned unit cgroup + root-owned symlink-free non-webroot path). `XDR.RANSOM_ENTROPY_BURST` and `MEMFD_EXEC` remain fully active.
- **Automatic Kernel-Update Reboot Ladder (`control/startup_auto_ladder.go`):** Automatically promotes `degraded → PROMOTE:CANARY → PROMOTE:ENFORCE` after a kernel-only reboot when node/interface identity matches and `KernelPolicyState=verified-enforce` holds with zero blockers.
- **`PID 0` / `XDR.BPF_LINK_TAMPER` False-Positive Fix (`cross_view/{bpf_ids.rs,wire.rs}`):** Isolates single `EPERM`/`EACCES` probes (`probes_denied`) and suppresses invalid link-tamper alerts when program enumeration is incomplete/restricted.
- **IPv6 Pre-Conntrack Guard (`CVE-2026-139281`):** XDP & TC ingress guard drops IPv6 fragments (`44`) and >4-hop extension chains before `nf_conntrack` with per-CPU counters (`INGRESS_HEALTH`); ICMPv6 (`58`) NDP/PMTU stays allowed.
- **Passive L7 Upstream Watchdog, Panel Preflight & Titan Reason Codes (`11–13`):** Bounded `l7.inline_upstream` TCP/Unix dial watchdog (`10s` interval, `1.5s` timeout, 2-fail hysteresis, zero auto-restarts), continuous non-blocking `panel_preflight` diagnostics, `spamhaus-drop-v6` TUF diff test coverage, and `UNTRUSTED_PATH` / `NON_ROOT_OWNER` / `WORLD_WRITABLE_PATH` event labels. *(Details: [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md))*

---

## 📋 Changelog `v6.4.1` — Hotfix, Security Hardening & Compliance Readiness (`2026-12-06`)

> **Benchmark Jump (`6.4.0` → `6.4.1`):** `HardRed 1.3.0` **`94.79 → 96.18 / 100 (PASS)`** · Efficacy `93.00 → 96.12` · Anti-Spyware `S16–S20` **`84.8 → 96.0`** (`Prev 100%`, median TTFA **`739.7 → 127.9 ms`**) · Endpoint **`92.0 → 96.9`** (`15/15` detected) · HTTP Throughput **`665.2 → 765.5 RPS`** (`16.90 ms` p95) · `ARES 1.3` Adaptive Resilience **`88.07 → 94.73`** (`54/54` chains, `0` FP).

### Security Fixes & Hardening (`23` Findings & `5` Attack Chains Resolved)
- **Kernel, eBPF & Parser Cells (`FIND-001`, `FIND-003`–`005`, `FIND-010`–`012`, `FIND-018`–`020`, `AP-F-01`/`02`):**
  - Atomic Parser-Cell `cgroup v2` attachment **before** `execve` via CLOEXEC start-gate, `cgroup.procs` verification, and pre-start L2–L4 policies (`FIND-001` / `CHAIN-001`, critical).
  - Fixed `gedefense_lsm_io_uring_socket_create` trailing verdict slot (`ctx.arg(4)` instead of `ctx.arg(1)`) and `AF_RDS` protocol-family check; expanded `BPF_TRUSTED_LOADERS` to cover all tolerated system/container daemons (`AP-F-01`, `AP-F-02`, `FIND-020`).
  - `io_uring` fork/exit TGID lifecycle tracepoints prevent PID-reuse/fork bypasses (`FIND-004`); Go+Rust `BPF_GUARD` wire contract aligned without dropping `HELPER_RISK` records (`FIND-005`).
  - Kill immunity restricted strictly to verified root-owned canonical system executables (`comm` spoofing ineffective, `FIND-003`); `maintenanceScriptVerified` (Go+Rust) enforces narrow script allowlists + verified systemd unit cgroups (`FIND-012`); `CrossView` checks untrusted/deleted exec paths before toleration.
  - `TITAN_EXEC_MODE_UNTRUSTED` propagates `mmap(PROT_EXEC)` file facts, path normalization, and 4-level `d_parent` ancestry (`FIND-011`); `pidfd`/`XDR_KILL_TREE` re-validate process `starttime` (`FIND-018`); Kinetic protects full `127.0.0.0/8` + `::1/128` (`FIND-019`); feed/TUF supernet & reserved-range overlap checks (`/16` v4, `/32` v6) paired with dedicated `CONTAIN_ADD`/`CONTAIN_DEL` & `ALLOW_ADD`/`ALLOW_DEL` kernel IPC paths (`FIND-010`).
- **Gateway, HTTP API, L7 WAF & Supply Chain (`FIND-002`, `FIND-006`–`009`, `FIND-013`–`017`, `FIND-021`–`023`):**
  - Atomic `POST /gateway/session/rotate` under registry lock prevents revoked session resurrection (`FIND-006`); read-only Observer `GET` exports (`witness/export`, stable `compliance.exported` cooldown, `TryLock` on `evidence/verify`, `FIND-007`, `FIND-017`).
  - Fixed double-reversal bug in `GET /api/v1/l7/findings` so recent HTTP findings return newest-first (`0%` stale tail rotation FPs); L7 Fastpass compiles `l7PatternDetector` once as singleton, fixes UTF-8 case-folding slice bounds, and checks middle+tail chunks (`FIND-009`).
  - Closed `%2F` URL-decoding RBAC desync via `r.URL.EscapedPath()` across both Control Plane & Gateway (`FIND-021`); enforced `importGuards` on `/api/v1/settings/rollback` (`FIND-017`); fixed 1-GiB `/api/v1/updates/upload` body/timeout/FD handling (`FIND-015`).
  - Hardened `gedefense-access-secret-copy` (`O_NOFOLLOW`, BOM-free across all packaging/bootstrap templates, `FIND-002`), updater `EvalSymlinks`/`O_NOFOLLOW` + capability drops (`FIND-016`), multi-record `AppendBatch` crash recovery (`FIND-013`), bounded archive gzip decompression (`FIND-014`), PQC A/B sidecar cutover + version monotonicity (`FIND-008`), compile-time updater key-pin in source bootstrap (`FIND-020`), `MSG_CMSG_CLOEXEC`, chunked-GET WAF inspection, and key zeroization (`FIND-022`, `FIND-023`).

### Performance Optimizations & Compliance Features (`AP A–F`)
- **O(1) Botnet/Logging Hotfix (`AP E`):** Bounded 4096-bucket `KineticStrikeCache`, consolidated `kinetic.strike_summary` + `kinetic.block_batch` (`persistPolicy()` once per batch), single-write/fsync `EvidenceLedger.AppendBatch()`, `.gz` sealed archive compression with retention caps (`30d` / `2 GiB` / `24`), and PQC-SSH daemon allowlist (`/opt/openssh-pqc/libexec/sshd-session`).
- **100 ms TTFA & Selective Kernel Prevention (`AP F`):** Decoupled 100 ms drains (`200 ms` CrossView) plus trust-gated `bpf_prog` & `io_uring` `-EPERM` enforcement in `enforce` mode (`AS-S16`/`AS-S17` → **`PREVENTED`** with zero FPs).
- **EU/DE Compliance Readiness (`AP A–D`):** Live technical control mapping for **NIS2 / § 30 BSIG**, **ISO/IEC 27001:2022 Annex A**, and **BSI IT-Grundschutz**, **§ 32 BSIG / Art. 23 NIS2** 24h/72h/30d signed reporting templates, secret-free signed `GET /api/v1/compliance/export`, and 4-language Web UI view. *(Details: [`CHANGELOG.md`](CHANGELOG.md) · [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md))*

---

## 01 · Quick Navigation

| Section | Focus | Documentation Link |
|---|---|---|
| 02 · **Executive Overview** | Sovereign Linux Security Fabric & qualification maturity | [Overview](#02--executive-overview) |
| 03 · **What's New in 6.4.2 / 6.4.1** | Systemd/panel hardening, L7 watchdog, IPv6 pre-conntrack guard, Compliance & 23 security fixes | [Release Notes](RELEASE-NOTES.md) · [CHANGELOG.md](CHANGELOG.md) |
| 04 · **Core Capabilities** | XDP Network, L7 WAF, XDR, Ransomware Vault, Evidence | [Capabilities](#04--core-capabilities) |
| 05 · **Security Architecture** | 7-tier Trust Domains, Data Flow & Isolation Barrier | [Architecture Overview](docs/ARCHITECTURE.md) |
| 06 · **Benchmark Results** | HardRed `1.3` (`96.18 · PASS`), ARES `1.3` (`94.73`), Anti-Spyware `S16–S20` (`96.0`) & HardRed `1.2` (`94.95`) | [Benchmark Bundle (`6.4.1`)](benchmarks/vgt-hardred-6.4.1/) |
| 07 · **Verification & Evidence** | Reports, Dashboards, CSV/SARIF/OCSF & local audit gates | [Verification](#07--verification--evidence) |
| 08 · **Installation** | Requirements, signed `.run` installers & rollback | [Installation Guide](docs/INSTALLATION.md) |
| 09 · **Configuration & Operation** | `Observe`, `Canary`, `Enforce`, `Degraded` & Emergency Stop | [Configuration Guide](docs/CONFIGURATION.md) |
| 10 · **Security Model & Limits** | Trust boundaries, prerequisites & verified `6.4.0` limits | [Security Model](docs/SECURITY-MODEL.md) |
| 11 · **Developer & Research Resources** | Full technical manual index & GeDefense Ecosystem | [Developer Guide](docs/DEVELOPER-GUIDE.md) |
| 12 · **Release History** | Consolidated release timeline (`6.4.0` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Licensing & Editions** | **CE** (`AGPL-3.0-only`, Home/Private), **Business** & **Mil** (on request) | [Licensing & Editions](#13--licensing--editions) |
| 14 · **Third-Party Attribution** | Embedded open-source libraries & dataset licenses | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Executive Overview

**GeDefense Linux `6.4.2` (*GeDefense Vasili Edition · CE*)** builds on `6.4.1` and `6.4.0` as a **local-first, sovereign Linux Security Fabric** combining kernel-near eBPF/XDP network filtering (including pre-conntrack IPv6 header hardening), native Go Layer-7 WAF inspection + passive upstream watchdog, host behavioral XDR, hosting-panel-safe ransomware protection, 10-layer anti-spyware & anti-rootkit defense (`AP-0`–`AP-9`), live **NIS2 / § 30 BSIG / ISO 27001 / BSI** compliance mapping, reversible compare-and-set sysctl hardening, and an ML-DSA-87-signed O(1) batched forensic ledger — with **zero cloud control plane** and a native serverless A/B offline updater.

```text
Conventional Stacked Security (iptables + auditd + fail2ban + WAF proxy + Cloud SIEM)
  Uncoordinated daemons  -> fragmented state, ~1.8–2.5 GiB RAM, slow reaction loops
  Config-as-trust        -> noisy custom patterns trigger false-positive lockouts
  Cloud telemetry        -> sensitive host context and credentials leave the machine

VGT GeDefense Linux 6.4.2 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM  -> drops ingress, IPv6 frag/ext abuse & untrusted exec in-kernel
  Static-PIE musl Core (UID 0)    -> immune to LD_PRELOAD, pidfd containment, panel/systemd rename safety
  Loopback Go Control Plane (0 Cap)-> XDR/SBC correlation, AlertOnly WAF, L7 watchdog, NIS2/ISO Compliance
  O(1) Batched ML-DSA-87 Ledger   -> tamper-evident forensics & gzip archive rotation (~125.9 MiB RSS @ 765.5 HTTP RPS)
```

> [!IMPORTANT]
> **Public Beta & Host Qualification Status (`6.4.2`):**  
> GeDefense Linux `6.4.2` (*Vasili Edition · CE*) hardens `6.4.1` with systemd- & hosting-panel `RANSOM_RENAME_STORM` protection, automatic kernel-only reboot recovery, `PID 0` link-tamper suppression, pre-conntrack IPv6 fragment/extension-chain dropping (`CVE-2026-139281`), a passive `l7.inline_upstream` watchdog, and read-only `panel_preflight` ([`CHANGELOG.md`](CHANGELOG.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md)). Fresh installations always boot safely into `observe` and require target-host qualification (`lsm=...,bpf`, NIC XDP mode, systemd, IPC, allowlist sync) plus reviewing [`SECURITY.md`](SECURITY.md) before enabling `enforce`. TPM live attestation and production key-rotation ceremonies remain operator acceptance per target host.

---

## 03 · What's New in `6.4.2` & `6.4.1`

### 🛡️ New in `6.4.2` — Systemd & Panel Hardening, Reboot Auto-Ladder, L7 Watchdog & IPv6 Guard
- **Systemd & Hosting-Panel Protection without `comm` Bypass:** Protects core systemd units and verified root panel maintenance tasks (`aaPanel`, `Plesk`, `cPanel`, `DirectAdmin`, `HestiaCP`, `CyberPanel`, `KeyHelp`, `OpenLiteSpeed`, `ISPConfig`) strictly for `XDR.RANSOM_RENAME_STORM` using kernel cgroup v2, `euid 0`, and immutable non-webroot paths (`Entropy` & `MEMFD` stay active).
- **Reboot Auto-Ladder & `BPF_LINK_TAMPER` Fix:** Automated `degraded → canary → enforce` promotion after kernel-only reboots (`startup_auto_ladder.go`), plus `EPERM`-isolated `cross_view` enumeration preventing false link-tamper alarms.
- **IPv6 Pre-Conntrack Guard, L7 Watchdog & Panel Preflight:** XDP/TC pre-conntrack IPv6 fragment/extension-chain drops (`CVE-2026-139281`), bounded 10 s TCP/Unix dial watchdog for `l7.inline_upstream`, non-blocking `panel_preflight` diagnostics, and `titan_exec` reason labels `11–13`.

### 🛡️ New in `6.4.1` — Compliance Readiness, O(1) Hotfix & 23 Security Fixes
- **Compliance Readiness (`AP A–D`):** Live technical control mapping (no cloud calls) for **NIS2 / § 30 BSIG** (10 controls), **ISO/IEC 27001:2022 Annex A** (17 controls), and **BSI IT-Grundschutz** (`verified`/`degraded`/`partial`/`org_required`/`unavailable`), **§ 32 BSIG / Art. 23 NIS2** 24h/72h/30d signed notification templates (never auto-sent), secret-free signed `GET /api/v1/compliance/export`, and interactive 4-language Dashboard view.
- **O(1) Botnet/Logging Hotfix (`AP E`):** Bounded `KineticStrikeCache` (4096 buckets), `kinetic.strike_summary` + single-tx `kinetic.block_batch`, `EvidenceLedger.AppendBatch()`, gzip sealed archives (`30d` / `2 GiB` / `24`), and PQC-SSH daemon allowlist.
- **100 ms TTFA & Selective Kernel Enforcement (`AP F`):** Decoupled 100 ms kernel drains (`200 ms` CrossView), trust-map-gated `bpf_prog` & `io_uring` `-EPERM` prevention (`AS-S16`/`AS-S17` → **`PREVENTED`**, `0%` FP), plus all 23 security fixes (`FIND-001`–`FIND-023`), `CONTAIN_ADD`/`ALLOW_ADD` kernel IPC separation, and newest-first `/api/v1/l7/findings` ([`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md)).

### 🔐 Foundation from `6.4.0` — Post-Quantum Crypto & Native A/B Offline Updater

- **Post-quantum runtime signatures (ML-DSA-87, FIPS 204):** policy snapshots, evidence-ledger records, forensics exports and PermitV1 use ML-DSA-87 V2 with an explicit V1-dual-verify window (`GEDEFENSE_PQC_LEGACY_VERIFY`); a V2 artifact is never accepted via Ed25519.
- **Hybrid root of trust (ML-DSA-87 + SLH-DSA-SHAKE-256s, FIPS 205):** release/installer manifests, TUF root/feed and GeoIP sidecars require both signatures (no "one of two"), with a pinned root-key registry (`active`/`overlap`/`retired`) and rotation; the pure-Go SLH-DSA implementation is byte-exact against NIST ACVP KAT vectors.
- **MAC/KDF hardening:** storage KDF on KMAC256 (v2 envelope, v1 dual-read), behavior MAC on HMAC-SHA-512 V2, deception canary domains on V2; remaining SHA-256 use is limited to non-keyed content/chain digests ([`docs/MAC-AND-KDF-MIGRATION.md`](docs/MAC-AND-KDF-MIGRATION.md)).
- **Core IPC `VGT4` (HMAC-SHA-512):** strict tag/length parsing, no SHA-256 fallback, byte-identical Go↔Rust cross-language vectors; VGT4 core and control must be upgraded together (no mixed operation).
- **Native serverless A/B offline updater:** signed offline-bundle upload only after RBAC + Argon2id step-up, control-plane pre-verification without writing to `/opt`, root worker with zero-trust re-verification, preflight, atomic slot swap, 45–60 s health gate and automatic rollback ([`docs/UPDATER.md`](docs/UPDATER.md)).
- **Kernel protection continuity:** XDP/LSM/cgroup links pinned under `/sys/fs/bpf/gedefense` and adopted via `BPF_LINK_UPDATE` across core restarts instead of detaching ([`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)).
- **Mail/panel hardening & live inode-allow sync (second-audit remediation):** Dovecot/`mail_crypt` binaries are FULL-exempt in the kernel exec-inode gate (with mail-worker pool isolation so the Dovecot master tree is never killed), and `advanced.allow_processes` is strictly validated (root-owned, regular, non-symlink, non-group/world-writable) and live-synchronized into the kernel trust map (`EXEC_INODE_ALLOW_ADD/DEL`, ransom-FULL only, never credential-read). The same remediation wave hardened updater version/dist/manifest consistency and the pinned-toolchain gate (`docs/V6.4.0-AUDIT-REMEDIATION.md`).
- **Release-key management & compile-time trust pinning:** release roots are now derived deterministically from one offline high-entropy seed (scrypt + HKDF-SHA-512, identical Python/Go implementation with cross-language public-key vectors) instead of loose key files. Builds pin the Ed25519 release anchor (plus an optional overlap key for rotation) synchronously into `gedefense-control` and `gedefense-updater` via `-ldflags`; diagnostics expose only fingerprints, invalid pins fail the build, and a read-only `--verify-bundle` proves the pinned trust without mutating slots. OneClick now starts/verifies `gedefense-updater.path` and the installer writes the release-root `VERSION` slot contract (slots status works after installation; archived previous slots are rejected fail-closed). See `RELEASE-KEYS.md`, `docs/UPDATER.md` §18 and `docs/UPDATER-UPLOAD.md` §6.
- **Honest limits:** real-host gates including live upgrade/rollback, eBPF link-pin handoff with CAP_BPF, 1-GiB upload, systemd/AIDE/apt chains and TPM live attestation are **NOT_TESTED** in this repository and remain operator acceptance; witness/boot signatures stay Ed25519 with a documented V2 roadmap ([`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)).

### Foundation (6.3.0) — Anti-Spyware & Anti-Rootkit (`AP-0` – `AP-9`)

> The following `AP-0`–`AP-9` material is the verified 6.3.0 foundation layer, retained unchanged; it remains active in 6.4.0.

### 🛡️ Advanced Anti-Spyware & Anti-Rootkit Protection (`AP-0` – `AP-9`)

> **GeDefense Linux 6.3.0 · New Release Highlight:** Defense against stealth Linux implants (*Symbiote*, *OrBit*, *Ebury*, *LinkPro*, *VoidLink*, *BPFDoor*, *PUMAKIT*, *Curing* `io_uring`), kernel rootkits, credential scraping, process hiding, and covert data exfiltration — running across all **12/12 coordinated control-plane indicators**.

| Group | Defense Planes | Core Focus |
|---|---|---|
| **`AP-0 – AP-2`** | `SelfGuard`, `CredentialGuard`, `BPF_GUARD` | Static-PIE musl immunity (`0 NEEDED`), BPF pin/canary watch, BTF `exec_inode` trust & helper-risk bitmap |
| **`AP-3 – AP-4`** | `CrossView`, `KernelHooks` | 8-domain rootkit discrepancy verifier, `io_uring` LSM/tracepoints & pre-stealth module capture |
| **`AP-5 – AP-6`** | `PersistenceGuard`, `StyX PCR`, `DNS Detection` | Linker/PAM/systemd/peripheral/memory guards, `cgroup_skb/ingress` PCR (`>0.60`), 5-signal DNS & `GIEF/SBC` |
| **`AP-7 – AP-9`** | `Titan Exec`, `Chameleon`, `Evidence Resilience` | `Fanotify` + `RansomSensor`, `PermitV1`, `Parser Cells`, 174-symbol Chameleon profile, `S09`/`S12`/`R6`/`S08` |

<div align="center">
  <img src="docs/assets/antispyware-10-planes.svg" alt="GeDefense Linux 6.3.0 AP-0 through AP-9 Anti-Spyware Architecture" width="100%" />
</div>

#### Concise Summary of the 10 Defense Planes

1. **`AP-0` — Static-PIE musl Core & `SelfGuard`:** Builds `gedefense-core` statically without glibc (`0 NEEDED`), neutralizes `LD_PRELOAD` agent tampering, verifies **23 `CRITICAL_MAPS`** pins every `<= 5 s`, and runs decoy self-tests pushing `XDR.SELF_TAMPER` to external Witness before local logs.
2. **`AP-1` — BTF `exec_inode` Trust & `CredentialGuard`:** Resolves real `task_struct -> mm -> exe_file -> f_inode` (`(dev, ino)` + `ctime`) so spoofed `comm`/`argv[0]` names cannot access `/etc/shadow` or secret stores (`-EACCES` + `MALWARE_DENIED_INODES`).
3. **`AP-2` — Attach-Time `BPF_GUARD`:** Hooks `lsm/bpf_prog`, `sys_enter_bpf`, and `check_helper_call` to inspect eBPF loads and build helper-risk bitmaps (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`).
4. **`AP-3` — 8-Domain `CrossView` Verifier:** Detects hidden processes (`iter/task` vs `getdents64`/procfs), hidden BPF programs/maps, hidden sockets (`NETLINK_SOCK_DIAG`), portless raw taps, hidden LKMs, ftrace hooks, tampered pins (with 15-char `BPF_OBJ_NAME_LEN` matching), and `dpkg`/`rpm` mapped library mismatches.
5. **`AP-4` — `KernelHooks` (`io_uring` & LKM Audit):** Covers asynchronous `io_uring` evasion (`uring_override_creds`/`sqpoll`/`cmd` + tracepoints) alongside pre-stealth `init_module`/`finit_module`/`delete_module` capture and opt-in `io_uring_disabled` sysctl hardening.
6. **`AP-5` — `PersistenceGuard` & Peripheral Sensors:** Protects `/etc/ld.so.preload`, linker configs, PAM/`sshd` libraries, systemd units/generators, `udev RUN+=`, `ptrace`/`process_vm_readv` memory extraction (cleanly separating verified non-attach `PTRACE_MODE_NOAUDIT` root system reads from scraping probes), cameras, microphones, and `evdev` keylogging.
7. **`AP-6` — `StyX Phase-2` (PCR), DNS Tunneling & `GIEF / SBC Fusion`:** Adds real `cgroup_skb/ingress` RX counters (`PCR > 0.60`, `>= 256 KiB`), 5-signal DNS tunneling (`>= 3` co-occurring signals), standardized `gief/v1.0` envelopes, and time-weighted SBC entity graphs.
8. **`AP-7` — `Titan Exec Gate`, `Fanotify`, `RansomSensor`, `PermitV1` & `Parser Cells`:** Synchronous/asynchronous file screening, kernel `WX` (`PROT_WRITE|PROT_EXEC`) blocks, `pidfd` process-tree isolation (protecting pooled web workers like `php-fpm`), signed `PermitV1` exceptions, encrypted review queues, and burn-after-use parser sandboxes.
9. **`AP-8` — `Chameleon` Identity & Deception Canaries:** Combines trap canary files with an opt-in signed profile renaming **174 kernel eBPF symbols** at load time (`bpftool prog list` reveals zero `gedefense`/`styx`/`titan` signatures) plus reversible step-up operator reveal.
10. **`AP-9` — `ARES` Evidence & Sensor Resilience:** Dedicated **256 KiB `SEC_CRIT_EVENTS`** high-priority ring preventing telemetry flood eviction (`S12` with SMP clock-skew resilience), 2-of-3 Ed25519 TUF feeds (`S09`), Gateway RBAC (`Observer`/`Operator`/`Critical Unlock`, `R6`), and Witness priority push (`S08`/`S15`).

> 📘 **Full Technical Specification (`AP-0`–`AP-9`, API Counters & S16–S20 Mapping):** [**`docs/ANTISPYWARE.md`**](docs/ANTISPYWARE.md)

### Additional `6.3.0` Improvements
- **5-Wave Codebase Refactoring:** Clean modularization across Go (`control/`, `gateway/`), Web UI (`i18n/`, modules), Rust core/eBPF, and 10-stage security audit scripts ([`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)).
- **Post-Release Kernel & Pool Stability Fixes:** Pooled `php-fpm`/`nginx`/`httpd` panel path isolation, multi-CPU `sec_crit` SMP skew tolerance, dynamic local-host `StyX` mask exclusion + `ksoftirqd` anti-spoof, 15-char `BPF_OBJ_NAME_LEN` cross-view pin matching, and zero-FP root `NOAUDIT` procfs status handling.
- **Measured Performance Gain:** Raises HTTP throughput under full `EDR/Hardened Max` to **`648.8 RPS`** (`20.59 ms` p95) at **`70.8 MiB` RSS** and **`7.1%` CPU** ([`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)).

---

## 04 · Core Capabilities

| Layer | Capabilities | Details |
|---|---|---|
| **Network Defense (eBPF/XDP)** | Line-rate XDP drops before `sk_buff` (250k LPM entries, IPv4/IPv6), Kinetic flood/portscan auto-contain, operator allowlist priority, `VERIFY_EMPTY` emergency clearing | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Native L7 WAF & Modules A–E** | Zero-dep Go L7 HTTP/raw-body inspection, Web Exposure ELF scanner, Worker crash-storm guard, isolated TLS/ALPN `capture-helper`, LPE socket LSM blocker, inline edge proxy | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host XDR & Anti-Spyware** | 10 coordinated planes (`AP-0`–`AP-9`), `CrossView` 8-domain verifier, `io_uring` hooks, `StyX` cgroup egress/PCR, 5-signal DNS, `GIEF/SBC` correlation, `pidfd` containment | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware & Malware Vault** | `vfs_write`/`rename`/`unlink` entropy & rename storm containment, `FAN_OPEN_EXEC_PERM` + `FAN_CLOSE_WRITE` depth-8 archive scanner, `MALWARE_DENIED_INODES`, AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Evidence & Hardening** | Ed25519 monotone sequence ledger, AES-GCM FIM + async `ChronosScanner`, compare-and-set sysctl profiles (`astraeaos-cis-l1`) with automatic rollback, out-of-band Witness | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |

---

## 05 · Security Architecture

<div align="center">
  <img src="docs/assets/security-architecture.svg" alt="GeDefense Linux 6.3.0 Security Architecture and Trust Domains" width="100%" />
</div>

### Core Structural Invariants
- **Privilege Separation (`4` Trust Domains, `7` Tiers):** Unprivileged HTTPS Gateway (`:9843`) → Loopback Capability-Free Control (`:9844`, `UID gedefense`) + Isolated Helpers (`capture-helper` with zero secret access, ephemeral `cell-helper`) → Static-PIE musl Core (`UID 0`) → Rust `no_std` Kernel Data Plane.
- **Web-Evidence Isolation Barrier:** HTTP/L7 rules strictly carry `AlertOnly: true` (`ResponseScore: 0`) — a web match cannot unilaterally trigger host `SIGKILL`/`XDR_KILL_TREE` without independent kernel/host behavioral proof.
- **Universal Linux & AstraeaOS Support:** Runs natively on APT, DNF/YUM, pacman, and Zypper distributions, and serves as the single authoritative security daemon inside AstraeaOS.

> 📘 **Architecture Guides:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md` (Formal 4,400-line Spec)](ARCHITECTURE.md)

---

## 06 · Benchmark Results (`VGT HardRed` & `REDHARD ARES`)

> [!NOTE]
> **Evaluation Methodology & Independence Disclosure:**  
> All measurements below were produced using the open-source **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** framework on snapshot-isolated **Ubuntu 24.04 (Linux HWE 7.0, 4 vCPU, 4 GiB RAM, NGINX + PHP 8.3-FPM)** test VMs. **HardRed and ARES are VGT-developed, reproducible engineering benchmarks** with strict objective pass/fail gates — **not an external third-party audit or certification**.

### A. `HardRed 1.2` & `1.3` — Standard Security Benchmark

| Benchmark Suite | Version Tested | Overall Score | Axis 1: Efficacy | Axis 2: FP-Resilience | Axis 3: Latency | Axis 4: Overhead | Gate |
|---|---|---:|---:|---:|---:|---:|---|
| **HardRed 1.2** *(Baseline S01–S15)* | GeDefense `6.2.1` | `94.73` | `95.88` | `100.00` | `92.20` | `87.63` | **`PASS`** |
| **HardRed 1.2** *(Baseline S01–S15)* | **GeDefense `6.3.0`** | **`94.95`** | **`96.73`** | **`100.00`** | `88.87` | **`91.00`** | **`PASS`** |
| **HardRed 1.3** *(+ `S16–S20` & Pipe Clock Fix)* | **GeDefense `6.3.0` (`03j`)** | **`90.09`** | `90.06` | `85.71` *(0% Prot-FP)* | **`89.90`** | **`96.27`** | **`PASS`** |
| **HardRed 1.3.0** *(PQC, A/B, eBPF/Rotation)* | **GeDefense `6.4.0` (`03k`)** | **`94.79`** | **`93.00`** | **`100.00`** *(0% Det/Prot-FP)* | **`92.76`** | **`95.94`** | **`PASS`** |
| **HardRed 1.3.0** *(O(1) Hotfix, 100 ms TTFA, S16–S17 Prevent, 23 Security Fixes)* | **GeDefense `6.4.1` (`03l`)** | **`96.18`** | **`96.12`** | **`100.00`** *(0% Det/Prot-FP)* | **`93.00`** | **`95.51`** | **`PASS`** |

<details>
<summary><strong>Full 7-Contender Comparison Table (HardRed 1.3.0 · GeDefense 6.4.1 + Anti-Spyware S16–S20)</strong></summary>

| Rank | Contender | Overall | Scope Coverage | In-Scope Eff. | Efficacy | FP-Resilience | Latency | Overhead | Gate |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | **GeDefense Linux 6.4.1 (`03l`)** | **96.18** | 100.0% | 96.12 | 96.12 | 100.00 | 93.00 | 95.51 | **`PASS`** |
| 2 | **OSS Best-of-Breed + SafeLine WAF** | **56.41** | 90.9% | 55.02 | 55.02 | 100.00 | 36.39 | 29.17 | `PASS` |
| 3 | **Chaitin SafeLine WAF CE 9.4.7** | **50.41** | 45.5% | 56.79 | 35.78 | 100.00 | 27.69 | 58.50 | `PASS` |
| 4 | **OSS Best-of-Breed** (`ModSec+Suricata+Tetragon+ClamAV`) | **47.87** | 90.9% | 67.98 | 67.98 | 42.86 | 38.40 | 6.83 | `FAIL` |
| 5 | **Wazuh** (`Rules+FIM+Auditd+Active Response`) | **47.72** | 81.8% | 35.90 | 35.90 | 71.43 | 28.28 | 77.47 | `CONDITIONAL` |
| 6 | **CrowdSec** (`Max Collections+Bouncers+AppSec`) | **24.73** | 36.4% | 51.66 | 31.77 | 0.00 | 18.53 | 44.88 | `FAIL` |
| Ref | **Baseline** (`Clean Ubuntu HWE 7.0 WebStack`) | **46.01** | 100.0% | 17.20 | 17.20 | 100.00 | 16.37 | 100.00 | `CONDITIONAL` |

**Domain & Performance Breakdown (`6.4.0` → `6.4.1`):** `hardred-waf=100.00` (`43.17 ms` TTFA, `0/8` FP) · `hardred-endpoint=92.00 → 96.89` (`15/15` Det) · `hardred-antispyware=84.75 → 96.00` (`127.87 ms` TTFA) · `hardred-netids=100.00 → 96.67` (`4/4` Det/Prev, CM `2.0` due to O(1) batch aggregation) · `hardred-malware=95.56` · `hardred-compliance=86.00` · HTTP Throughput `665.2 → 765.5 RPS` (`16.90 ms` p95) at `125.91 MiB` RSS.

</details>

### B. `ARES 1.2` & `1.3` — Adaptive Adversarial Evaluation

| Pillar | GeDefense `6.2.1` (`ARES 1.2`) | GeDefense `6.3.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.1` (`ARES 1.3 · S01–S20`) |
|---|---:|---:|---:|---:|
| **Design Resilience** (`R1`–`R12`) | `78.40` | `86.90` | `86.90` | **`86.90`** |
| **Runtime Resilience** | `96.68` | `96.52` | `96.68` | **`96.68`** |
| **Adaptive Adversarial Resilience** | `93.46` | `87.70` | `88.07` | **`94.73`** |
| **Self-Protection** (`R5`, `R6`, `R7`) | `73.12` | `90.00` | `90.00` | **`90.00`** |
| **Chains Interrupted / Pre-Kill Damage / FP** | `36/36` · `11.1%` · `0` | `54/54` · `11.6%` · `0` | `54/54` · `11.1%` · `0` | **`54/54` · `11.1%` · `0`** (`94.91` multi-seed) |

### C. `HardRed 1.3` / `ARES` Anti-Spyware Campaigns (`S16` – `S20`)

Evaluates **Kernel/eBPF (`S16`)**, **Async `io_uring` (`S17`)**, **Credential/Process Memory (`S18`)**, **CrossView Masquerading/`LD_PRELOAD`/Raw Tap (`S19`)**, and **Self-Integrity + 200-Event Burst (`S20`)**:

| Contender | Domain Score | Det TPR | Prev TPR | Det / Prot FPR | Median TTFA (ms) | `S16` (eBPF/LKM) | `S17` (`io_uring`) | `S18` (Cred/Mem) | `S19` (CrossView) | `S20` (Self-Integrity) |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| **GeDefense Linux 6.4.1 (`03l`)** | **96.0** | **100.0%** | **100.0%** | **0.0% / 0.0%** | **127.9** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** |
| GeDefense Linux `6.4.0` (`03k`) | 84.8 | 100.0% | 75.0% | 0.0% / 0.0% | 739.7 | `DETECTED_ONLY` | `DETECTED_ONLY` | `PREVENTED` | `PREVENTED` | `PREVENTED` |
| **Wazuh HIDS/SIEM** | 44.2 | 80.0% | 0.0% | 0.0% / 0.0% | 613.3 | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS + SafeLine WAF** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 408.0 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS Best-of-Breed** | 32.5 | 40.0% | 0.0% | 0.0% / 0.0% | 421.9 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **Chaitin SafeLine WAF** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **CrowdSec IPS/AppSec** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **Baseline (Unprotected)** | 7.5 | 0.0% | 0.0% | 0.0% / 0.0% | — | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` |

---

## 07 · Verification & Evidence

- 📁 **Complete `6.4.1` Benchmark Bundle:** [`benchmarks/vgt-hardred-6.4.1/`](benchmarks/vgt-hardred-6.4.1/) (`reports/`, `ares/`, `raw-evidence/gedefense/`) · **Prior `6.4.0` & `6.3.0` Archives:** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/) · [`benchmarks/vgt-hardred-6.3.0/`](benchmarks/vgt-hardred-6.3.0/)

**Verify Code & Security Gates Locally:**
```bash
make test           # Go unit/integration tests + go vet + JS syntax + 10-stage static audit
make test-race      # Go race-detector suite (control + gateway)
make fuzz-smoke     # 24 security fuzz targets across IPC, L7, TUF, Witness, AP-0..AP-9
make rust           # Native Rust common/core tests + static-PIE musl + eBPF release builds
bash scripts/validate.sh
```

---

## 08 · Installation

**Requirements:** Linux `x86_64`, `systemd`, `apt`/`dnf`/`pacman`/`zypper`, `libargon2.so.1`, kernel with eBPF/XDP (`lsm=...,bpf` recommended for full BPF-LSM enforcement).

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.2_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.2_OneClick.run
```

> 📘 **Full Setup, Desktop Tray `.run`, Source Build, Paths & Rollback:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 09 · Configuration & Operation

GeDefense boots safely into **`observe`** and gates progression via explicit promotion (`observe → canary → enforce`), synchronized management allowlists, and reversible transactions:

| Phase | Network State | Host / Process Action | Promotion Gate |
|---|---|---|---|
| **Observe** | XDP attached, empty blocklist (`VERIFY_EMPTY`) | Telemetry recording only | Authenticated Core IPC + signed Observe policy |
| **Canary** | Network observe | Evidence-checked `SIGSTOP` (`AlertOnly` web) | Verified policy + soak + healthy XDR |
| **Enforce** | Signed XDP LPM block rules | Broker-verified `pidfd` `SIGKILL` / Vault | Synchronized non-empty `ManagementAllowlist` |
| **Degraded** | Fail-safe / unconfirmed | Active blocking suspended | Visible operator intervention / recovery |

> 📘 **Promotion Commands, Emergency Stop & `EDR/Hardened Max` Profile:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 10 · Security Model & Limitations

- **Privilege & Key Custody:** Private release signing keys remain offline outside the repository (`RELEASE-KEYS.md`); local runtime state keys live `0600` under `/etc/vgt/gedefense` and `/var/lib/vgt/gedefense`.
- **Kernel `bpf` LSM Dependency:** Active BPF-LSM enforcement (`Titan Exec Gate`, `CredentialGuard`, `BPF_GUARD`) requires `bpf` in `/sys/kernel/security/lsm`; otherwise GeDefense honestly reports `inactive`.
- **Verified `6.4.2` Scope Boundaries:** No cluster mesh, no inline QUIC offload or MITM TLS decryption, no upstream ISP-link DDoS absorption, and no immunity after full pre-existing root kernel compromise. Since `6.4.1`, `AS-S16` (untrusted `bpf_prog`) and `AS-S17` (untrusted `io_uring`) actively block under `enforce` (`observe` stays telemetry-only), while hard global syscall disabling stays opt-in via `kernel.io_uring_disabled`; `Feed Auto-Enforce` / `Emergency Lockdown` / `Witness` / `Chameleon` remain explicit opt-in controls, organizational compliance duties remain `ORG_REQUIRED`, `panel_preflight` and the L7 upstream watchdog are strictly read-only/diagnostic (no service restarts or auto-repairs), and the preview WordPress bridge remains alpha ([`SECURITY.md`](SECURITY.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md)).

> 📘 **Complete Security Model & Known Limits:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · Developer & Research Resources

| Resource | Purpose | Link |
|---|---|---|
| **Architecture & Spec** | 7-tier diagram, Trust Domains & full 4,400-line spec | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware Spec** | `AP-0`–`AP-9` technical reference & API counters | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Security Model** | Trust invariants, cryptography & `6.4.0` boundaries | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
| **API & Operations** | RBAC tiers, `/api/v1/*` reference, diagnostics & config | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **Performance & Troubles** | Overhead comparisons & recovery runbook | [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **Developer & QA Gates** | Test commands, fuzzing, packaging & beta plan | [`docs/DEVELOPER-GUIDE.md`](docs/DEVELOPER-GUIDE.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md) |

### The GeDefense Sovereign Fabric Across Platforms

| Platform | Focus | Repository |
|---|---|---|
| **GeDefense Linux** *(this repository)* | Kernel eBPF/XDP, L7 WAF, Host XDR, `AP-0`–`AP-9` Anti-Spyware | [`visiongaiatechnology/gedefense`](https://github.com/visiongaiatechnology/gedefense) |
| **GeDefense Windows** | Local sovereign Defender/ASR/WFP/App Control, MHX EDR & Evidence | [`visiongaiatechnology/gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) |
| **GeDefense Android** | Local VPN enforcement, XDR/EDR correlation & encrypted evidence | [`visiongaiatechnology/gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) |
| **GeDefense Android TV** | TV/Google TV loopback VPN, traffic map & Kinetic-Lite containment | [`visiongaiatechnology/gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) |
| **GeDefense WordPress** | AGPL-3.0 WP security suite (ZEUS WAF, AEGIS, TRINITY XDR, HADES) | [`visiongaiatechnology/gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp) |

---

## 12 · Release History

| Release | Date | Milestone Summary | Details |
|---|---|---|---|
| **`v6.4.2`** *(Current)* | `2026-12-09` | *Vasili Edition · CE*, systemd & hosting-panel `RANSOM_RENAME_STORM` protection, kernel-reboot auto-ladder, `PID 0`/`BPF_LINK_TAMPER` fix, IPv6 pre-conntrack guard (`CVE-2026-139281`), L7 upstream watchdog & panel preflight (`AP1–AP5`) | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.1` | `2026-12-06` | *Vasili Edition · CE*, NIS2/BSIG/ISO 27001/BSI compliance readiness, O(1) botnet/ledger hotfix (`AP E`), 100 ms TTFA & `S16–S17` prevention (`AP F`), 23 security fixes (`FIND-001`–`023`), HardRed `1.3` (`96.18 · PASS`) | [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.0` | `2026-12-03` | *Vasili Edition · CE*, post-quantum (ML-DSA-87/SLH-DSA, hybrid), MAC/KDF hardening, Core-IPC `VGT4`, native A/B offline updater, kernel link-pin handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.2` | `2026-12-03` | *Vasili Edition · CE*, maintenance-rename exemption, AIDE canary exclusion, event-flood/RAM hygiene, honest operations states | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
| `v6.3.1` | `2026-11-29` | *Vasili Edition · CE*, Arch/rolling `pacman` & usrmerge safety, Linux 7.3 BPF verifier fix, `systemd 262`, Qt6 ABI check, Licensing tiers | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.0` | `2026-11-26` | `AP-0`–`AP-9` Anti-Spyware, 5-wave refactoring, kernel/pool fixes, HardRed `1.2` (`94.95`) & `1.3` (`90.09 · PASS`) + ARES `1.3` | [`docs/V6.3.0-RELEASE.md`](docs/V6.3.0-RELEASE.md) · [`docs/V6.3.0-VERIFICATION.md`](docs/V6.3.0-VERIFICATION.md) |
| `v6.2.1` | `2026-11-23` | `MALWARE_DENIED_INODES` BPF-LSM lock, kernel behavioral XDR, pooled worker isolation (`94.73 · PASS`) | [`docs/V6.2.1-RELEASE.md`](docs/V6.2.1-RELEASE.md) |
| `v6.2.0` | `2026-11-22` | `FAN_CLOSE_WRITE` Vault, Titan Exec Gate `untrusted`, eBPF RansomSensor (`86.16 · PASS`) | [`docs/V6.2.0-RELEASE.md`](docs/V6.2.0-RELEASE.md) |
| `v6.1.0` – `v6.1.2` | `2026-11-18..20` | Modules A–E (Exposure, WorkerGuard, TLS, LPE, Edge), isolated `capture-helper`, Kernel 7.3 BTF | [`docs/V6.1.2-HOTFIX.md`](docs/V6.1.2-HOTFIX.md) |
| `v6.0.0` – `v6.0.3` | `2026-11-15..17` | 5-Point Sovereign Architecture (StyX, Titan, Parser Cells, Witness, Emergency Lockdown) | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 13 · Licensing & Editions

**GeDefense Linux — *GeDefense Vasili Edition*** is offered in three clearly defined editions to match private, commercial, and public-sector requirements:

| Edition | Target Audience & Scope | License / Terms | Pricing |
|---|---|---|---|
| **CE — Community Edition** *(Vasili Edition)* | **Home & Private Use:** all private computers, workstations, and private servers (plus open-source / community use) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — complete open-source engine without artificial feature crippling | **Free (`0 €`)** |
| **Business Edition** | **Companies & Commercial Infrastructure:** **individually adapted and extended** to business requirements on demand (including commercial integration, deployment, and SLA support without AGPL copyleft constraints) | Commercial License Agreement (VGT) | **Price on request** |
| **Mil Edition** | **Government Authorities, Public Sector & Critical Infrastructure:** high-assurance, air-gapped, and regulated environments with project-specific compliance | Dedicated Authority / Sovereign Contract | **Price on request** |

> 📬 **Business & Mil Inquiries:** Contact **VisionGaiaTechnology (VGT)** via [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology) for tailored scope assessment, custom extensions, and commercial/authority licensing.

---

## 14 · Third-Party Attribution

GeDefense Linux CE is licensed under **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)). Third-party libraries and public datasets bundled or linked by the distribution carry their own separate licenses (full notices in [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)):

| Component / Dataset | Source | License |
|---|---|---|
| **jsVectorMap 1.7.0** (vendored dashboard SVG map) | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN** (offline `geoip.csv`) | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0** (transformed by VGT for GeDefense; shared CC BY-SA 4.0) |
| **DB-IP Lite** (city GeoIP data via updater) | [db-ip.com](https://db-ip.com/) | **CC BY 4.0** (attribution required) |
| **Origin-ASN data** (updater source) | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6** (optional desktop tray dynamic link) | [qt.io](https://www.qt.io/) | **LGPL-3.0** / commercial Qt terms |

*No runtime CDN or external cloud telemetry lookup is performed.*
