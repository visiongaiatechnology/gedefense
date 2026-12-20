<div align="center">

<img width="320" alt="GeDefense Linux 6.4.5 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.5` (Public Beta) — *GeDefense Vasili Edition (Community Edition · CE)*
### Local Sovereign Linux Security Fabric & Anti-Spyware Defense — Your Entenprise System

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.5-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--licensing--editions)
[![Status](https://img.shields.io/badge/Stage-Public_Beta_v6.4.5_(Live--Tested)-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Crypto-ML--DSA--87%2FSLH--DSA-gold?style=for-the-badge)](CRYPTOGRAPHY.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3-92.00%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/)
[![GoTestWAF](https://img.shields.io/badge/GoTestWAF-89.93%25_TP_%7C_0%25_FP-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**KERNEL-NEAR NETWORK DEFENSE · HOST XDR · `AP-0`–`AP-9` ANTI-SPYWARE · ENCRYPTED EVIDENCE · REVERSIBLE HARDENING · NO CLOUD CONTROL PLANE**

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
**English** · [Deutsch](README.de.md) · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Official v6.4.5 Installers & Evidence:**  
[**OneClick Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/GeDefense-6.4.5-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/GeDefense-6.4.5-Desktop-OneClick.run.sha256) · [**A/B Update (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_AB-Update.tar.gz.sha256) · [**Source Archive (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_Source.zip) · [**v6.4.5 Release**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.5) · [**Benchmarks (`6.4.3`)**](benchmarks/vgt-hardred-6.4.3/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 01 · Quick Navigation

| Section | Focus | Documentation Link |
|---|---|---|
| 02 · **Executive Overview** | Sovereign Linux Security Fabric & qualification maturity | [Overview](#02--executive-overview) |
| 03 · **What's New in 6.4.5** | Cumulative `6.4.3 → 6.4.5`: Kinetic/L7/IPC fixes, A/B updater repair, Go `1.27.5` & Anti-Spyware `S20`/`S21` | [Release Notes](RELEASE-NOTES.md) · [CHANGELOG](CHANGELOG.md) |
| 04 · **Core Capabilities** | XDP Network, L7 WAF, XDR, Ransomware Vault, Evidence | [Capabilities](#04--core-capabilities) |
| 05 · **Security Architecture** | 7-tier Trust Domains, Data Flow & Isolation Barrier | [Architecture Overview](docs/ARCHITECTURE.md) |
| 06 · **Benchmark Results** | HardRed `1.3` (`92.00 ± 1.40 · PASS`), Discipline Winners & GoTestWAF (`89.93% TP · 0% FP`) | [Benchmark Bundle (`6.4.3`)](benchmarks/vgt-hardred-6.4.3/) |
| 07 · **Verification & Evidence** | Reports, Dashboards, CSV/SARIF/OCSF & local audit gates | [Verification](#07--verification--evidence) |
| 08 · **Installation** | Requirements, signed `.run` installers & rollback | [Installation Guide](docs/INSTALLATION.md) |
| 09 · **Configuration & Operation** | `Observe`, `Canary`, `Enforce`, `Degraded` & Emergency Stop | [Configuration Guide](docs/CONFIGURATION.md) |
| 10 · **Security Model & Limits** | Trust boundaries, prerequisites & verified `6.4.5` limits | [Security Model](docs/SECURITY-MODEL.md) |
| 11 · **Developer & Research Resources** | Full technical manual index & GeDefense Ecosystem | [Developer Guide](docs/DEVELOPER-GUIDE.md) |
| 12 · **Release History** | Consolidated release timeline (`6.4.5` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Licensing & Editions** | **CE** (`AGPL-3.0-only`, Home/Private), **Business** & **Mil** (on request) | [Licensing & Editions](#13--licensing--editions) |
| 14 · **Third-Party Attribution** | Embedded open-source libraries & dataset licenses | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Executive Overview

**GeDefense Linux `6.4.5` (*GeDefense Vasili Edition · CE*)** is a **local-first, sovereign Linux Security Fabric** combining kernel-near eBPF/XDP network filtering, native Go Layer-7 WAF inspection, host behavioral XDR, 10-layer anti-spyware & anti-rootkit defense (`AP-0`–`AP-9`), reversible compare-and-set sysctl hardening, and a hybrid Post-Quantum (`ML-DSA-87` + `SLH-DSA`) forensic ledger — with **zero cloud control plane** and a native, serverless A/B offline updater.

```text
Conventional Stacked Security (iptables + auditd + fail2ban + WAF proxy + Cloud SIEM)
  Uncoordinated daemons  -> fragmented state, ~1.8–2.5 GiB RAM, slow reaction loops
  Config-as-trust        -> noisy custom patterns trigger false-positive lockouts
  Cloud telemetry        -> sensitive host context and credentials leave the machine

VGT GeDefense Linux 6.4.5 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM  -> drops ingress & unauthorized syscalls in-kernel
  Static-PIE musl Core (UID 0)    -> immune to LD_PRELOAD, pidfd containment, encrypted Vault
  Loopback Go Control Plane (0 Cap)-> XDR/SBC correlation, L7 AlertOnly WAF, FIM, TUF feeds
  ML-DSA-87 (V2) + AES-GCM Ledger -> tamper-evident forensics & reversible hardening (~70.8 MiB RSS)
```

> [!IMPORTANT]
> **Public Beta Status (`v6.4.5`) · Not Externally Audited · First-Party Live Testing (since `2026-11-26`):**  
> **GeDefense Linux `6.4.5` (*Vasili Edition · CE*) is an active Public Beta release and has NOT undergone an independent third-party security audit.** Since **`v6.3.0` (`2026-11-26`, ~3 weeks)**, GeDefense has been running continuously on **multiple first-party VGT production servers** under real-world traffic (kernel eBPF/XDP ingress, BPF-LSM `titan_exec`, L7 WAF bursts, hybrid PQC A/B updates, and FIM verification). Even with active first-party live testing, it remains **Beta software** (not a formally certified GA appliance). Every release ships cryptographic provenance (`SHA256SUMS`, SPDX SBOM, hybrid `ML-DSA-87` + `SLH-DSA` signed manifest/index), passing Go/Rust test suites, and static security audits. Installations start safely in `observe` and require target-host qualification (`lsm=...,bpf`, NIC XDP mode, allowlist sync) plus reviewing [`SECURITY.md`](SECURITY.md) before promoting to `enforce`.

---

## 03 · What's New in `6.4.5` (Cumulative Since `6.4.3`)

> [!IMPORTANT]
> **Upgrade Notice (`<= 6.4.3` → `6.4.5`):** Because internal release `6.4.4` was not published to GitHub, **`6.4.5` includes all changes from `6.4.4` and `6.4.5`**. Existing installations on `<= 6.4.3` must upgrade **once via `VGT_GeDefense_V6_6.4.5_OneClick.run`** before using the repaired Web-UI A/B offline updater (`6.4.3` enforced exact `go1.27.4` string equality, omitted `updates/incoming` provisioning, and had a frontend `ReferenceError` in `updates-render.js`). Hosts with pinned `titan_exec=untrusted` should temporarily switch `titan_exec` to `observe` via API during `OneClick` execution and re-arm `untrusted` immediately after.

### 🛡️ What's New in `6.4.5` — Kinetic/L7/IPC Fixes, A/B Updater Repair, Go `1.27.5` & `S20`/`S21`

- **Kinetic Unban Reset (`BUG-01`, `6.4.5`):** `DELETE /api/v1/blocks/{id}` clears in-memory Kinetic sliding-window buckets, L7 block windows, and backoff reputation for the unbanned IP/CIDR (`ResetTargetTracking` + `ClearTargetReputation`) so legitimate traffic is not immediately re-banned.
- **HTTP L7 WAF → Kinetic Strike Correlation (`BUG-02`, `6.4.5`):** Enforced HTTP `403` WAF blocks (excluding `429` rate limits) report to `KineticEngine.IngestL7HTTPBlock`, incrementing `l7_strikes_total` (`L7.HTTP.WAF_BLOCK`) and escalating repeat offenders (`>= 5` in `5m`, `L7.HTTP.REPEATED_BLOCK`) while keeping management allowlist immunity.
- **Core IPC Singleton Lock & CLI Guard (`BUG-04` / `CHAIN-001`, `6.4.5`):** `gedefense-core` validates CLI flags (`--help`/`-h`/`--version`, strict unknown-flag rejection) before startup and acquires a non-blocking exclusive `flock(2)` on `<socket>.lock` prior to touching `core.sock`, preventing accidental CLI invocations from unlinking a live daemon socket.
- **Settings API Hint & Block-Batch Dedupe (`BUG-05`, `OBS-01`, `6.4.5`):** `PUT /api/v1/settings` directs module payloads to `PUT /api/v1/settings/{module}`; `KineticResponseEngine.ExecuteDecision` skips redundant policy persists (`ErrAlreadyEnforced`) when a comparable/max-TTL block is already enforced.
- **A/B Offline Updater, Provisioning & `#updates` UI Repair (from `6.4.4`):** Toolchain checks (`go`, `node`, `rust`, `rust-ebpf`, `bpf-linker`) validate minimum versions (`>= expected`) instead of exact string equality; provisioning creates `updates/incoming` and `updates-control` (`0700` for control user); `updates-render.js` restores `asObject()` / `statusLabel()` to fix `STATUS UNKNOWN`.
- **Anti-Spyware Hardening (`S20` & `S21`, from `6.4.4`):** `S21` adds `LOW_SLOW_TAINT` (`LruHashMap`, `4,096` entries, `120 s` TTL, `KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`) and egress tainting for repeated user-space credential/honey-file reads correlated with loopback beacons (`XDR.S21.LOWSLOW_BEACON`); `S20` adds a read-only `O_NOFOLLOW` `/var/log/syslog` tail watcher for saturation bursts and timestamp skew (`XDR.S20.LOG_SATURATION`).
- **Toolchain & Live Verification (`2026-12-20`):** Release toolchain floor raised from `go1.27.4` to **`go1.27.5`**. First-party VGT production server upgraded `6.4.4 → 6.4.5` with 6/6 live checks passing (`enforce`, `verified-enforce`, `titan-exec:untrusted`, `attached=0x47f verify_errors=0`, `xdr-baseline.json` 3/3 match, `gedefense-updater 6.4.5`).

### Previous Foundation (`6.4.3`) — L7 WAF Engine Overhaul, Security Boundary Hardening & Hybrid PQC

- **L7 WAF Calibration & Multi-Layer Canonicalization (`89.93%` GoTestWAF TP / `0.00%` FP):** High-confidence detectors calibrated to `>= 90` with literal prefilters, full-body scanning without 64 KiB blind spots, `URLPath` segment + whole-string Base64Flat decoding, overlong-UTF-8 detection, HTML numeric entity normalization, context-aware `ACTIVE_URI` (zero false positives on benign tutorials), and strict `403` vs. `429` separation (preventing `Host`-header bucket rotation).
- **Forensic Burst Deduplication & Fail-Closed L7 Gate:** L7 bursts collapse by `(remote_ip, host, sorted_rule_ids)` with proactive 90% incident-log rotation before hard budget exhaustion; L7 WAF remains fail-closed active during unrelated XDR `DEGRADED` states.
- **Containment & Privilege Boundary Hardening:** Isolated `gedefense-capture` service user with `InaccessiblePaths` (no access to `core-ipc.key`, `storage-master.key`, or dashboard tokens), TOCTOU-safe descriptor-based ownership in `gedefense-access-secret-copy`, tiered ransomware trust (`SYSTEM_RANSOM_PATHS` split, group-wide trust bypass closed), and `root:gedefense 1770` state-directory hardening.
- **Hybrid Post-Quantum Trust & A/B Offline Updater (`6.4.0`–`6.4.3`):** `ML-DSA-87` (FIPS 204) + `SLH-DSA-SHAKE-256s` (FIPS 205) hybrid signatures across manifests/indexes/TUF/GeoIP, `KMAC256` storage KDF, `HMAC-SHA-512` Core IPC (`VGT4`), persistent `/sys/fs/bpf/gedefense` link-pin handoff, and atomic A/B offline slot updates with automatic health rollback.
- **Production deployment & remaining scope notes:** Since `v6.3.0` (`2026-11-26`), GeDefense Linux runs on multiple **first-party VGT production servers** (live A/B updates, eBPF link-pin handoff, XDP ingress, L7 WAF, FIM; not externally audited); TPM live attestation remains optional/hardware-dependent, and witness/boot-baseline signatures stay Ed25519 with a documented V2 roadmap ([`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)).

### Anti-Spyware & Anti-Rootkit Foundation (`AP-0` – `AP-9`, active since `6.3.0`)

GeDefense Linux includes 10 coordinated kernel/userland defense planes (`AP-0`–`AP-9`) targeting stealth Linux implants, eBPF/LKM rootkits, `io_uring` evasion, credential scraping, covert exfiltration, and evidence-tampering attacks — extended in `6.4.4`/`6.4.5` with `S20` (syslog saturation/skew guard) and `S21` (low-and-slow credential-read tainting). To keep this README concise, the full technical specification, diagram, API counters, `S16`–`S21` mapping, and `6.3.0` refactoring/performance details live in dedicated docs:

- **Full Specification (`AP-0`–`AP-9`, Diagram & `S16`–`S21`):** [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md)
- **Architecture Refactoring (`6.3.0`):** [`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)
- **Performance Notes:** [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)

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

## 06 · Benchmark Results (`VGT HardRed 1.3` & `GoTestWAF` — `6.4.3` Baseline)

> [!NOTE]
> **Benchmark Version Notice (Split by Suite):**
> - **Anti-Spyware `S16`–`S21` (`6.4.4`, valid as `6.4.5` baseline — bug fixes only):** Two fresh, seed-varied VM runs (`n=2`, `2026-12-18`, `10` cases = `9` attack + `1` benign) both achieved **`9/9` attack cases `DETECTED` & `PREVENTED` (`100.0%` TPR)**; `AS-BENIGN-01` hit `TITAN.EXEC_DENIED` (`rc=126`, 1 FP) in Run 1 and passed cleanly (`rc=0`, **`0.0%` FP**) in Run 2. Full table & TTFA values: [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md#3-verification--benchmark-mapping-s16--s21-measured-on-644).
> - **7-System Overall Comparison & GoTestWAF (`6.4.3` baseline):** The full comparative ranking (`92.00 ± 1.40`) and GoTestWAF results (`89.93% TP / 0.00% FP`) below are the verified **`6.4.3` (`1215b30`)** baseline (no full 7-system re-run for `6.4.4`/`6.4.5` yet).

> [!NOTE]
> **Methodology, Role Fairness & Third-Party Reproducibility:**  
> **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** is a VGT-developed meta-benchmark harness (not an independent third-party audit) that combines **established, audited open-source suites** (**Wallarm GoTestWAF**, **OWASP CRS `go-ftw`**, **CNCF Falco `event-generator`**, **Red Canary Atomic Red Team**, **CISOfy Lynis**, **ClamAV testfiles**, **Sysbench**, and **FIO**) with deterministic Go kernel/ransomware/network probes on snapshot-isolated **Ubuntu 24.04 (4 vCPU, 4 GiB RAM, NGINX + PHP 8.3-FPM)** VMs (`OSS + SafeLine`: 6 GiB RAM + 2 GiB swap for Docker + ClamAV). All updated stacks ran **3 independent times (`μ ± σ`)**; unchanged `2026-12-06` baselines (**`SafeLine CE 9.4.7`** at #2 and **`Baseline Ubuntu 24.04`**) are single runs (`n=1`).  
> **Because the harness and default weights were chosen by VGT, we explicitly invite third-party reproduction with BYOW (*Bring Your Own Weights*):** you can inspect every domain score below, re-run the open-source suite yourself, and apply your own weights.
>
> **How to Read the Numbers Fairly (No Apples-vs.-Oranges Trap):**
> - **Different tools have different jobs:** **Wazuh** is an HIDS/SIEM (not a WAF → `0/675` in GoTestWAF), and **CrowdSec** is a log/IP-reputation bouncer (not an inline L7 WAF → `0/675` in GoTestWAF). Scoring `0` in a domain outside a tool's design does not diminish its value in log correlation or IP reputation sharing.
> - **Why GeDefense's lead is NOT just a "broad-scope zero-penalty artifact" (In-Scope-Only Check):** Even if we **completely ignore** every out-of-scope domain and evaluate each system **strictly inside its own supported scope** (`In-Scope Efficacy`), GeDefense (`92.46`, `100%` scope) still leads **SafeLine CE 9.4.7** (`56.79` across its `45.5%` scope), **OSS+SafeLine** (`37.58` / `90.9%`), **OSS-Stack** (`31.64` / `90.9%`), **Wazuh** (`22.83` / `81.8%`), and **CrowdSec** (`22.06` / `36.4%`).
> - **WAF vs. WAF (`Wallarm GoTestWAF`) — Calibration Disclosure:** Comparing dedicated WAFs in Wallarm's external corpus, **GeDefense `6.4.3` (`89.93%` TP, `100.0%` API Sec, `0.00%` FP)** outperforms **SafeLine CE `9.4.7` (`53.19%` TP, `0.00%` FP)** and **ModSecurity `3.0.12` / `CRS 3.3.5` (`34.22%` TP, `23.40%` FP)**. **Important disclosure:** GeDefense `6.4.3`'s L7 detectors were explicitly calibrated against the GoTestWAF corpus (no separate unseen hold-out WAF corpus was evaluated in this run), and competitors ran in their out-of-the-box Ubuntu/upstream default packages (`modsecurity-crs 3.3.5-2` PL1 without manual exclusions or CRS 4.x). See [`FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md) for exact competitor configurations.
> - **How `In-Scope Efficacy` is calculated:** `Scope (%)` counts supported sub-capabilities, whereas `In-Scope Eff.` renormalizes the domain weights `w_d` (`waf=0.20`, `netids=0.15`, `endpoint=0.28`, `antispyware=0.20`, `malware=0.07`, `compliance=0.10`) strictly over domains where `scope_status == "IN_SCOPE"` ($\sum_{d \in \text{IN\_SCOPE}} w_d \cdot \text{Score}_d / \sum_{d \in \text{IN\_SCOPE}} w_d$). In `A1`, `NOT_IN_SCOPE` domains still contribute their measured underlying Ubuntu-VM scores (e.g., SafeLine CE: `0.28×16.96 + 0.20×7.50 = 6.25` plus `29.53` in-scope = `35.78`), while `In-Scope Eff.` divides only by the in-scope weight sum: SafeLine CE excludes `endpoint` + `antispyware` (`4/6` domains, sum `0.52` → `29.53 / 0.52 = 56.79`); CrowdSec excludes `endpoint`, `antispyware`, and `malware` (`3/6` domains, sum `0.45` → `(0.20×7.50 + 0.15×7.50 + 0.10×73.00) / 0.45 = 22.06`); Wazuh, OSS-Stack, and OSS+SafeLine cover all 6 domains (`1.00` → `In-Scope Eff. == A1`).
> - **Why a Baseline Linux VM scores `46.01`:** The 4-axis model rewards zero false positives (`A2 = 100`) and zero daemon overhead (`A4 = 100`) plus Ubuntu's Lynis baseline (`78`). An unprotected OS scores ~46 points with almost no active attack blocking (`A1 = 17.20`); OSS-Stack blocks more (`A1 = 31.64`) but loses points due to `23.40%` GoTestWAF false positives (`A2 = 57.14`).
>
> **Overall End Winner (All 4 Axes & 6 Domains):** **GeDefense Linux `6.4.3`** (`1215b30`, Hybrid-PQC) with **`92.00 ± 1.40 / 100`** (`PASS`, **+41.59 points** ahead of #2).

### A. Discipline-by-Discipline Winners (All 7 Evaluated Domains)

| Discipline / Test Framework | Winner | Winner Score | Runner-Up (with Version) | Runner-Up Score |
|---|---|---:|---|---:|
| **L7 WAF & AppSec** (`HardRed WAF` + `go-ftw`) | **GeDefense Linux `6.4.3`** | **99.52** | `OSS + SafeLine CE 9.4.7` | 87.56 |
| **GoTestWAF Corpus** (`403`-only, TP/TN split, `0` × `429`) | **GeDefense Linux `6.4.3`** | **89.93% TP · 0.00% FP** | `OSS + SafeLine CE 9.4.7` | 53.19% TP · 0.00% FP |
| **Network IDS / XDP** (`HardRed NetIDS` + `netbench`) | **GeDefense Linux `6.4.3`** | **75.83** | `OSS + SafeLine CE 9.4.7` | 39.17 |
| **Host / Endpoint XDR** (`Atomic Red Team` + `Falco`) | **GeDefense Linux `6.4.3`** | **95.32** | `SafeLine CE 9.4.7` / `Baseline` | 16.96 |
| **Anti-Spyware & Kernel** (`S16–S20`: eBPF / `io_uring` / Cred / CrossView / Self) | **GeDefense Linux `6.4.3`** | **96.00** | All other stacks | 7.50 |
| **Malware & Archives** (`ClamAV testfiles` + containment) | **GeDefense Linux `6.4.3`** | **95.56** | `OSS-Stack` / `SafeLine CE 9.4.7` | 32.50 |
| **OS Compliance & Hardening** (`CISOfy Lynis`) | **GeDefense Linux `6.4.3`** | **86.00** | `Baseline Ubuntu 24.04` | 78.00 |

### B. Overall HardRed Ranking (`3×` Runs `μ ± σ`, with Exact Software Versions)

| Rank | System | Exact Versions / Stack | Runs | Scope | In-Scope Eff. | Overall (`μ ± σ`) | A1 Efficacy | A2 FP-Res. | A3 Latency | A4 Overhead | HTTP RPS | p95 (ms) | Sec RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **1 (Winner)** | **GeDefense Linux** | **`6.4.3`** (`1215b30`, Hybrid-PQC) | 3 | 100.0% | **92.46** | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | **70.9** | **`PASS`** |
| 2 | **SafeLine CE** *(Baseline 2026-12-06)* | `SafeLine CE 9.4.7` *(unchanged)* | 1 | 45.5% | 56.79 | **50.41** *(n=1)* | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 81.8% | 22.83 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine CE 9.4.7` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 37.58 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5)` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 31.64 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` *(unchanged)* | 1 | 100.0% | 17.20 | **46.01** *(n=1)* | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `CrowdSec v1.8.3` + `Firewall-Bouncer 0.0.38` + `Nginx-Bouncer 1.2.2` | 3 | 36.4% | 22.06 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | `PASS` |

### C. Dedicated GoTestWAF Evaluation (`403`-Only, TP/TN Separated, Zero `429` Rate-Limit Artifacts)

> [!TIP]
> **Clean WAF Measurement:** TP (`community`, `owasp`, `owasp-api`) and TN (`false-pos`) run as **two separate GoTestWAF processes** with state reset in between and `--blockStatusCodes 403` only, ensuring `429` rate-limiting never inflates detection or false-positive counts.

| System | Version / WAF Engine | Runs | TP Blocked (`403`) | TP Rate | API Security | App Security | TN False Positives (`403`) | FP Rate | `429` Rate-Limit |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **GeDefense Linux** | **`6.4.3`** (`1215b30`, native Go L7 WAF) | 3 | **607 / 675** | **89.93%** | **14/14 (100.0%)** | **593/657 (90.3%)** | **0 / 141** | **0.00%** | 0 |
| **OSS + SafeLine** | `SafeLine CE 9.4.7` + OSS-Stack | 3 | **359 / 675** | **53.19%** | 6/13 (46.2%) | 353/650 (54.3%) | **0 / 141** | **0.00%** | 0 |
| **OSS-Stack** | `ModSecurity 3.0.12` (`OWASP CRS 3.3.5`) | 3 | **231 / 675** | **34.22%** | 2/14 (14.3%) | 229/660 (34.7%) | **33 / 141** | **23.40%** | 0 |
| **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | **0 / 675** | **0.00%** | 0/12 (0.0%) | 0/660 (0.0%) | **0 / 141** | **0.00%** | 0 |
| **CrowdSec** | `CrowdSec v1.8.3` + `Firewall 0.0.38` + `Nginx 1.2.2` | 3 | **0 / 675** | **0.00%** | 0/12 (0.0%) | 0/660 (0.0%) | **0 / 141** | **0.00%** | 0 |

---

## 07 · Verification, Self-Tests & Code Coverage

- 📁 **Complete `6.4.3` Benchmark Bundle:** [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/) (`FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`, `summary.json`)

**First-Party Test Suite (`6.4.5` Inventory) & Measured Statement Coverage (`6.4.3` Baseline):**

| Component | Test Files / Suite | Test Lines | Tests / Fuzz Targets | Measured Coverage (`go test -cover`) |
|---|---|---:|---:|---|
| **Go Control & Gateway** (`control/`, `gateway/`) | `385` `*_test.go` files | `92,928`+ lines *(`6.4.3`)* | `2,094` `Test`/`Benchmark`/`Fuzz` | *`6.4.3` coverage:* `control`: **`68.8%`** · `gateway`: **`67.4%`** · `pqc`: **`90.6%`** · `slhdsa`: **`97.0%`** · `releasekey`: **`84.3%`** · `updater`: **`73.7%`** |
| **Rust Core, Common & Cell-Helper** (`rust/`) | Inline `#[test]` suites | — | `630` `#[test]` functions | Kernel eBPF/BPF-LSM paths verified via `gedefense-ebpf` verifier + live tests |
| **Packaging, Security Scripts & Desktop C++** | `18` test files (`scripts/tests/`, `desktop/tray/tests/`) | `4,758` lines | Cross-language & Qt6 UI tests | Automated provenance, key-pinning & UI checks |
| **Total First-Party Test Code** | **`403+` test files** | **`97,686`+ lines** *(Go/Scripts/C++)* | **`2,724+` automated tests** | Userspace Go statements ~`67–69%` (`6.4.3` baseline; crypto `84–97%`) |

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
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.5_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.5_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.5_OneClick.run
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
- **Verified `6.4.5` Scope Boundaries:** No cluster mesh, no inline QUIC offload or MITM TLS decryption, no upstream ISP-link DDoS absorption, and no immunity after full pre-existing root kernel compromise. `AS-S16` (eBPF/LKM) and `AS-S17` (`io_uring`) default to `DETECTED_ONLY` telemetry (hard syscall disabling stays opt-in via `kernel.io_uring_disabled`), `Feed Auto-Enforce` / `Emergency Lockdown` / `Witness` / `Chameleon` remain explicit opt-in controls, and the preview WordPress bridge remains alpha ([`SECURITY.md`](SECURITY.md)). GeDefense has been running on **multiple first-party VGT production servers since `v6.3.0` (`2026-11-26`, upgraded to `v6.4.5` on `2026-12-20`)** (not externally audited); host-specific checks (`lsm=...,bpf`, NIC XDP mode, allowlist sync) remain part of standard operator onboarding. Known follow-up for `6.4.6`: explicit `unattended-upgrades`/`dpkg` maintenance recognition under `ransom_sensor` and a CLI maintenance window for pinned `titan_exec`.

> 📘 **Complete Security Model & Known Limits:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · Developer & Research Resources

| Resource | Purpose | Link |
|---|---|---|
| **Architecture & Spec** | 7-tier diagram, Trust Domains & full 4,400-line spec | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware Spec** | `AP-0`–`AP-9` technical reference & API counters | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Security Model** | Trust invariants, cryptography & `6.4.3` boundaries | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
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
| **`v6.4.5`** *(Current)* | `2026-12-20` | *Vasili Edition · CE*, cumulative since `6.4.3` (includes internal `6.4.4`): Kinetic unban reset (`BUG-01`), L7 `403`→Kinetic strikes (`BUG-02`), Core IPC `flock`/CLI guard (`BUG-04`), Settings hint (`BUG-05`), block-batch dedupe (`OBS-01`), A/B updater & `#updates` UI fix, Go `1.27.5`, Anti-Spyware `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.4` *(Internal)* | `2026-12-18` | *Not published on GitHub — consolidated into `v6.4.5`.* A/B updater toolchain floor (`>=`), `updates/incoming` provisioning (`0700`), `updates-render.js` fix, Go `1.27.5`, `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) |
| **`v6.4.3`** *(Previous)* | `2026-12-15` | *Vasili Edition · CE*, L7 WAF calibration (`89.93%` GoTestWAF / `0%` FP), burst dedupe & fail-closed L7 gate, `gedefense-capture` isolation, TOCTOU/ransom-trust fixes, hybrid PQC enforcement | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.0` – `v6.4.2` | `2026-12-03..10` | *Vasili Edition · CE*, post-quantum (ML-DSA-87/SLH-DSA, hybrid), MAC/KDF hardening, Core-IPC `VGT4`, native A/B offline updater, kernel link-pin handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) |
| **`v6.3.2`** *(Previous)* | `2026-12-03` | *Vasili Edition · CE*, maintenance-rename exemption, AIDE canary exclusion, event-flood/RAM hygiene, honest operations states | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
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
| **CE — Community Edition** *(Vasili Edition)* | **Anyone (Private, Open-Source & Commercial under AGPL-3.0):** full open-source engine; commercial use is permitted under `AGPL-3.0-only` (requires source disclosure for modified versions / network SaaS) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — complete engine without feature crippling | **Free (`0 €`)** |
| **Business Edition** | **Companies & Commercial Infrastructure:** optional commercial license **without AGPL-3.0 copyleft / source-disclosure obligations**, plus custom extensions, integration & SLA support | Commercial License Agreement (VGT) | **Price on request** |
| **Mil Edition** | **Government Authorities, Public Sector & Critical Infrastructure:** high-assurance, air-gapped, and regulated environments with project-specific compliance | Dedicated Authority / Sovereign Contract | **Price on request** |

> 📬 **Business & Mil Inquiries / Contributor Licensing:** Contact **VisionGaiaTechnology (VGT)** via [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology) for tailored scope assessment and commercial/authority licensing. Because Business/Mil dual-licensing requires VGT to hold commercial re-licensing rights, external code contributions require signing a Contributor License Agreement (CLA) with rights transfer prior to merge.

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
