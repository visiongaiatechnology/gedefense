<div align="center">

<img width="320" alt="GeDefense Linux 7.0.0 — Community Edition (CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `7.0.0` (Public Beta) — *Community Edition (CE)*
### Local Sovereign Linux Security Fabric & Anti-Spyware Defense — Your Entenprise System 🦆

<sub><em>"Entenprise" is VGT's deliberate nod to our mascot, Sir Quacksec — the engineering underneath is dead serious.</em></sub>

[![Version](https://img.shields.io/badge/Version-7.0.0-d4b47c?style=for-the-badge)](CHANGELOG.md)
[![Edition](https://img.shields.io/badge/Edition-Community_Edition_(CE)-8b5cf6?style=for-the-badge)](#14--licensing--editions)
[![License](https://img.shields.io/badge/License-AGPL--3.0--only-2563eb?style=for-the-badge)](LICENSE)
[![HardRed 1.3](https://img.shields.io/badge/HardRed_1.3-95.09%2F100_PASS-10b981?style=for-the-badge)](benchmarks/vgt-hardred-7.0.0/)

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
**English** · [Deutsch](README.de.md) · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Official v7.0.0 Installers, Companion App & Evidence:**  
[**OneClick Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256) · [**A/B Update (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz.sha256) · [**Guardian App Alpha (`.apk`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256) · [**Source (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_Source.zip) · [**v7.0.0 Release**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v7.0.0) · [**Benchmarks (`7.0.0`)**](benchmarks/vgt-hardred-7.0.0/)

<br />

<img width="1280" alt="GeDefense V7.0.0 — Obsidian Champagne Overview (2K UI Preview, Demo Telemetry)" src="docs/assets/screenshots/01-overview-home.png" />

<table>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — 18-Module Status Matrix (2K UI Preview)" src="docs/assets/screenshots/02-overview-home-full.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Statistic World Threat Map (2K UI Preview)" src="docs/assets/screenshots/04-statistic-threat-map.png" /></td>
  </tr>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — First-Run Design Gallery (2K UI Preview)" src="docs/assets/screenshots/07-welcome-gallery.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Flagship Login Page (2K UI Preview)" src="docs/assets/screenshots/12-login-page.png" /></td>
  </tr>
</table>

<sub><em>UI Preview — captured at native 2560×1440 (2K QHD) from the isolated V7 UI sandbox using synthetic demo telemetry (no production secrets). Additional theme preview: <a href="docs/assets/screenshots/09-theme-amethyst-sovereign.png">Amethyst Sovereign (2K)</a>.</em></sub>

</div>

> [!IMPORTANT]
> **New Companion App — GeDefense Guardian (`0.1.0-alpha.1`, Android):**  
> V7.0.0 ships with a standalone **read-only, PQC-pinned Android companion app** in the Obsidian Champagne design — no cloud, no Google Play Services, no inbound phone port. Download the alpha APK directly from the bar above or jump to **[08 · GeDefense Guardian (Android Alpha)](#08--gedefense-guardian-android-alpha)** for pairing steps and the alpha security notice.

---

## 01 · Quick Navigation

| Section | Focus | Link |
|---|---|---|
| 02 · **Executive Overview** | Sovereign Linux Security Fabric & RedHard Pentester notice | [Overview](#02--executive-overview) |
| 03 · **What's New in V7.0.0** | Modular DAG, Glass Amethyst UI, Preconfig, PQC, Guardian & Desktop Tray | [What's New](#03--whats-new-in-v700) |
| 04 · **Core Capabilities** | XDP, L7 WAF, XDR, `AP-0`–`AP-9`, Evidence, Guardian & Tray | [Capabilities](#04--core-capabilities) |
| 05 · **Security Architecture** | Interactive Mermaid architecture, trust domains & isolation | [Architecture](#05--security-architecture) |
| 06 · **Benchmark Results** | HardRed `1.3` (`V7.0.0`: `95.09`, `n=1` + `6.4.3`: `92.00 ± 1.40`, `n=3`) & GoTestWAF | [Benchmarks](#06--benchmark-results-vgt-hardred-13--gotestwaf) |
| 07 · **Verification & Integrity** | SHA-256 vs. Hybrid PQC signatures, SBOM, tests & `VGT-100` status | [Verification](#07--verification-self-tests--release-integrity) |
| 08 · **Guardian App (Alpha)** | Android companion download, P2P pairing steps & security notice | [Guardian Alpha](#08--gedefense-guardian-android-alpha) |
| 09 · **Installation** | `OneClick.run`, Desktop Tray `7.0.0` & verification | [Installation](#09--installation) |
| 10 · **Configuration & Operation** | `Observe` → `Canary` → `Enforce`, Preconfig & Dead-Man's-Switch | [Configuration](#10--configuration--operation) |
| 11 · **Security Model & Limits** | Trust boundaries, prerequisites & honest V7.0.0 limits | [Security Model](#11--security-model--limitations) |
| 12 · **Developer & Ecosystem** | Documentation index & GeDefense cross-platform repos | [Resources](#12--developer--research-resources) |
| 13 · **Release History** | Version timeline (`v7.0.0` → `v6.0.0`) | [History](#13--release-history) |
| 14 · **Licensing & Editions** | **CE** (`AGPL-3.0-only`), **Business** & **Mil** | [Licensing](#14--licensing--editions) |
| 15 · **Third-Party Attribution** | Embedded libraries & dataset licenses | [Attribution](#15--third-party-attribution) |

---

## 02 · Executive Overview

**GeDefense Linux `7.0.0` (*Community Edition · CE*)** is a **local-first, sovereign Linux Security Fabric** combining kernel-near Rust eBPF/XDP filtering, native Go Layer-7 WAF inspection, host behavioral XDR, 10-layer anti-spyware & anti-rootkit defense (`AP-0`–`AP-9` incl. `S20`/`S21`), reversible compare-and-set sysctl hardening, Post-Quantum Cryptography across transport and release integrity, a P2P read-only mobile companion sender (**GeDefense Guardian**), and a signed Qt6 **Desktop Tray** — with **zero cloud control plane**.

> [!IMPORTANT]
> **Public Beta (`v7.0.0`) · Not Externally Audited · First-Party Live Operation (since `2026-11-26`):**  
> GeDefense Linux `7.0.0` is an active **Public Beta** release and has **NOT undergone an independent third-party security audit**. Since `v6.3.0` (`2026-11-26`), GeDefense has run continuously on **first-party VGT production servers** (upgraded to **`v7.0.0` on `2026-12-25`** under live traffic: eBPF/XDP, BPF-LSM `titan_exec=untrusted`, L7 WAF, hybrid PQC A/B verification, FIM, and live Guardian P2P pairing). Installations start safely in `observe` and require host qualification (`lsm=...,bpf`, NIC XDP support, management allowlist sync) plus reviewing [`SECURITY.md`](SECURITY.md) before promoting to `enforce`.

> [!WARNING]
> **Tested Across Multiple Environments & Source Code with [VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester):**  
> Before cutting V7.0.0, GeDefense `6.4.x` / `6.4.5` and V7 source code were repeatedly exercised against **[VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester)** (our authorized defensive assessment platform) and the **[VGT RedHard Benchmark Suite](https://github.com/visiongaiatechnology/redhard)**. RedHard Pentester combines source-reviewed infrastructure subsystems from **[FailSafe ARTEX](https://github.com/failsafe-security/artex)** (`v0.3.32-failsafe.3`, derived from `RuoJi6/ARTEX`) with a re-architected, `shell=False`-hardened tool catalog inspired by **[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)** (`v6.0.0`). Note: both are internal VGT test tools, not an independent external audit.
>
> **Key Pre-V7 / `6.4.5` Findings Verified & Fixed in V7.0.0:**
>
> | ID | Area | Issue Found | Fix Shipped in V7.0.0 |
> |---|---|---|---|
> | `GF-004` | Kinetic / Availability | Self-ban risk on host/WP-Cron self-calls | Hard Self-IP guard (`self_ip_guard.go`), WP-Cron self-call exemption & startup self-heal |
> | `GF-006` | CI Supply Chain | Unpinned / broad CI action hygiene | Pinned GitHub Actions, `persist-credentials: false`, explicit Rustup verification |
> | `GF-007` | Airlock Parser | False positives on benign HTML attributes (`online=true`) | Context-aware HTML tag state machine (`airlock_html_event.go`) |
> | `GF-009` | Binary Hardening | Missing enforced binary hardening gate | PIE + Full RELRO + stripped ELF + mandatory `checksec-gate.sh` |
> | `BUG-01` | Kinetic Unban | Immediately re-banned IPs after manual unban | Clears sliding-window buckets, L7 windows & backoff reputation on `DELETE /api/v1/blocks/{id}` |
> | `BUG-02` | L7 → Kinetic | HTTP `403` WAF blocks not correlated as Kinetic strikes | `IngestL7HTTPBlock` feeds `l7_strikes_total` (excluding `429`), escalating repeat offenders |
> | `BUG-04` | Core IPC / CLI | Accidental CLI run could unlink live `core.sock` | Strict CLI flag validation + exclusive non-blocking `flock(2)` on `<socket>.lock` |
> | `BUG-05` / `OBS-01` | API / Batching | Ambiguous settings error & redundant persists | Clear module-route hint + `ErrAlreadyEnforced` dedupe for active max-TTL blocks |
> | `FIND-001`–`006` | V7 Security Audit | 5 `LOW` + 1 `INFO` hardening gaps (watermark regex, IPv6 zone/metadata IPs, Witness IMDS IPs, Preconfig JSON strictness, duplicate Guardian stream, pre-auth pubkey decode) | All 6 patched with `-race` regression tests (`VGT-AUDIT-20261225-GDV7`: `FAIL=0`, `0` open findings) |

---

## 03 · What's New in `V7.0.0`

V7.0.0 is the largest architectural, cryptographic, UI, and companion-ecosystem upgrade in GeDefense's history — built on top of the `6.4.5` engine without dropping protection parity:

### 1. Modular 40-Package Go Architecture & Rust Submodules
- **Clean Layered DAG (`TestArchitectureBoundaries`, 0 violations, 0 allowlist):** `control/` refactored from a flat monolith into strict layers `L1 → 2a → 2b → 2c → L3 (23 packages incl. guardian & preconfig) → L4 (internal/httpapi)`.
- **Root SCC cut by `−51.0%`:** Largest strongly connected component dropped from **`192` → `94`** files, making every security boundary auditable in isolation.
- **Rust Submodules & Clean Docs:** `gedefense-ebpf/src/{styx_egress,titan_exec,xdr_kernel}/`, `gedefense-cell-helper/src/sandbox/`, `gedefense-core/src/sysctl_broker/`, 8 clean root Markdown files, and automated link checking (`scripts/check-doc-links.py`: `153` MD files, `530` links, `0` broken).

### 2. Obsidian Champagne / Glass Amethyst UI (Dark-Only)
- **3 New Dark Editions + Legacy Fallback:** **Obsidian Champagne** (default), **Amethyst Sovereign**, and **Amethyst Velvet** — plus **Classic 6.4.5** preserved as a full fallback. Gold `V7` badge & `Community Edition` label.
- **Completely Rebuilt Navigation & Overview:** Accordion sidebar with static footer, new visual **`#home` Overview** (protection ring, 6-stage Defense Chain, 18-module matrix), dedicated **`Statistic`** sub-page (world threat map, attack pulse, live streams), one-time **First-Run Design Gallery**, live **Design Studio** (custom colors + local-only logo watermark, strictly validated via base64 image regex), and redesigned `/login` stage with **Sir Quacksec**.
- **Strict CSP & 4-Language Parity:** Zero `innerHTML`/`eval`/runtime CDNs (`require-trusted-types-for 'script'`), complete `DE` / `EN` / `RU` / `zh-CN` localization.

### 3. Guided Preconfiguration Wizard & Zero-MCP `AGENTS.md` Prompts
- **6 Tailored Profiles (Desktop & Server):** *Sovereign*, *Gamer*, *Office/Gov* (Desktop) + *Sovereign Server*, *Office/Gov Server*, *Hardened Bastion* (Server, with explicit lockout warnings).
- **Safe Activation Modes:** **`staged_observe`** (`observe → canary → enforce`, pausing on Emergency Stop or offline Core) and **`direct_enforce`** with an atomically persisted **2–5 minute Dead-Man's-Switch auto-rollback** (survives restarts).
- **Zero-MCP `AGENTS.md` Export:** Generates tailored local sudo/root agent prompts matching the chosen profile and OS — intentionally **without** adding an MCP server or remote AI API attack surface.

### 4. Post-Quantum Cryptography End-to-End
- **Hybrid PQC Release & Data Integrity:** `ML-DSA-87` (FIPS 204) + `SLH-DSA-SHAKE-256s` (FIPS 205) dual signatures on release manifests, indexes, TUF roots/feeds, and GeoIP sidecars; `KMAC256` storage KDF; `HMAC-SHA-512` `VGT4` Core IPC.
- **PQC TLS 1.3 Transport:** Management gateway (`:9843`) enforces TLS 1.3 with **`X25519MLKEM768`** auto-negotiation (up to max browser support); **Guardian P2P (`:9846`)** strictly requires PQC-only `MLKEM1024`, `SecP384r1MLKEM1024`, or `X25519MLKEM768` (classical-only clients rejected).
- **Roadmap honesty:** Witness receipts and boot-baseline verification remain on the documented PQC migration track ([`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md)).

### 5. New Companion Ecosystem: Guardian App (Alpha) & Desktop Tray `7.0.0`
- **GeDefense Guardian P2P Sender (built into V7, default-off):** Pure-Go ISO/IEC 18004 QR generator, `POST`-only hardened `.vgtg.json` download (CSRF + anti-replay `X-VGT-Request-ID` + `no-store`/`nosniff`/`DENY`), single-use 120 s token, `2/s/IP` handshake rate limit, `<= 1` active stream per paired device ID.
- **GeDefense Guardian Android App (`0.1.0-alpha.1`):** Zero-AndroidX Kotlin companion app with pure-Go `1.27.5` `libvgt_guardian_client.so`, offline vendored ZXing QR scanner, `AndroidKeyStore` AES-256-GCM vault, edge-to-edge cutout support, and custom silent notification cards.
- **Desktop Tray `7.0.0`:** Qt6 read-only desktop status monitor packaged as a signed `GeDefense-7.0.0-Desktop-OneClick.run`.

### 6. Security, Test-Mode & Anti-Spyware Continuity
- **Test-Mode `block_without_ban`:** TTL- and CIDR-bounded ban suppression under `/api/v1/test-mode` so labs can verify L7/XDR blocking and evidence without locking out test runners.
- **Panel & Maintenance Awareness:** Verified root-only panel maintenance helper recognition prevents accidental `RANSOM_RENAME_STORM` freezes on legitimate control-panel file operations.
- **Anti-Spyware `S20` / `S21` & A/B Updater:** Low-and-slow credential/honey-file read tainting (`LOW_SLOW_TAINT` LRU), read-only `O_NOFOLLOW` syslog saturation/skew guard, and minimum-version (`>=`) A/B toolchain verification (`go1.27.5`).

---

## 04 · Core Capabilities

| Layer | Capabilities | Details |
|---|---|---|
| **Network Defense (eBPF/XDP)** | Line-rate XDP drops before `sk_buff` (250k LPM entries, IPv4/IPv6), Kinetic flood/portscan auto-contain, operator allowlist priority, `VERIFY_EMPTY` emergency clearing | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Native L7 WAF & Modules A–E** | Zero-dep Go L7 HTTP/raw-body inspection (`89.93%` GoTestWAF TP / `0%` FP), Web Exposure ELF scanner, Worker crash-storm guard, isolated TLS/ALPN `capture-helper`, LPE socket LSM blocker, inline edge proxy | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host XDR & Anti-Spyware** | 10 coordinated planes (`AP-0`–`AP-9`), `CrossView` 8-domain verifier, `io_uring` hooks, `StyX` cgroup egress/PCR, 5-signal DNS, `S20`/`S21`, `pidfd` containment | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware & Malware Vault** | Entropy & rename-storm containment, `FAN_OPEN_EXEC_PERM` + `FAN_CLOSE_WRITE` depth-8 archive scanner, `MALWARE_DENIED_INODES`, AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Evidence & Hardening** | Monotone sequence ledger, AES-GCM FIM + `ChronosScanner`, compare-and-set sysctl profiles with rollback, out-of-band Witness, 6 Preconfig profiles + Dead-Man's-Switch | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **Guardian P2P & Desktop Tray** | Default-off read-only PQC status sender (`:9846`), Android Alpha app (`0.1.0-alpha.1`), signed Qt6 Desktop Tray (`7.0.0`) | [§08 Guardian](#08--gedefense-guardian-android-alpha) · [`desktop/tray/README.md`](desktop/tray/README.md) |

---

## 05 · Security Architecture

Interactive Markdown architecture diagram *(rendered natively by GitHub — click, zoom, and pan)*:

```mermaid
flowchart TB
  subgraph EXT["Domain 0 · External / Operator Clients"]
    OP["Admin Browser (TLS 1.3 · X25519MLKEM768)"]
    APP["Guardian Android Alpha / PC Client (Read-Only · PQC Pin)"]
    NET["Untrusted Internet / LAN Traffic"]
    TRAY["Desktop Tray 7.0.0 (Qt6 · Read-Only)"]
  end

  subgraph GW["Domain 1 · Public Gateway (UID gedefense-access)"]
    ACC["gedefense-access (:9843) · Argon2id · CSRF · Nonce CSP · Header Scrub"]
  end

  subgraph CTRL["Domain 2 · Loopback Control Plane (UID gedefense · 0 Linux Caps)"]
    API["gedefense-control (:9844) · internal/httpapi · 175 Auth Routes"]
    L7["L7 WAF (AlertOnly Barrier) · XDR/SBC · Preconfig · FIM · TUF"]
    GRD["Guardian P2P Sender (:9846 · Default-Off · ML-KEM + ML-DSA-87)"]
    CAP["capture-helper (UID gedefense-capture · No Secret Access)"]
    CELL["cell-helper (Ephemeral Parser Isolation)"]
  end

  subgraph CORE["Domain 3 · Privileged Core (UID 0 · Static-PIE musl)"]
    RUST["gedefense-core · flock IPC VGT4 (HMAC-SHA-512) · pidfd Broker · AES-256-GCM Vault"]
  end

  subgraph KERN["Domain 4 · Linux Kernel Data Plane (Rust no_std eBPF)"]
    XDP["eBPF / XDP Ingress (250k LPM · Allowlist First · Lockdown)"]
    LSM["BPF-LSM · Titan Exec Gate · CredentialGuard · StyX Cgroup Egress"]
  end

  OP -->|"HTTPS TLS 1.3"| ACC
  ACC -->|"HMAC Attested Loopback"| API
  TRAY -.->|"Local Read-Only Socket"| API
  GRD -->|"One-Way Read-Only Stream (vgt-guardian-msg-v1)"| APP
  API --- L7
  API --- GRD
  CAP -->|"Read-Only Telemetry"| API
  CELL -->|"Bounded Parse Result"| API
  API <-->|"VGT4 Authenticated IPC"| RUST
  RUST <-->|"Pinned Maps & RingBufs"| XDP
  RUST <-->|"Pinned LSM Links (0x47f)"| LSM
  NET --> XDP
  XDP -->|"Filtered Traffic"| L7
```

### Core Structural Invariants
- **Strict Privilege Separation (`4` Trust Domains, `0` Cap Control Plane):** Unprivileged gateway (`:9843`) → capability-free control plane (`:9844`, `UID gedefense`) + isolated helpers (`capture-helper` without secret access, ephemeral `cell-helper`) → static-PIE musl core (`UID 0`) → Rust `no_std` eBPF/XDP + BPF-LSM.
- **Web-Evidence Isolation Barrier:** HTTP/L7 rules strictly carry `AlertOnly: true` (`ResponseScore: 0`) — a web match cannot unilaterally trigger host `SIGKILL`/`XDR_KILL_TREE` without independent kernel/host behavioral proof.
- **Asymmetric Companion Boundary:** Guardian streams are strictly **Server/PC → Phone/PC** (read-only); **any** byte sent by an authenticated client after handshake immediately closes the connection (zero command surface).

> 📘 **Architecture Guides:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## 06 · Benchmark Results (`VGT HardRed 1.3` & `GoTestWAF`)

> [!NOTE]
> **Sample Size & Version Transparency (`n=1` vs. `n=3`):**
> - **GeDefense Linux `V7.0.0` (`95.09 / 100 · PASS`, `n=1`):** Executed on **`2026-12-25`** (`--skip-restore`, commit `19a2388`, seed `8809762556010501335`) against the lab VM (`Ubuntu 24.04`, 4 vCPU, 4 GiB RAM). The static HardRed preset label in `targets.json` still read `GeDefense Linux 6.4.1 (EDR/Hardened Max)` (`03l-gedefense-6.4.1-max`); the actual measured binary was **`V7.0.0`**. Because `V7.0.0` is currently a **single run (`n=1`)**, do not treat single-run throughput deltas (`284.4 RPS` under host load `33.3%` / VM load `3.83`) as statistically decisive against `n=3` baselines!
> - **Comparative `n=3` Baselines (`6.4.3` & 6 Competitors):** All updated stacks ran **3 independent times (`μ ± σ`)**; unchanged `2026-12-06` baselines (**`SafeLine CE 9.4.7`** and **`Baseline Ubuntu 24.04`**) are `n=1`.
> - **Calibration, Roles & BYOW:** **[VGT HardRed](https://github.com/visiongaiatechnology/redhard)** combines open-source suites (**Wallarm GoTestWAF**, **OWASP CRS `go-ftw`**, **CNCF Falco `event-generator`**, **Atomic Red Team**, **Lynis**, **ClamAV**, **Sysbench**, **FIO**) with deterministic kernel/ransomware probes. Competitors ran out-of-the-box defaults (`modsecurity-crs 3.3.5-2` PL1 without manual tuning). GeDefense's L7 detectors were calibrated against the GoTestWAF corpus (no separate unseen hold-out WAF corpus in this run). **Wazuh** (HIDS/SIEM) and **CrowdSec** (log/IP bouncer) are not inline L7 WAFs (`0/675` in GoTestWAF reflects tool scope, not broken software). You are explicitly invited to reproduce with **BYOW** (*Bring Your Own Weights*).

### A. Overall HardRed Ranking (`V7.0.0` `n=1` + `6.4.3` & Competitors `n=3`)

| Rank | System | Exact Version / Stack | Runs | Scope | In-Scope Eff. | Overall | A1 Efficacy | A2 FP-Res. | A3 Latency | A4 Overhead | HTTP RPS | p95 (ms) | Sec RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **★** | **GeDefense Linux** *(latest)* | **`7.0.0`** (`19a2388`, label `6.4.1-max`) | **1** | 100.0% | **93.75** | **95.09** *(n=1)* | 93.75 | 100.00 | 89.49 | 100.00 | 284.4\* | 42.53\* | **71.0** | **`PASS`** |
| **1** | **GeDefense Linux** *(`6.4.3` ref.)* | `6.4.3` (`1215b30`, Hybrid-PQC) | 3 | 100.0% | 92.46 | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | **70.9** | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06)* | `SafeLine CE 9.4.7` | 1 | 45.5% | 56.79 | **50.41** *(n=1)* | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 81.8% | 22.83 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine CE 9.4.7` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 37.58 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5)` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 31.64 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` | 1 | 100.0% | 17.20 | **46.01** *(n=1)* | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `CrowdSec v1.8.3` + `Firewall-Bouncer 0.0.38` + `Nginx-Bouncer 1.2.2` | 3 | 36.4% | 22.06 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | `PASS` |

<sub><em>* Single-run (`n=1`) HTTP throughput under elevated VM load (`load_1m = 3.83`, host CPU `33.3%`, 3 sub-runs: `284.4` / `333.0` / `260.8 RPS`). **In-Scope Eff.** formula: $\sum_{d \in \text{IN\_SCOPE}} w_d \cdot \text{Score}_d / \sum_{d \in \text{IN\_SCOPE}} w_d$ (`waf=0.20, netids=0.15, endpoint=0.28, antispyware=0.20, malware=0.07, compliance=0.10`).</em></sub>

### B. V7.0.0 Domain Breakdown (`n=1`, `2026-12-25`) vs. `6.4.3` (`n=3`)

| Domain | `V7.0.0` (`n=1`) | Det / Prev TPR | FPR | Median TTFA | `6.4.3` (`n=3`) | Runner-Up (Non-GeDefense) |
|---|---:|---:|---:|---:|---:|---:|
| **`hardred-waf`** | **99.52** | 100.0% / 100.0% | 0.0% | 55.5 ms | 99.52 | `87.56` (`OSS + SafeLine CE 9.4.7`) |
| **`hardred-netids`** | **82.08** | 100.0% / 75.0% | 0.0% | 365.5 ms | 75.83 | `39.17` (`OSS + SafeLine CE 9.4.7`) |
| **`hardred-endpoint`** | **96.89** | 100.0% / 100.0% | 0.0% | 250.0 ms *(Dmg `11.4%`)* | 95.32 | `16.96` (`SafeLine CE` / `Baseline`) |
| **`hardred-antispyware` (`S16`–`S21`)** | **95.56** | **9/9** / **9/9** | **0.0%** | 250.0 ms | 96.00 | `7.50` (all other stacks) |
| **`hardred-malware`** | **95.56** | 100.0% / 100.0% | 0.0% | 80.2 ms | 95.56 | `32.50` (`OSS-Stack` / `SafeLine CE`) |
| **`hardred-compliance`** | **86.00** *(Lynis `71`)* | — | — | — | 86.00 | `78.00` (`Baseline Ubuntu 24.04`) |

### C. Dedicated GoTestWAF (`403`-Only, TP/TN Separated, Zero `429` Artifacts)

| System | Version / WAF Engine | Runs | TP Blocked (`403`) | TP Rate | TN False Positives (`403`) | FP Rate | `429` |
|---|---|---:|---:|---:|---:|---:|---:|
| **GeDefense Linux** | **`7.0.0`** (`19a2388`, native Go L7 WAF) | **1** | **607 / 675** | **89.93%** | **0 / 141** | **0.00%** | 0 |
| **GeDefense Linux** | `6.4.3` (`1215b30`) | 3 | 607 / 675 | 89.93% | 0 / 141 | 0.00% | 0 |
| **OSS + SafeLine** | `SafeLine CE 9.4.7` + OSS-Stack | 3 | 359 / 675 | 53.19% | 0 / 141 | 0.00% | 0 |
| **OSS-Stack** | `ModSecurity 3.0.12` (`OWASP CRS 3.3.5`) | 3 | 231 / 675 | 34.22% | 33 / 141 | 23.40% | 0 |
| **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 0 / 675 | 0.00% | 0 / 141 | 0.00% | 0 |
| **CrowdSec** | `CrowdSec v1.8.3` + Bouncers | 3 | 0 / 675 | 0.00% | 0 / 141 | 0.00% | 0 |

📁 **Bundles:** [`benchmarks/vgt-hardred-7.0.0/`](benchmarks/vgt-hardred-7.0.0/) (`FINAL_BENCHMARK_REPORT_7.0.0.md`, `VGT_HardRed_Comparison.csv`, `summary.json`) · [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/)

---

## 07 · Verification, Self-Tests & Release Integrity

We strictly separate what each supply-chain control proves:
- **`SHA256SUMS` / `.sha256`:** prove **integrity** against a published hash — not origin by themselves.
- **Hybrid `ML-DSA-87` + `SLH-DSA-SHAKE-256s` Signatures** (manifest & release index, pinned against `pqc-root-keys.json` inside `OneClick.run`): prove **authenticity / origin** (both signatures must verify fail-closed).
- **`build-provenance.json` + `sbom.spdx.json`:** bind deterministic `SOURCE_DATE_EPOCH` builds, locked toolchains (`go1.27.5`, `rust 1.97.1`), and dependencies to the release archive.

**Executed V7.0.0 Verification Gates (`fb223f0` + clean release prep):**
- **Go `-race` & Contract Suites:** `internal/{guardian,settings,witness}` PASS, targeted `control` suite (`TestGuardian|TestV7|TestAPIContractGolden|TestArchitectureBoundaries|TestWebAsset|TestPreconfig|TestWitness`) PASS, `node --check` JS syntax PASS.
- **Static Security & Link Audits:** `scripts/security-audit.sh` (`SECURITY AUDIT PASS`), `scripts/verify-dist-consistency.sh` (`DIST CONSISTENCY PASS`, 7 artifacts @ `7.0.0`, `VGT4`), `scripts/check-doc-links.py` (`0` broken links, `root_md=8`).
- **Focused `VGT-100` Security Audit (`VGT-AUDIT-20261225-GDV7`):** `34/91` applicable controls `PASS`, `9` `NOT_APPLICABLE`, **`FAIL=0`**, **`0` open findings/chains** (`FIND-001`–`FIND-006` remediated & verified); `57` controls outside that focused run remain honestly `NOT_TESTED` (e.g., deep Rust/eBPF fuzzing, external CVE feed checks, full browser DAST).

```bash
make test           # Go unit/integration tests + go vet + JS syntax + 10-stage static audit
make test-race      # Go race-detector suite (control + gateway)
make fuzz-smoke     # Security fuzz targets across IPC, L7, TUF, Witness, AP-0..AP-9
make rust           # Native Rust tests + static-PIE musl + eBPF release builds
```

---

## 08 · GeDefense Guardian (Android Alpha)

**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`** is a standalone, zero-cloud, **strictly read-only** Android companion app (`minSdk 29`, `targetSdk 36`, Obsidian Champagne design) for monitoring one or more GeDefense V7 nodes straight from your phone.

- **Download:** [**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [**`.sha256`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256)
- **Topology:** Strictly asymmetric — **Server/PC → Phone/PC** only. The phone never opens a listening port and never relays to other devices.
- **Zero-Bloat PQC Stack:** Pure Kotlin/Android Views (`android.useAndroidX=false`, zero Play Services / Firebase / telemetry) + pure-Go `1.27.5` `libvgt_guardian_client.so` (TLS 1.3 `MLKEM1024`/`SecP384r1MLKEM1024`/`X25519MLKEM768`, exact SHA-256 cert & `ML-DSA-87` server-key pins) + `AndroidKeyStore` AES-256-GCM vault + offline vendored ZXing (Apache-2.0).

### How Pairing Works (5 Steps)
1. **Enable in GeDefense V7:** Open the dashboard → **`Guardian-App`** (under *Operations & Investigation*), enable the P2P listener (default-off), enter your reachable endpoint (`your-host.example.com:9846` or VPN/LAN IP), and save.
2. **Allow the Port (if remote):** Permit TCP **`9846`** in your firewall (`sudo ufw allow 9846/tcp`) or reach the node via VPN/LAN (recommended for home PCs behind NAT).
3. **Start a One-Time Pairing Window:** Click **`Start new pairing`** — V7 generates a single-use **120-second** CSPRNG token and displays a locally rendered QR code (or offers a hardened `POST`-only `.vgtg.json` pairing file download for PCs).
4. **Scan or Import in Guardian:** Open the Android app → **`+ Pair`** → scan the QR code (or import `.vgtg.json`). Your phone generates its own `ML-DSA-87` key pair locally and registers **only** its public key hash on the server.
5. **Receive Live Status & Alerts:** Guardian connects directly over pinned PQC TLS 1.3 with silent status notifications (no Google FCM). Revoke any paired device in one click in the dashboard at any time.

> [!CAUTION]
> **Alpha Security Notice (`0.1.0-alpha.1`):**  
> This APK is an **early alpha test build** (debug-signed until a dedicated VGT Android release keystore is finalized) and has **not** undergone an independent external audit. Treat every generated QR code, `vgtg1:` string, and `.vgtg.json` file as a **temporary secret** until paired or expired (120 s TTL, single use, max 3 failed attempts). Do not share pairing QR codes in screenshots. Guardian is strictly **read-only** — it cannot change firewall rules, disable defenses, or execute commands on your server.

---

## 09 · Installation

**Requirements:** Linux `x86_64`, `systemd`, `apt`/`dnf`/`pacman`/`zypper`, `libargon2.so.1`, kernel with eBPF/XDP (`lsm=...,bpf` recommended for full BPF-LSM enforcement).

```bash
# 1) Full GeDefense Linux V7.0.0 Stack
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_7.0.0_OneClick.run
sudo ./VGT_GeDefense_V6_7.0.0_OneClick.run

# 2) Optional: Signed Qt6 Desktop Tray 7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256
sha256sum --check GeDefense-7.0.0-Desktop-OneClick.run.sha256
chmod 0755 GeDefense-7.0.0-Desktop-OneClick.run
./GeDefense-7.0.0-Desktop-OneClick.run
```

> 📘 **Full Setup, Upgrade Notes (`6.4.x → 7.0.0`), Paths & Rollback:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 10 · Configuration & Operation

GeDefense boots safely into **`observe`** and offers the **V7 Preconfiguration Wizard** (6 profiles across Desktop & Server, **`staged_observe`** or **`direct_enforce`** with a **2–5 min Dead-Man's-Switch auto-rollback**, plus Zero-MCP `AGENTS.md` prompt exports):

| Phase | Network State | Host / Process Action | Promotion Gate |
|---|---|---|---|
| **Observe** | XDP attached, empty blocklist (`VERIFY_EMPTY`) | Telemetry recording only | Authenticated Core IPC + signed Observe policy |
| **Canary** | Network observe | Evidence-checked `SIGSTOP` (`AlertOnly` web) | Verified policy + soak + healthy XDR |
| **Enforce** | Signed XDP LPM block rules | Broker-verified `pidfd` `SIGKILL` / Vault | Synchronized non-empty `ManagementAllowlist` |
| **Degraded** | Fail-safe / unconfirmed | Active blocking suspended | Visible operator intervention / recovery |

> 📘 **Full Configuration, Emergency Stop & Rollback:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 11 · Security Model & Limitations

- **Privilege & Key Custody:** Release signing keys remain offline outside the repository (`docs/security/RELEASE-KEYS.md`); runtime keys live `0600` under `/etc/vgt/gedefense` and `/var/lib/vgt/gedefense`.
- **Kernel `bpf` LSM Dependency:** Active BPF-LSM enforcement (`Titan Exec Gate`, `CredentialGuard`, `BPF_GUARD`) requires `bpf` in `/sys/kernel/security/lsm`; otherwise GeDefense honestly reports `inactive`.
- **Honest V7.0.0 Scope Boundaries:** No cluster mesh, no inline QUIC offload or MITM TLS decryption, no upstream ISP-link DDoS absorption, and no immunity after full pre-existing root kernel compromise. `AS-S16`/`AS-S17` stay alert/telemetry by default unless opted into hard syscall disablement; `Witness`, `Parser Cells`, `Emergency Lockdown`, `Chameleon`, and `Guardian` stay **default-off** until explicitly enabled. The WordPress bridge remains an alpha preview ([`SECURITY.md`](SECURITY.md)).
- **Migration Note (`6.4.x → 7.0.0`):** Hosts carrying dynamic web roots in an older FIM baseline may show `QUARANTINED` after upgrade until one empty `POST /api/v1/fim/baseline` + scan is run; system-root hosts rebaseline automatically.

> 📘 **Complete Security Model & Disclosure:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 12 · Developer & Research Resources

| Resource | Purpose | Link |
|---|---|---|
| **Architecture & Spec** | Layered DAG, Trust Domains & full spec | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware Spec** | `AP-0`–`AP-9` technical reference & `S16`–`S21` | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Guardian Spec & Tray** | P2P protocol schema & Qt6 Desktop Tray | [`docs/architecture/GUARDIAN-SPEC.md`](docs/architecture/GUARDIAN-SPEC.md) · [`desktop/tray/README.md`](desktop/tray/README.md) |
| **Cryptography & PQC** | Hybrid signatures, TLS groups & migration roadmap | [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) |
| **Operations & API** | RBAC tiers, `/api/v1/*`, troubleshooting | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **RedHard Ecosystem** | Authorized Pentester & Benchmark Harness | [`redhardpentester`](https://github.com/visiongaiatechnology/redhardpentester) · [`redhard`](https://github.com/visiongaiatechnology/redhard) |

### The GeDefense Sovereign Fabric Across Platforms

| Platform | Focus | Repository |
|---|---|---|
| **GeDefense Linux** *(this repo)* | Kernel eBPF/XDP, L7 WAF, Host XDR, `AP-0`–`AP-9`, Guardian Sender & Tray | [`visiongaiatechnology/gedefense`](https://github.com/visiongaiatechnology/gedefense) |
| **GeDefense Windows** | Local sovereign Defender/ASR/WFP/App Control, MHX EDR & Evidence | [`visiongaiatechnology/gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) |
| **GeDefense Android** | Local VPN enforcement, XDR/EDR correlation & encrypted evidence | [`visiongaiatechnology/gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) |
| **GeDefense Android TV** | TV/Google TV loopback VPN, traffic map & Kinetic-Lite containment | [`visiongaiatechnology/gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) |
| **GeDefense WordPress** | AGPL-3.0 WP security suite (ZEUS WAF, AEGIS, TRINITY XDR, HADES) | [`visiongaiatechnology/gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp) |

---

## 13 · Release History

| Release | Date | Milestone Summary | Details |
|---|---|---|---|
| **`v7.0.0`** *(Current)* | `2026-12-25` | *Community Edition · CE*: 40-package Go DAG (SCC `192→94`), Obsidian Champagne / Glass Amethyst UI, Preconfig 6-profile Wizard + Dead-Man's-Switch, PQC TLS/signatures, **Guardian P2P + Android Alpha (`0.1.0-alpha.1`)**, **Desktop Tray `7.0.0`**, RedHard `1.3` (`95.09`, `n=1`), `GF-004/006/007/009`, `BUG-01..05`, `FIND-001..006` | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.5` *(Previous)* | `2026-12-20` | Cumulative since `6.4.3`: Kinetic unban reset, L7→Kinetic strikes, Core IPC `flock`/CLI guard, A/B updater fix, Go `1.27.5`, `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.3` | `2026-12-15` | L7 WAF calibration (`89.93%` GoTestWAF / `0%` FP), `gedefense-capture` isolation, hybrid PQC | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.0` – `v6.4.2` | `2026-12-03..10` | Hybrid PQC (`ML-DSA-87` + `SLH-DSA`), `VGT4` Core IPC, native A/B offline updater | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.3.0` – `v6.3.2` | `2026-11-26..12-03` | `AP-0`–`AP-9` Anti-Spyware, Arch/rolling support, HardRed `1.3` (`90.09 · PASS`) | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.0.0` – `v6.2.1` | `2026-11-15..23` | 5-Point Sovereign Architecture, Modules A–E, Titan Exec Gate, RansomSensor & Vault | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 14 · Licensing & Editions

| Edition | Target Audience & Scope | License / Terms | Pricing |
|---|---|---|---|
| **CE — Community Edition** | **Anyone (Private, Open-Source & Commercial under AGPL-3.0):** full open-source engine; commercial use is permitted under `AGPL-3.0-only` (requires source disclosure for modified versions / network SaaS) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — complete engine without feature crippling | **Free (`0 €`)** |
| **Business Edition** | **Companies & Commercial Infrastructure:** optional commercial license **without AGPL-3.0 copyleft / source-disclosure obligations**, plus custom extensions & SLA | Commercial License Agreement (VGT) | **Price on request** |
| **Mil Edition** | **Government Authorities, Public Sector & Critical Infrastructure:** high-assurance, air-gapped & regulated environments | Dedicated Authority / Sovereign Contract | **Price on request** |

> 📬 **Business / Mil Inquiries & Contributions:** Contact **VisionGaiaTechnology (VGT)** via [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology). Because dual-licensing requires VGT to hold commercial re-licensing rights, external contributions require a signed Contributor License Agreement (available on request prior to merge; not shipped as a template file in this repository).

---

## 15 · Third-Party Attribution

GeDefense Linux CE is licensed under **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)). Bundled third-party components carry their own licenses ([`docs/compliance/THIRD-PARTY-LICENSES.md`](docs/compliance/THIRD-PARTY-LICENSES.md)):

| Component / Dataset | Source | License |
|---|---|---|
| **jsVectorMap 1.7.0** (vendored dashboard SVG map) | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN** (offline `geoip.csv`) | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0** |
| **DB-IP Lite** (city GeoIP via updater) | [db-ip.com](https://db-ip.com/) | **CC BY 4.0** (attribution required) |
| **Origin-ASN data** (updater source) | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6** (Desktop Tray dynamic link) | [qt.io](https://www.qt.io/) | **LGPL-3.0** / commercial Qt terms |
| **ZXing** (offline QR scanner in separate Guardian Android APK) | [zxing/zxing](https://github.com/zxing/zxing) | **Apache-2.0** |

*No runtime CDN or external cloud telemetry lookup is performed.*
