<div align="center">

<img width="320" alt="GeDefense Linux 7.0.0 — Community Edition (CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `7.0.0` (Public Beta) — *Community Edition (CE)*
### Lokale, souveräne Linux-Sicherheits-Fabric & Anti-Spyware-Abwehr — Your Entenprise System 🦆

<sub><em>„Entenprise“ ist VGTs bewusstes Augenzwinkern zu unserem Maskottchen Sir Quacksec — die Technik dahinter ist todernst.</em></sub>

[![Version](https://img.shields.io/badge/Version-7.0.0-d4b47c?style=for-the-badge)](CHANGELOG.md)
[![Edition](https://img.shields.io/badge/Edition-Community_Edition_(CE)-8b5cf6?style=for-the-badge)](#14--lizenz--editionen)
[![License](https://img.shields.io/badge/Lizenz-AGPL--3.0--only-2563eb?style=for-the-badge)](LICENSE)
[![HardRed 1.3](https://img.shields.io/badge/HardRed_1.3-95.09%2F100_PASS-10b981?style=for-the-badge)](benchmarks/vgt-hardred-7.0.0/)

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · **Deutsch** · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Offizielle v7.0.0 Installer, Begleit-App & Nachweise:**  
[**OneClick Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256) · [**Desktop Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256) · [**A/B Update (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_AB-Update.tar.gz.sha256) · [**Guardian App Alpha (`.apk`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256) · [**Source (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_Source.zip) · [**v7.0.0 Release**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v7.0.0) · [**Benchmarks (`7.0.0`)**](benchmarks/vgt-hardred-7.0.0/)

<br />

<img width="1280" alt="GeDefense V7.0.0 — Obsidian Champagne Übersicht (2K UI-Vorschau, Demo-Telemetrie)" src="docs/assets/screenshots/01-overview-home.png" />

<table>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — 18-Module-Matrix (2K UI-Vorschau)" src="docs/assets/screenshots/02-overview-home-full.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Statistic Weltkarte (2K UI-Vorschau)" src="docs/assets/screenshots/04-statistic-threat-map.png" /></td>
  </tr>
  <tr>
    <td width="50%"><img alt="GeDefense V7 — Design-Galerie beim Erststart (2K UI-Vorschau)" src="docs/assets/screenshots/07-welcome-gallery.png" /></td>
    <td width="50%"><img alt="GeDefense V7 — Anmeldeseite (2K UI-Vorschau)" src="docs/assets/screenshots/12-login-page.png" /></td>
  </tr>
</table>

<sub><em>UI-Vorschau — aufgenommen in nativem 2560×1440 (2K QHD) aus der isolierten V7-UI-Sandbox mit synthetischer Demo-Telemetrie (keine Produktionsgeheimnisse). Weiteres Theme: <a href="docs/assets/screenshots/09-theme-amethyst-sovereign.png">Amethyst Sovereign (2K)</a>.</em></sub>

</div>

> [!IMPORTANT]
> **Neue Begleit-App — GeDefense Guardian (`0.1.0-alpha.1`, Android):**  
> V7.0.0 bringt eine eigenständige **Nur-Lese-Android-App mit PQC-Pinning** im Obsidian-Champagne-Design — ohne Cloud, ohne Google Play Services, ohne eingehenden Handy-Port. Direkt oben als Alpha-APK herunterladbar; Pairing-Anleitung und Sicherheitshinweis stehen in **[08 · GeDefense Guardian (Android Alpha)](#08--gedefense-guardian-android-alpha)**.

---

## 01 · Schnellnavigation

| Abschnitt | Schwerpunkt | Link |
|---|---|---|
| 02 · **Überblick** | Souveräne Linux-Sicherheits-Fabric & RedHard-Pentester-Hinweis | [Überblick](#02--überblick) |
| 03 · **Was ist neu in V7.0.0** | Modularer DAG, Glass Amethyst UI, Preconfig, PQC, Guardian & Tray | [Neuigkeiten](#03--was-ist-neu-in-v700) |
| 04 · **Kernfunktionen** | XDP, L7-WAF, XDR, `AP-0`–`AP-9`, Evidence, Guardian & Tray | [Funktionen](#04--kernfunktionen) |
| 05 · **Sicherheitsarchitektur** | Interaktives Mermaid-Diagramm, Vertrauensdomänen & Isolation | [Architektur](#05--sicherheitsarchitektur) |
| 06 · **Benchmarks** | HardRed `1.3` (`V7.0.0`: `95.09`, `n=1` + `6.4.3`: `92.00 ± 1.40`, `n=3`) & GoTestWAF | [Benchmarks](#06--benchmark-ergebnisse-vgt-hardred-13--gotestwaf) |
| 07 · **Verifikation & Integrität** | SHA-256 vs. Hybrid-PQC-Signaturen, SBOM, Tests & `VGT-100` | [Verifikation](#07--verifikation-selbsttests--release-integrität) |
| 08 · **Guardian App (Alpha)** | Android-Download, P2P-Pairing & Sicherheitshinweis | [Guardian Alpha](#08--gedefense-guardian-android-alpha) |
| 09 · **Installation** | `OneClick.run`, Desktop Tray `7.0.0` & Prüfung | [Installation](#09--installation) |
| 10 · **Konfiguration & Betrieb** | `Observe` → `Canary` → `Enforce`, Preconfig & Dead-Man's-Switch | [Konfiguration](#10--konfiguration--betrieb) |
| 11 · **Sicherheitsmodell & Grenzen** | Vertrauensgrenzen, Voraussetzungen & ehrliche V7.0.0-Limits | [Sicherheitsmodell](#11--sicherheitsmodell--grenzen) |
| 12 · **Entwickler & Ökosystem** | Doku-Index & plattformübergreifende Repos | [Ressourcen](#12--entwickler--forschungsressourcen) |
| 13 · **Versionshistorie** | Release-Verlauf (`v7.0.0` → `v6.0.0`) | [Historie](#13--versionshistorie) |
| 14 · **Lizenz & Editionen** | **CE** (`AGPL-3.0-only`), **Business** & **Mil** | [Lizenz](#14--lizenz--editionen) |
| 15 · **Drittanbieter-Lizenzen** | Eingebundene Bibliotheken & Datensätze | [Lizenzen](#15--drittanbieter-lizenzen) |

---

## 02 · Überblick

**GeDefense Linux `7.0.0` (*Community Edition · CE*)** ist eine **local-first, souveräne Linux-Sicherheits-Fabric** mit kernelnaher Rust-eBPF/XDP-Filterung, nativer Go-L7-WAF, verhaltensbasiertem Host-XDR, 10-stufiger Anti-Spyware-/Anti-Rootkit-Abwehr (`AP-0`–`AP-9` inkl. `S20`/`S21`), reversibler Compare-and-Set-Härtung, Post-Quanten-Kryptografie, dem P2P-Nur-Lese-Sender (**GeDefense Guardian**) und einem signierten Qt6-**Desktop Tray** — komplett **ohne Cloud-Control-Plane**.

> [!IMPORTANT]
> **Public Beta (`v7.0.0`) · Nicht extern auditiert · First-Party-Produktivbetrieb (seit `2026-11-26`):**  
> GeDefense Linux `7.0.0` ist eine **Public Beta** und wurde **nicht unabhängig extern auditiert**. Seit `v6.3.0` (`2026-11-26`) läuft GeDefense durchgehend auf **eigenen VGT-Produktivservern** (am **`2026-12-25` auf `v7.0.0` aktualisiert**; Live-Traffic, eBPF/XDP, `titan_exec=untrusted`, L7-WAF, Hybrid-PQC, FIM und aktives Guardian-P2P-Pairing). Neue Installationen starten sicher in `observe` und erfordern Zielhost-Prüfung (`lsm=...,bpf`, NIC-XDP, Allowlist-Sync) sowie [`SECURITY.md`](SECURITY.md) vor `enforce`.

> [!WARNING]
> **Mehrfach in verschiedenen Umgebungen & im Quellcode mit [VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester) getestet:**  
> Vor dem V7.0.0-Release wurden `6.4.x` / `6.4.5` und der V7-Quellcode wiederholt gegen **[VGT RedHard Pentester](https://github.com/visiongaiatechnology/redhardpentester)** (unsere autorisierte defensive Testplattform) sowie die **[VGT RedHard Benchmark-Suite](https://github.com/visiongaiatechnology/redhard)** geprüft. In RedHard Pentester stecken quellcodegeprüfte Infrastruktur-Module aus **[FailSafe ARTEX](https://github.com/failsafe-security/artex)** (`v0.3.32-failsafe.3`, abgeleitet von `RuoJi6/ARTEX`) sowie ein neu aufgebauter, per `shell=False` gehärteter Tool-Katalog nach Vorbild von **[HexStrike AI](https://github.com/0x4m4/hexstrike-ai)** (`v6.0.0`). Hinweis: Beide sind interne VGT-Testwerkzeuge, kein unabhängiges externes Audit.
>
> **Wichtigste Findings aus `6.4.x` / `6.4.5` & V7-Audit — in V7.0.0 behoben:**
>
> | ID | Bereich | Befund | Fix in V7.0.0 |
> |---|---|---|---|
> | `GF-004` | Kinetic / Verfügbarkeit | Selbstban-Risiko bei Host-/WP-Cron-Self-Calls | Harter Self-IP-Guard (`self_ip_guard.go`), WP-Cron-Ausnahme & Startup-Self-Heal |
> | `GF-006` | CI Supply Chain | Ungepinnte CI-Action-Hygiene | Gepinnte GitHub Actions, `persist-credentials: false`, explizite Rustup-Prüfung |
> | `GF-007` | Airlock-Parser | Fehlalarme bei harmlosen HTML-Attributen (`online=true`) | Kontextabhängige HTML-Tag-State-Machine (`airlock_html_event.go`) |
> | `GF-009` | Binary-Härtung | Fehlendes Pflicht-Hardening-Gate | PIE + Full RELRO + stripped ELF + Pflichtgate `checksec-gate.sh` |
> | `BUG-01` | Kinetic Unban | Sofortiger Re-Ban nach manuellem Entbannen | Leert Sliding-Window-Buckets, L7-Fenster & Reputation bei `DELETE /api/v1/blocks/{id}` |
> | `BUG-02` | L7 → Kinetic | HTTP-`403`-WAF-Blocks nicht als Strikes korreliert | `IngestL7HTTPBlock` zählt `l7_strikes_total` (ohne `429`) & eskaliert Wiederholungstäter |
> | `BUG-04` | Core-IPC / CLI | Versehentlicher CLI-Aufruf konnte `core.sock` unlinken | Strikte CLI-Prüfung + exklusives, nicht-blockierendes `flock(2)` auf `<socket>.lock` |
> | `BUG-05` / `OBS-01` | API / Batching | Unklare Settings-Meldung & doppelte Persists | Klarer Modul-Routenhinweis + `ErrAlreadyEnforced`-Deduplizierung |
> | `FIND-001`–`006` | V7-Security-Audit | 5 `LOW` + 1 `INFO` Härtungspunkte (Watermark-Regex, IPv6-Zone/Metadata-IPs, Witness-IMDS-IPs, Preconfig-JSON, doppelter Guardian-Stream, Pre-Auth-Key-Decode) | Alle 6 inkl. `-race`-Regressionstests behoben (`VGT-AUDIT-20261225-GDV7`: `FAIL=0`, `0` offen) |

---

## 03 · Was ist neu in `V7.0.0`

V7.0.0 ist das größte Architektur-, Krypto-, UI- und Companion-Update seit Beginn von GeDefense — auf Basis von `6.4.5` bei voller Schutzparität:

### 1. Modulare 40-Paket-Go-Architektur & Rust-Submodule
- **Sauberer DAG (`TestArchitectureBoundaries`, 0 Verletzungen, 0 Allowlist):** `control/` wurde in strikte Schichten `L1 → 2a → 2b → 2c → L3 (23 Pakete inkl. guardian & preconfig) → L4 (internal/httpapi)` zerlegt.
- **Root-SCC um `−51,0 %` reduziert:** Größte stark zusammenhängende Komponente sank von **`192` → `94`** Dateien.
- **Rust-Submodule & Doku:** `gedefense-ebpf/src/{styx_egress,titan_exec,xdr_kernel}/`, `gedefense-cell-helper/src/sandbox/`, `gedefense-core/src/sysctl_broker/`, 8 Root-Markdown-Dateien, `scripts/check-doc-links.py` (`153` MD / `530` Links / `0` broken).

### 2. Obsidian Champagne / Glass Amethyst UI (Dark-Only)
- **3 neue dunkle Editionen + Legacy-Fallback:** **Obsidian Champagne** (Standard), **Amethyst Sovereign**, **Amethyst Velvet** sowie **Classic 6.4.5** als volle Fallback-Option. Gold-`V7` & `Community Edition`-Badge.
- **Neue Navigation & Übersicht:** Ausklappbare Accordion-Sidebar mit statischem Footer, neue grafische **`#home`-Übersicht** (Schutzring, 6-stufige Abwehrkette, 18-Module-Matrix), Unterseite **`Statistic`** (Weltkarte, Pulse, Live-Stream), einmalige **Design-Galerie**, **Design-Studio** (eigene Farben + lokales Wasserzeichen mit strenger Base64-Regex) und neue `/login`-Bühne mit **Sir Quacksec**.
- **Strikte CSP & 4 Sprachen:** 0 `innerHTML`/`eval`/CDNs (`require-trusted-types-for 'script'`), volle Parität in `DE` / `EN` / `RU` / `zh-CN`.

### 3. Einrichtungs-/Vorkonfigurations-Wizard & Zero-MCP-Prompts
- **6 Profile (Desktop & Server):** *Sovereign*, *Gamer*, *Office/Behörde* (Desktop) + *Sovereign Server*, *Office/Behörde Server*, *Hardened Bastion* (Server, mit Lockout-Warnhinweisen).
- **Sichere Aktivierung:** **`staged_observe`** (`observe → canary → enforce`) und **`direct_enforce`** mit atomar persistiertem **2–5-Min.-Dead-Man's-Switch-Auto-Rollback**.
- **Zero-MCP `AGENTS.md`-Prompts:** Generiert profil- und OS-spezifische lokale `sudo`/`root`-Agenten-Prompts **ohne** MCP-Server oder Remote-KI-API-Angriffsfläche.

### 4. Post-Quanten-Kryptografie durchgängig
- **Hybride PQC-Release- & Datenintegrität:** `ML-DSA-87` (FIPS 204) + `SLH-DSA-SHAKE-256s` (FIPS 205) auf Manifesten, Indizes, TUF und GeoIP-Sidecars; `KMAC256`-Storage-KDF; `HMAC-SHA-512` `VGT4`-Core-IPC.
- **PQC TLS 1.3:** Management-Gateway (`:9843`) erzwingt TLS 1.3 mit **`X25519MLKEM768`**-Aushandlung; **Guardian P2P (`:9846`)** erlaubt ausschließlich PQC (`MLKEM1024`, `SecP384r1MLKEM1024`, `X25519MLKEM768` — keine klassischen Clients).
- **Migrations-Ehrlichkeit:** Witness-Quittungen und Boot-Baseline folgen der dokumentierten Roadmap ([`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md)).

### 5. Neues Begleit-Ökosystem: Guardian App (Alpha) & Desktop Tray `7.0.0`
- **Guardian P2P-Sender (in V7 eingebaut, Standard: Aus):** Reiner Go-ISO/IEC-18004-QR-Generator, `POST`-only `.vgtg.json`-Download (CSRF + Anti-Replay `X-VGT-Request-ID` + `no-store`/`nosniff`/`DENY`), Einmal-Token (`120 s`), `2/s/IP`-Rate-Limit, max. `1` aktiver Stream pro Gerät.
- **Guardian Android App (`0.1.0-alpha.1`):** Zero-AndroidX-Kotlin-App mit reinem Go-`1.27.5`-Helper (`libvgt_guardian_client.so`), Offline-ZXing-QR-Scanner, `AndroidKeyStore` AES-256-GCM, Display-Cutout-Insets und lautlosen Status-Benachrichtigungen.
- **Desktop Tray `7.0.0`:** Signierter Qt6-Nur-Lese-Statusmonitor (`GeDefense-7.0.0-Desktop-OneClick.run`).

### 6. Test-Mode, Wartungserkennung & Anti-Spyware `S20`/`S21`
- **Test-Mode `block_without_ban`:** TTL-/CIDR-begrenzte Ban-Unterdrückung unter `/api/v1/test-mode` für sichere Laborprüfungen.
- **Wartungs-Awareness:** Verifizierte Root-Panel-Helper verhindern versehentliche `RANSOM_RENAME_STORM`-Freezes.
- **Anti-Spyware `S20` / `S21` & A/B-Updater:** Low-and-Slow-Credential-Tainting, `O_NOFOLLOW`-Syslog-Guard und `>=`-Toolchain-Prüfung (`go1.27.5`).

---

## 04 · Kernfunktionen

| Ebene | Funktionen | Details |
|---|---|---|
| **Netzwerk (eBPF/XDP)** | Line-Rate XDP-Drops vor `sk_buff` (250k LPM, IPv4/IPv6), Kinetic-Auto-Contain, Allowlist-Priorität, `VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Native L7-WAF & Module A–E** | Zero-Dep Go-L7-WAF (`89,93 %` GoTestWAF TP / `0 %` FP), Web-Exposure, WorkerGuard, `capture-helper`, LPE-Blocker, Edge-Proxy | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host-XDR & Anti-Spyware** | 10 Ebenen (`AP-0`–`AP-9`), `CrossView`, `io_uring`, `StyX`, 5-Signal-DNS, `S20`/`S21`, `pidfd`-Containment | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware & Vault** | Entropie-/Rename-Storm-Stop, `FAN_OPEN_EXEC_PERM` + `FAN_CLOSE_WRITE`, `MALWARE_DENIED_INODES`, AES-256-GCM-Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Evidence & Härtung** | Monotone Sequence-Ledger, AES-GCM-FIM, Compare-and-Set-Sysctl, Witness, 6 Preconfig-Profile + Dead-Man's-Switch | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **Guardian P2P & Tray** | Nur-Lese-PQC-Sender (`:9846`), Android Alpha-App (`0.1.0-alpha.1`), signiertes Qt6-Desktop-Tray (`7.0.0`) | [§08 Guardian](#08--gedefense-guardian-android-alpha) · [`desktop/tray/README.md`](desktop/tray/README.md) |

---

## 05 · Sicherheitsarchitektur

Interaktives Markdown-Diagramm *(direkt in GitHub zoom- und verschiebbar)*:

```mermaid
flowchart TB
  subgraph EXT["Domain 0 · Externe / Operator-Clients"]
    OP["Admin-Browser (TLS 1.3 · X25519MLKEM768)"]
    APP["Guardian Android Alpha / PC-Client (Nur-Lese · PQC-Pin)"]
    NET["Nicht vertrauenswürdiges Internet / LAN"]
    TRAY["Desktop Tray 7.0.0 (Qt6 · Nur-Lese)"]
  end

  subgraph GW["Domain 1 · Öffentliches Gateway (UID gedefense-access)"]
    ACC["gedefense-access (:9843) · Argon2id · CSRF · Nonce-CSP · Header-Scrub"]
  end

  subgraph CTRL["Domain 2 · Loopback Control Plane (UID gedefense · 0 Linux-Caps)"]
    API["gedefense-control (:9844) · internal/httpapi · 175 Auth-Routen"]
    L7["L7-WAF (AlertOnly-Barriere) · XDR/SBC · Preconfig · FIM · TUF"]
    GRD["Guardian P2P-Sender (:9846 · Standard: Aus · ML-KEM + ML-DSA-87)"]
    CAP["capture-helper (UID gedefense-capture · kein Secret-Zugriff)"]
    CELL["cell-helper (ephemere Parser-Isolation)"]
  end

  subgraph CORE["Domain 3 · Privilegierter Core (UID 0 · Static-PIE musl)"]
    RUST["gedefense-core · flock-IPC VGT4 (HMAC-SHA-512) · pidfd-Broker · Vault"]
  end

  subgraph KERN["Domain 4 · Linux-Kernel-Datenebene (Rust no_std eBPF)"]
    XDP["eBPF / XDP Ingress (250k LPM · Allowlist zuerst · Lockdown)"]
    LSM["BPF-LSM · Titan Exec Gate · CredentialGuard · StyX Cgroup-Egress"]
  end

  OP -->|"HTTPS TLS 1.3"| ACC
  ACC -->|"HMAC-testierter Loopback"| API
  TRAY -.->|"Lokaler Nur-Lese-Socket"| API
  GRD -->|"Einweg-Stream (vgt-guardian-msg-v1)"| APP
  API --- L7
  API --- GRD
  CAP -->|"Nur-Lese-Telemetrie"| API
  CELL -->|"Begrenztes Parse-Ergebnis"| API
  API <-->|"VGT4 authentifizierte IPC"| RUST
  RUST <-->|"Gepinnte Maps & RingBufs"| XDP
  RUST <-->|"Gepinnte LSM-Links (0x47f)"| LSM
  NET --> XDP
  XDP -->|"Gefilterter Traffic"| L7
```

### Zentrale Architektur-Invarianten
- **Strikte Privilegientrennung (`4` Vertrauensdomänen, `0`-Cap Control Plane):** Gateway (`:9843`) → capability-freie Control Plane (`:9844`) + isolierte Helper (`capture-helper` ohne Secret-Zugriff, ephemerer `cell-helper`) → Static-PIE musl Core (`UID 0`) → Rust `no_std` eBPF/XDP + BPF-LSM.
- **Web-Evidence-Isolationsbarriere:** HTTP/L7-Regeln tragen strikt `AlertOnly: true` (`ResponseScore: 0`) — kein Web-Match darf allein ein Host-`SIGKILL` auslösen.
- **Asymmetrische Companion-Grenze:** Guardian-Streams laufen ausschließlich **Server/PC → Handy/PC** (Nur-Lese); **jedes** empfangene Client-Byte nach Handshake beendet die Verbindung sofort.

> 📘 **Architektur-Doku:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md)

---

## 06 · Benchmark-Ergebnisse (`VGT HardRed 1.3` & `GoTestWAF`)

> [!NOTE]
> **Transparenz zu Stichproben (`n=1` vs. `n=3`) & Version:**
> - **GeDefense Linux `V7.0.0` (`95.09 / 100 · PASS`, `n=1`):** Gemessen am **`2026-12-25`** (`--skip-restore`, Commit `19a2388`, Seed `8809762556010501335`, Ubuntu 24.04 VM, 4 vCPU, 4 GiB RAM). Das statische Preset-Label in `targets.json` lautete noch `GeDefense Linux 6.4.1 (EDR/Hardened Max)` (`03l-gedefense-6.4.1-max`); das tatsächlich gemessene Binary war **`V7.0.0`**. Weil `V7.0.0` ein **Einzellauf (`n=1`)** ist, dürfen Durchsatz-Schwankungen (`284.4 RPS` bei `load_1m = 3.83` / Host-CPU `33.3 %`) nicht isoliert als statistisch gesichert gewertet werden.
> - **Vergleichs-Baselines (`n=3` `μ ± σ`):** `6.4.3` und die Wettbewerber liefen `3×` unabhängig; unveränderte Baselines vom `2026-12-06` (`SafeLine CE 9.4.7`, `Baseline Ubuntu 24.04`) sind `n=1`.
> - **Kalibrierung, Rollen & BYOW:** **[VGT HardRed](https://github.com/visiongaiatechnology/redhard)** kombiniert Open-Source-Suites (**GoTestWAF**, **OWASP CRS `go-ftw`**, **Falco**, **Atomic Red Team**, **Lynis**, **ClamAV**, **Sysbench**, **FIO**) mit Kernel-/Ransomware-Probes. Wettbewerber liefen in Out-of-the-Box-Defaults (`modsecurity-crs 3.3.5-2` PL1). GeDefense-L7-Detektoren wurden gegen GoTestWAF kalibriert (kein separates Hold-out-Korpus). **Wazuh** (HIDS/SIEM) und **CrowdSec** (Log-/IP-Bouncer) sind keine Inline-L7-WAFs. Eigene Reproduktion mit **BYOW** (*Bring Your Own Weights*) ausdrücklich erwünscht.

### A. HardRed-Gesamtranking (`V7.0.0` `n=1` + `6.4.3` & Wettbewerber `n=3`)

| Rang | System | Version / Stack | n | Scope | In-Scope Eff. | Gesamt | A1 Efficacy | A2 FP-Res. | A3 Latency | A4 Overhead | HTTP RPS | p95 (ms) | Sec RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **★** | **GeDefense Linux** *(neu)* | **`7.0.0`** (`19a2388`, Label `6.4.1-max`) | **1** | 100.0% | **93.75** | **95.09** *(n=1)* | 93.75 | 100.00 | 89.49 | 100.00 | 284.4\* | 42.53\* | **71.0** | **`PASS`** |
| **1** | **GeDefense Linux** *(`6.4.3` Ref.)* | `6.4.3` (`1215b30`, Hybrid-PQC) | 3 | 100.0% | 92.46 | **92.00 ± 1.40** | 92.46 | 100.00 | 87.44 | 86.04 | 454.9 | 30.25 | **70.9** | **`PASS`** |
| 2 | **SafeLine CE** *(2026-12-06)* | `SafeLine CE 9.4.7` | 1 | 45.5% | 56.79 | **50.41** *(n=1)* | 35.78 | 100.00 | 27.69 | 58.50 | 381.9 | 37.94 | 967.1 | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 81.8% | 22.83 | **49.33 ± 0.30** | 22.83 | 100.00 | 20.29 | 100.00 | 269.0 | 67.72 | 57.7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine CE 9.4.7` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 37.58 | **49.21 ± 0.03** | 37.58 | 57.14 | 29.35 | 100.00 | 262.5 | 54.23 | 2518.3 | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5)` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90.9% | 31.64 | **47.28 ± 0.04** | 31.64 | 57.14 | 33.10 | 100.00 | 270.8 | 48.98 | 1487.8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` | 1 | 100.0% | 17.20 | **46.01** *(n=1)* | 17.20 | 100.00 | 16.37 | 100.00 | 462.2 | 24.30 | 35.4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `CrowdSec v1.8.3` + `Firewall-Bouncer 0.0.38` + `Nginx-Bouncer 1.2.2` | 3 | 36.4% | 22.06 | **41.32 ± 0.00** | 14.05 | 100.00 | 0.00 | 100.00 | 598.1 | 22.18 | 240.8 | `PASS` |

<sub><em>* Einzellauf (`n=1`) unter erhöhter VM-Last (`load_1m = 3.83`, Host-CPU `33.3 %`; 3 Teilmessungen: `284.4` / `333.0` / `260.8 RPS`). **In-Scope-Eff.-Formel:** $\sum_{d \in \text{IN\_SCOPE}} w_d \cdot \text{Score}_d / \sum_{d \in \text{IN\_SCOPE}} w_d$ (`waf=0.20, netids=0.15, endpoint=0.28, antispyware=0.20, malware=0.07, compliance=0.10`).</em></sub>

### B. V7.0.0 Domänen-Aufschlüsselung (`n=1`, `2026-12-25`) vs. `6.4.3` (`n=3`)

| Domäne | `V7.0.0` (`n=1`) | Det / Prev TPR | FPR | Median TTFA | `6.4.3` (`n=3`) | Zweiter (Nicht-GeDefense) |
|---|---:|---:|---:|---:|---:|---:|
| **`hardred-waf`** | **99.52** | 100.0% / 100.0% | 0.0% | 55.5 ms | 99.52 | `87.56` (`OSS + SafeLine CE 9.4.7`) |
| **`hardred-netids`** | **82.08** | 100.0% / 75.0% | 0.0% | 365.5 ms | 75.83 | `39.17` (`OSS + SafeLine CE 9.4.7`) |
| **`hardred-endpoint`** | **96.89** | 100.0% / 100.0% | 0.0% | 250.0 ms *(Dmg `11.4%`)* | 95.32 | `16.96` (`SafeLine CE` / `Baseline`) |
| **`hardred-antispyware` (`S16`–`S21`)** | **95.56** | **9/9** / **9/9** | **0.0%** | 250.0 ms | 96.00 | `7.50` (alle übrigen Stacks) |
| **`hardred-malware`** | **95.56** | 100.0% / 100.0% | 0.0% | 80.2 ms | 95.56 | `32.50` (`OSS-Stack` / `SafeLine CE`) |
| **`hardred-compliance`** | **86.00** *(Lynis `71`)* | — | — | — | 86.00 | `78.00` (`Baseline Ubuntu 24.04`) |

### C. Dediziertes GoTestWAF (`403`-Only, TP/TN getrennt, `0 × 429`)

| System | Version / WAF-Engine | n | TP geblockt (`403`) | TP-Quote | TN False Positives (`403`) | FP-Quote | `429` |
|---|---|---:|---:|---:|---:|---:|---:|
| **GeDefense Linux** | **`7.0.0`** (`19a2388`, native Go-L7-WAF) | **1** | **607 / 675** | **89.93%** | **0 / 141** | **0.00%** | 0 |
| **GeDefense Linux** | `6.4.3` (`1215b30`) | 3 | 607 / 675 | 89.93% | 0 / 141 | 0.00% | 0 |
| **OSS + SafeLine** | `SafeLine CE 9.4.7` + OSS-Stack | 3 | 359 / 675 | 53.19% | 0 / 141 | 0.00% | 0 |
| **OSS-Stack** | `ModSecurity 3.0.12` (`OWASP CRS 3.3.5`) | 3 | 231 / 675 | 34.22% | 33 / 141 | 23.40% | 0 |
| **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 0 / 675 | 0.00% | 0 / 141 | 0.00% | 0 |
| **CrowdSec** | `CrowdSec v1.8.3` + Bouncer | 3 | 0 / 675 | 0.00% | 0 / 141 | 0.00% | 0 |

📁 **Bundles:** [`benchmarks/vgt-hardred-7.0.0/`](benchmarks/vgt-hardred-7.0.0/) (`FINAL_BENCHMARK_REPORT_7.0.0.md`, `VGT_HardRed_Comparison.csv`, `summary.json`) · [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/)

---

## 07 · Verifikation, Selbsttests & Release-Integrität

- **`SHA256SUMS` / `.sha256`:** belegen ausschließlich **Integrität** gegenüber einem veröffentlichten Hash.
- **Hybride `ML-DSA-87` + `SLH-DSA-SHAKE-256s`-Signaturen** (Manifest & Index, gegen `pqc-root-keys.json` im `OneClick.run` gepinnt): belegen **Authentizität / Herkunft** (fail-closed, beide müssen prüfen).
- **`build-provenance.json` + `sbom.spdx.json`:** binden deterministischen `SOURCE_DATE_EPOCH`-Build, Toolchains (`go1.27.5`, `rust 1.97.1`) und Abhängigkeiten.

**Ausgeführte V7.0.0-Prüfungen (`fb223f0`):**
- Go `-race` (`internal/{guardian,settings,witness}` + gezielte `control`-Suite inkl. `TestAPIContractGolden` & `TestArchitectureBoundaries`), `node --check`, `scripts/security-audit.sh` (`SECURITY AUDIT PASS`), `scripts/verify-dist-consistency.sh` (`7` Artefakte @ `7.0.0`, `VGT4`), `scripts/check-doc-links.py` (`0` broken).
- Fokussiertes `VGT-100`-Audit (`VGT-AUDIT-20261225-GDV7`): `34/91` anwendbar `PASS`, `9` `NOT_APPLICABLE`, **`FAIL=0`**, **`0` offene Findings/Chains**; `57` IDs außerhalb des Fokus-Laufs ehrlich **`NOT_TESTED`**.

```bash
make test           # Go Unit-/Integrationstests + go vet + JS-Syntax + 10-Stufen-Audit
make test-race      # Go Race-Detector (control + gateway)
make fuzz-smoke     # Security-Fuzz-Targets (IPC, L7, TUF, Witness, AP-0..AP-9)
make rust           # Native Rust-Tests + Static-PIE musl + eBPF Release-Builds
```

---

## 08 · GeDefense Guardian (Android Alpha)

**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`** ist eine eigenständige, **strikt schreibgeschützte** Android-Begleit-App (`minSdk 29`, `targetSdk 36`, Obsidian Champagne) ohne Cloud, ohne Play Services und ohne eingehenden Handy-Port.

- **Download:** [**`VGT_GeDefense_Guardian_0.1.0-alpha.1.apk`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk) · [**`.sha256`**](https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_Guardian_0.1.0-alpha.1.apk.sha256)
- **Topologie:** Ausschließlich **Server/PC → Handy/PC**.
- **Stack:** Reines Kotlin/Android Views (`android.useAndroidX=false`) + reines Go `1.27.5` `libvgt_guardian_client.so` (TLS 1.3 PQC-only + exakte SHA-256-Cert-/Key-Pins) + `AndroidKeyStore` AES-256-GCM + Offline-ZXing (Apache-2.0).

### So funktioniert das Pairing (5 Schritte)
1. **In GeDefense V7 aktivieren:** Im Dashboard **`Guardian-App`** öffnen (*Betrieb & Investigation*), Listener einschalten (Standard: Aus), erreichbaren Endpoint eintragen (`your-host.example.com:9846` oder VPN/LAN-IP) und speichern.
2. **Port freigeben (falls remote):** TCP **`9846`** in der Firewall erlauben (`sudo ufw allow 9846/tcp`) oder per VPN/LAN verbinden.
3. **Einmal-Pairing starten:** **`Neues Pairing starten`** → erzeugt ein einmaliges **120-s**-CSPRNG-Token als lokalen QR-Code (oder geschützte `POST`-only-`.vgtg.json`-Datei).
4. **Scannen oder importieren:** In der App **`+ Koppeln`** wählen → QR-Code scannen (oder `.vgtg.json` importieren). Das Handy erzeugt lokal sein eigenes `ML-DSA-87`-Schlüsselpaar und registriert **nur** den Public-Key-Hash.
5. **Live-Status empfangen:** Direkter PQC-TLS-1.3-Stream mit lautlosen Status-Benachrichtigungen (kein FCM). Widerruf jederzeit mit einem Klick im Dashboard.

> [!CAUTION]
> **Sicherheitshinweis Alpha (`0.1.0-alpha.1`):**  
> Früher **Alpha-Test-Build** (Debug-signiert bis zum dedizierten VGT-Release-Keystore, **nicht** extern auditiert). Behandle QR-Codes, `vgtg1:`-Strings und `.vgtg.json`-Dateien bis zur Einlösung/Ablauf (`120 s`, Einmalnutzung, max. `3` Fehlversuche) als **temporäres Geheimnis**. Keine Pairing-QR-Codes in Screenshots teilen. Die App ist strikt **Nur-Lese** — sie kann weder Regeln ändern noch Befehle ausführen.

---

## 09 · Installation

```bash
# 1) GeDefense Linux V7.0.0 Full-Stack
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_7.0.0_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_7.0.0_OneClick.run
sudo ./VGT_GeDefense_V6_7.0.0_OneClick.run

# 2) Optional: Signiertes Qt6 Desktop Tray 7.0.0
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v7.0.0/GeDefense-7.0.0-Desktop-OneClick.run.sha256
sha256sum --check GeDefense-7.0.0-Desktop-OneClick.run.sha256
chmod 0755 GeDefense-7.0.0-Desktop-OneClick.run
./GeDefense-7.0.0-Desktop-OneClick.run
```

> 📘 **Vollständige Einrichtung, Upgrade-Hinweise & Rollback:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 10 · Konfiguration & Betrieb

GeDefense startet in **`observe`** und bietet den **V7-Vorkonfigurations-Wizard** (6 Desktop-/Server-Profile, **`staged_observe`** oder **`direct_enforce`** mit **2–5 Min. Dead-Man's-Switch**, plus Zero-MCP-`AGENTS.md`-Prompts):

| Phase | Netzwerk | Host / Prozesse | Gate |
|---|---|---|---|
| **Observe** | XDP aktiv, leere Blocklist (`VERIFY_EMPTY`) | Nur Telemetrie | Authentifizierte IPC + signierte Observe-Policy |
| **Canary** | Observe | Beweisgeprüftes `SIGSTOP` (`AlertOnly` Web) | Verifizierte Policy + Soak + XDR gesund |
| **Enforce** | Signierte XDP-LPM-Blocks | `pidfd` `SIGKILL` / Vault | Nicht-leere, synchronisierte `ManagementAllowlist` |
| **Degraded** | Fail-Safe / unbestätigt | Aktives Blocken pausiert | Sichtbarer Operator-Eingriff / Recovery |

> 📘 **Konfiguration & Notfallstopp:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 11 · Sicherheitsmodell & Grenzen

- **Schlüsselverwaltung:** Release-Signierschlüssel bleiben offline außerhalb des Repos (`docs/security/RELEASE-KEYS.md`); Laufzeitschlüssel liegen `0600` unter `/etc/vgt/gedefense` und `/var/lib/vgt/gedefense`.
- **Kernel-`bpf`-LSM:** Aktives BPF-LSM-Enforcement erfordert `bpf` in `/sys/kernel/security/lsm`.
- **Ehrliche Grenzen:** Kein Cluster-Mesh, kein Inline-QUIC-Offload oder MITM-TLS-Entschlüsselung, kein ISP-Link-DDoS-Schutz, keine Immunität nach bereits erfolgter Root-Kernel-Kompromittierung. `Witness`, `Parser Cells`, `Emergency Lockdown`, `Chameleon` und `Guardian` sind **Standard: Aus**. WordPress-Bridge bleibt Alpha-Preview ([`SECURITY.md`](SECURITY.md)).
- **Migration (`6.4.x → 7.0.0`):** Hosts mit dynamischen Web-Roots in der Alt-FIM-Baseline zeigen ggf. einmalig `QUARANTINED`, bis `POST /api/v1/fim/baseline` + Scan ausgeführt wird.

> 📘 **Sicherheitsmodell & Meldeweg:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 12 · Entwickler & Forschungsressourcen

| Ressource | Zweck | Link |
|---|---|---|
| **Architektur & Spec** | DAG, Vertrauensdomänen & Spezifikation | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware** | `AP-0`–`AP-9` & `S16`–`S21` | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Guardian & Tray** | P2P-Protokoll & Qt6-Tray | [`docs/architecture/GUARDIAN-SPEC.md`](docs/architecture/GUARDIAN-SPEC.md) · [`desktop/tray/README.md`](desktop/tray/README.md) |
| **Kryptografie & PQC** | Hybride Signaturen, TLS & Migration | [`docs/security/CRYPTOGRAPHY.md`](docs/security/CRYPTOGRAPHY.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) |
| **Betrieb & API** | RBAC, `/api/v1/*`, Troubleshooting | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **RedHard-Ökosystem** | Autorisierter Pentester & Benchmark | [`redhardpentester`](https://github.com/visiongaiatechnology/redhardpentester) · [`redhard`](https://github.com/visiongaiatechnology/redhard) |

---

## 13 · Versionshistorie

| Release | Datum | Meilensteine | Details |
|---|---|---|---|
| **`v7.0.0`** *(Aktuell)* | `2026-12-25` | *Community Edition · CE*: 40-Paket-DAG (SCC `192→94`), Obsidian Champagne / Glass Amethyst UI, Preconfig-Wizard + Dead-Man's-Switch, PQC TLS/Signaturen, **Guardian P2P + Android Alpha (`0.1.0-alpha.1`)**, **Desktop Tray `7.0.0`**, HardRed `1.3` (`95.09`, `n=1`), `GF-004/006/007/009`, `BUG-01..05`, `FIND-001..006` | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.5` *(Vorher)* | `2026-12-20` | Kumulativ seit `6.4.3`: Kinetic-Unban-Reset, L7→Kinetic-Strikes, Core-IPC `flock`, A/B-Updater-Fix, Go `1.27.5`, `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.3` | `2026-12-15` | L7-WAF-Kalibrierung (`89,93 %` GoTestWAF / `0 %` FP), `gedefense-capture`-Isolation, Hybrid-PQC | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.3.0` – `v6.4.2` | `2026-11-26..12-10` | `AP-0`–`AP-9`, Arch-Support, `VGT4`-IPC, A/B-Offline-Updater | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.0.0` – `v6.2.1` | `2026-11-15..23` | 5-Point-Architektur, Module A–E, Titan Exec Gate, RansomSensor & Vault | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 14 · Lizenz & Editionen

| Edition | Zielgruppe | Lizenz / Bedingungen | Preis |
|---|---|---|---|
| **CE — Community Edition** | **Privat, Open-Source & kommerziell unter AGPL-3.0:** vollständige Engine ohne Feature-Drosselung (bei Modifikationen / SaaS Quellcodepflicht nach AGPL-3.0) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) | **Kostenlos (`0 €`)** |
| **Business Edition** | **Unternehmen:** kommerzielle Lizenz **ohne AGPL-3.0-Copyleft**, Erweiterungen & SLA | Kommerzielle VGT-Lizenz | **Auf Anfrage** |
| **Mil Edition** | **Behörden & Kritische Infrastruktur:** High-Assurance-, Air-Gap- & Compliance-Umgebungen | Behörden-/Souveränitätsvertrag | **Auf Anfrage** |

> 📬 **Business / Mil & Beiträge:** Kontakt über [github.com/visiongaiatechnology](https://github.com/visiongaiatechnology). Für Dual-Licensing ist vor einem Merge externer Beiträge ein unterzeichnetes CLA erforderlich (auf Anfrage; keine Vorlage im Repo enthalten).

---

## 15 · Drittanbieter-Lizenzen

GeDefense Linux CE steht unter **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)). Enthaltene Drittkomponenten ([`docs/compliance/THIRD-PARTY-LICENSES.md`](docs/compliance/THIRD-PARTY-LICENSES.md)):

| Komponente / Datensatz | Quelle | Lizenz |
|---|---|---|
| **jsVectorMap 1.7.0** | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN** (`geoip.csv`) | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0** |
| **DB-IP Lite** | [db-ip.com](https://db-ip.com/) | **CC BY 4.0** |
| **Origin-ASN data** | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6** (Desktop Tray) | [qt.io](https://www.qt.io/) | **LGPL-3.0** / kommerziell |
| **ZXing** (Offline-QR-Scanner in der separaten Guardian-APK) | [zxing/zxing](https://github.com/zxing/zxing) | **Apache-2.0** |

*Es erfolgt kein Runtime-CDN- oder Cloud-Telemetrie-Abruf.*
