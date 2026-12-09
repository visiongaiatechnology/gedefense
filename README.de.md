<div align="center">

<img width="320" alt="GeDefense Linux 6.4.0 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.2` — *GeDefense Vasili Edition (Community Edition · CE)*
### Souveräne lokale Linux Security Fabric & Anti-Spyware Defense — Your Entenprise System

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.2-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--lizenzierung--editionen)
[![Status](https://img.shields.io/badge/Status-Public_Beta_v6.4.2-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Evidence-Ed25519%2FAES--256--GCM-gold?style=for-the-badge)](docs/SECURITY-MODEL.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3_(6.4.1)-96.18%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.1/)
[![HardRed 1.2](https://img.shields.io/badge/VGT_HardRed_1.2-94.95%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.3.0/hardred/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**KERNELNAHE NETZWERKVERTEIDIGUNG · HOST-XDR · `AP-0`–`AP-9` ANTI-SPYWARE · VERSCHLÜSSELTES LEDGER · REVERSIBLE HÄRTUNG · KEINE CLOUD-CONTROL-PLANE**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · **Deutsch** · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Offizielle v6.4.2 Installer & Nachweise:**  
[**OneClick-Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256) · [**Quellarchiv (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_Source.zip) · [**Release v6.4.2**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.2) · [**Benchmarks (`6.4.1`-Basis)**](benchmarks/vgt-hardred-6.4.1/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 📋 Changelog `v6.4.2` — Systemd-/Panel-Stabilität, Reboot-Recovery, BPF-Link-Fix & IPv6-Guard (`2026-12-09`)

- **3-Schichten-Schutz für `systemd` & Hosting-Panels (nur `XDR.RANSOM_RENAME_STORM`, kein `comm`-Bypass):**
  - Schützt `systemd`-Kerndienste (`systemd-networkd`, `udevd`, `journald`, `resolved`, `timesyncd`, `logind`) sowie verifizierte Panel-Binaries/-Wartung (**aaPanel**, **Plesk**, **cPanel/EA4**, **DirectAdmin**, **HestiaCP**, **CyberPanel**, **KeyHelp**, **OpenLiteSpeed**, **ISPConfig**) über eBPF-Inode-Trust (`EXEC_INODE_ALLOW_RANSOM_POOL_META`, `RESOLVE_NO_SYMLINKS`), Rust-Core und Go-Control-Plane mittels harter 3-fach-Bindung (`euid 0` + kernel-eigene Unit-Cgroup + root-eigener symlink-freier Pfad ohne Webroots). `XDR.RANSOM_ENTROPY_BURST` und `MEMFD_EXEC` bleiben voll aktiv.
- **Auto-Recovery nach reinem Kernel-Update-Reboot (`control/startup_auto_ladder.go`):** Automatische Promotion `degraded → PROMOTE:CANARY → PROMOTE:ENFORCE` bei unverändertem Node/Interface und gültigem `KernelPolicyState=verified-enforce` ohne Blocker.
- **`PID 0` / `XDR.BPF_LINK_TAMPER`-Fehlalarm-Fix (`cross_view/{bpf_ids.rs,wire.rs}`):** Isolierte `EPERM`/`EACCES`-Zählung statt Abbruch bei eingeschränkter `bpf()`-Sicht.
- **IPv6 Pre-Conntrack-Guard (`CVE-2026-139281`):** XDP- und TC-Ingress verwerfen IPv6-Fragmente (`44`) und >4-Hop-Extension-Chains vor `nf_conntrack` (`INGRESS_HEALTH`-Counter); ICMPv6 (`58`) NDP/PMTU bleibt erlaubt.
- **Passiver L7-Upstream-Watchdog, Panel-Preflight & Titan-Reason-Codes (`11–13`):** Geboundeter `l7.inline_upstream`-TCP/Unix-Watchdog (`10 s`, `1,5 s` Dial-Timeout, 2-Fehler-Hysterese, keine Auto-Restarts), read-only `panel_preflight`-Diagnose, `spamhaus-drop-v6`-TUF-Coverage und Event-Labels `UNTRUSTED_PATH` / `NON_ROOT_OWNER` / `WORLD_WRITABLE_PATH`. *(Details: [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md))*

---

## 📋 Changelog `v6.4.1` — Hotfix, Security-Hardening & Compliance-Readiness (`2026-12-06`)

> **Benchmark-Sprung (`6.4.0` → `6.4.1`):** `HardRed 1.3.0` **`94,79 → 96,18 / 100 (PASS)`** · Effektivität `93,00 → 96,12` · Anti-Spyware `S16–S20` **`84,8 → 96,0`** (`Prev 100 %`, Median-TTFA **`739,7 → 127,9 ms`**) · Endpoint **`92,0 → 96,9`** (`15/15` erkannt) · HTTP-Durchsatz **`665,2 → 765,5 RPS`** (`16,90 ms` P95) · `ARES 1.3` Adaptive Resilience **`88,07 → 94,73`** (`54/54` Ketten, `0` FP).

### Security Fixes & Härtung (`23` Befunde & `5` Angriffsketten behoben)
- **Kernel, eBPF & Parser-Cells (`FIND-001`, `FIND-003`–`005`, `FIND-010`–`012`, `FIND-018`–`020`, `AP-F-01`/`02`):**
  - Atomarer Parser-Cell-`cgroup v2`-Attach **vor** dem `execve` über CLOEXEC-Start-Gate, `cgroup.procs`-Prüfung und L2–L4-Policies vor Prozessstart (`FIND-001` / `CHAIN-001`, Kritisch).
  - Trailing-LSM-Verdikt in `gedefense_lsm_io_uring_socket_create` (`ctx.arg(4)` statt `ctx.arg(1)`) sowie `AF_RDS`-Protokollfamilien-Prüfung korrigiert; `BPF_TRUSTED_LOADERS` auf alle tolerierten System-/Container-Daemons abgeglichen (`AP-F-01`, `AP-F-02`, `FIND-020`).
  - `io_uring`-Fork-/Exit-TGID-Lifecycle-Tracepoints gegen PID-Reuse-/Fork-Bypässe (`FIND-004`); Wire-Contract von `BPF_GUARD` in Go + Rust angeglichen (`FIND-005`).
  - Kill-Immunität strikt auf verifizierte root-eigene kanonische System-Binaries begrenzt (`prctl`-`comm`-Spoofing wirkungslos, `FIND-003`); `maintenanceScriptVerified` (Go+Rust) erzwingt enge Skript-Allowlist + verifizierte Systemd-Unit-Cgroup (`FIND-012`); `CrossView` prüft verdächtige/gelöschte Exec-Pfade vor Tolerierung.
  - `TITAN_EXEC_MODE_UNTRUSTED` reicht echte `mmap(PROT_EXEC)`-Dateifakten, Pfadnormalisierung und 4-Ebenen-`d_parent`-Prüfung durch (`FIND-011`); `pidfd`/`XDR_KILL_TREE` re-verifizieren `starttime` gegen PID-Reuse (`FIND-018`); Kinetic schützt vollständiges `127.0.0.0/8` + `::1/128` (`FIND-019`); Feed-/TUF-Supernet- & Reserved-Overlap-Prüfung (`/16` v4, `/32` v6) mit sauber getrennten `CONTAIN_ADD`/`CONTAIN_DEL` & `ALLOW_ADD`/`ALLOW_DEL`-Kernel-Kanälen (`FIND-010`).
- **Gateway, HTTP-API, L7-WAF & Supply Chain (`FIND-002`, `FIND-006`–`009`, `FIND-013`–`017`, `FIND-021`–`023`):**
  - Atomare Session-Rotation (`POST /gateway/session/rotate`) unter Lock verhindert Session-Auferstehung nach `logout`/`revoke-all` (`FIND-006`); rein lesende Observer-`GET`-Exports (`witness/export`, stabiles `compliance.exported`-Dedupe, `TryLock` für `evidence/verify`, `FIND-007`, `FIND-017`).
  - Doppel-Umkehrung in `GET /api/v1/l7/findings` behoben (liefert jetzt konsequent newest-first ohne historische Ringbuffer-FPs); L7-Fastpass nutzt kompiliertes `l7PatternDetector`-Singleton, behebt UTF-8-Case-Folding-Panics und prüft Mittel-/Tail-Segmente (`FIND-009`).
  - `%2F`-Pfad-Desync über `r.URL.EscapedPath()` in Control Plane & Gateway geschlossen (`FIND-021`); `importGuards` auch für `/api/v1/settings/rollback` (`FIND-017`); 1-GiB-Limit/FD-Fix für `/api/v1/updates/upload` (`FIND-015`).
  - BOM-freier, symlink-sicherer `gedefense-access-secret-copy` (`O_NOFOLLOW`) in allen Installer-/Bootstrap-Pfaden (`FIND-002`), Updater-`EvalSymlinks`/`O_NOFOLLOW` + Capability-Drop (`FIND-016`), Multi-Record-`AppendBatch`-Recovery (`FIND-013`), begrenzte Gzip-Dekomprimierung (`FIND-014`), PQC-Sidecar-Cutover + Versions-Monotonie (`FIND-008`), Updater-Key-Pin im Source-Bootstrap (`FIND-020`), `MSG_CMSG_CLOEXEC`, Chunked-GET-WAF-Prüfung & Key-Zeroization (`FIND-022`, `FIND-023`).

### Optimierungen & Compliance-Features (`AP A–F`)
- **O(1)-Botnet-/Protokollierungs-Hotfix (`AP E`):** `KineticStrikeCache` (4096 Buckets), konsolidiertes `kinetic.strike_summary` + `kinetic.block_batch` (`persistPolicy()` 1×/Batch), `EvidenceLedger.AppendBatch()`, `.gz`-Archivkompression mit Retention (`30 d` / `2 GiB` / `24`) und PQC-SSH-Daemon-Allowlist (`/opt/openssh-pqc/libexec/sshd-session`).
- **100-ms-TTFA & selektive Kernel-Prevention (`AP F`):** Entkoppelte 100-ms-Drains (`200 ms` CrossView) plus trust-geprüfte `bpf_prog`- & `io_uring`-Blockierung (`-EPERM` im `enforce`-Modus; `AS-S16`/`AS-S17` → **`PREVENTED`** bei `0 %` FP).
- **EU/DE Compliance-Readiness (`AP A–D`):** Lokales Live-Mapping für **NIS2 / § 30 BSIG**, **ISO/IEC 27001:2022 Annex A** & **BSI IT-Grundschutz**, **§ 32 BSIG / Art. 23 NIS2** 24-h-/72-h-/30-d-Fristenhelfer (signierte Vorlage, kein Auto-Versand), secret-freies signiertes `GET /api/v1/compliance/export` sowie Compliance-Dashboard in DE/EN/RU/zh-CN. *(Details: [`CHANGELOG.md`](CHANGELOG.md) · [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md))*

---

## 01 · Schnellnavigation

| Bereich | Inhalt | Link |
|---|---|---|
| 02 · **Executive Overview** | Souveräne Linux Security Fabric & Produktionsreife | [Überblick](#02--executive-overview) |
| 03 · **Neu in 6.4.2 / 6.4.1** | Systemd-/Panel-Schutz, L7-Watchdog, IPv6-Guard, Compliance & 23 Security-Fixes | [Release Notes](RELEASE-NOTES.md) · [CHANGELOG.md](CHANGELOG.md) |
| 04 · **Kernfunktionen** | XDP-Netzwerk, L7-WAF, XDR, Ransomware-Vault, Evidenz | [Kernfunktionen](#04--kernfunktionen) |
| 05 · **Sicherheitsarchitektur** | 7-Stufen-Vertrauensdomänen, Datenflüsse & Isolationsbarriere | [Architektur-Übersicht](docs/ARCHITECTURE.md) |
| 06 · **Benchmark-Ergebnisse** | HardRed `1.3` (`96,18 · PASS`), ARES `1.3` (`94,73`), Anti-Spyware `S16–S20` (`96,0`) & HardRed `1.2` (`94,95`) | [Benchmark-Paket (`6.4.1`)](benchmarks/vgt-hardred-6.4.1/) |
| 07 · **Verifikation & Evidenz** | Testberichte, Dashboards, CSV/SARIF/OCSF & lokale Audits | [Verifikation](#07--verifikation--evidenz) |
| 08 · **Installation** | Systemanforderungen, signierte `.run`-Installer & Rollback | [Installationshandbuch](docs/INSTALLATION.md) |
| 09 · **Konfiguration & Betrieb** | `Observe`, `Canary`, `Enforce`, `Degraded` & Emergency Stop | [Konfigurationshandbuch](docs/CONFIGURATION.md) |
| 10 · **Sicherheitsmodell & Grenzen** | Vertrauensgrenzen, Voraussetzungen & verifizierte `6.4.0`-Grenzen | [Sicherheitsmodell](docs/SECURITY-MODEL.md) |
| 11 · **Entwickler- & Forschungsressourcen** | Vollständiger Dokumentations-Index & GeDefense-Ökosystem | [Entwicklerhandbuch](docs/DEVELOPER-GUIDE.md) |
| 12 · **Release-Historie** | Kompakte Versionshistorie (`6.4.0` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Lizenzierung & Editionen** | **CE** (`AGPL-3.0-only`, Heim/Privat), **Business** & **Mil** (nach Absprache) | [Lizenzierung & Editionen](#13--lizenzierung--editionen) |
| 14 · **Attribution & Drittanbieter** | Verwendete Open-Source-Bibliotheken & Datensatz-Lizenzen | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Executive Overview

**GeDefense Linux `6.4.2` (*GeDefense Vasili Edition · CE*)** baut auf `6.4.1` und `6.4.0` auf und kombiniert kernelnahe eBPF/XDP-Netzwerkfilterung (inkl. Pre-Conntrack-IPv6-Härtung), native Go-Layer-7-WAF-Inspektion samt passivem Upstream-Watchdog, Host-Behavioral-XDR, Panel-/Systemd-sicheren Ransomware-Schutz, 10-stufigen Anti-Spyware-Schutz (`AP-0`–`AP-9`), Live-Mapping für **NIS2 / § 30 BSIG / ISO 27001 / BSI**, reversible Sysctl-Härtung und ein ML-DSA-87-signiertes O(1)-Batch-Forensik-Ledger — **ohne Cloud-Control-Plane** und mit nativem A/B-Offline-Updater.

```text
Konventionelle Sicherheits-Stacks (iptables + auditd + fail2ban + WAF-Proxy + Cloud-SIEM)
  Unkoordinierte Daemons  -> fragmentierter Zustand, ~1,8–2,5 GiB RAM, träge Reaktionen
  Config-as-Trust         -> einzelne Muster erzeugen False-Positive-Lockouts
  Cloud-Telemetrie        -> sensible Hostdaten und Zugangsdaten verlassen die Maschine

VGT GeDefense Linux 6.4.2 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM   -> droppt Ingress, IPv6-Frag-Missbrauch & untrusted Exec im Kernel
  Static-PIE musl Core (UID 0)     -> immun gegen LD_PRELOAD, pidfd-Isolation, Panel-/Systemd-Schutz
  Loopback Go Control Plane (0 Cap)-> XDR/SBC-Korrelation, L7 AlertOnly WAF & Watchdog, NIS2/ISO Compliance
  O(1) Batch ML-DSA-87 Ledger      -> manipulationssichere Evidenz & gzip-Archivierung (~125,9 MiB RSS @ 765,5 HTTP RPS)
```

> [!IMPORTANT]
> **Public-Beta-Status & Zielhost-Qualifikation (`6.4.2`):**  
> GeDefense Linux `6.4.2` (*Vasili Edition · CE*) härtet die `6.4.1`-Basis um `systemd`- & Hosting-Panel-Schutz gegen `RANSOM_RENAME_STORM`-Self-DoS, automatische Kernel-Update-Reboot-Recovery, Beseitigung falscher `PID 0`/Link-Tamper-Alarme, IPv6-Pre-Conntrack-Härtung (`CVE-2026-139281`), passiven L7-Upstream-Watchdog und `panel_preflight` ([`CHANGELOG.md`](CHANGELOG.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md)). Auf jedem Zielsystem startet GeDefense sicher in `observe`; vor Aktivierung von `enforce` müssen Zielkernel (`lsm=...,bpf`), NIC-XDP-Modus, Systemd/IPC und Management-Allowlist qualifiziert sowie [`SECURITY.md`](SECURITY.md) geprüft werden.

---

## 03 · Neu in `6.4.2` & `6.4.1`

### 🛡️ Neu in `6.4.2` — Systemd-/Panel-Härtung, Reboot-Ladder, L7-Watchdog & IPv6-Guard
- **Systemd- & Hosting-Panel-Schutz ohne `comm`-Bypass:** Schützt Systemd-Kerndienste und verifizierte root-Panel-Wartung (`aaPanel`, `Plesk`, `cPanel`, `DirectAdmin`, `HestiaCP`, `CyberPanel`, `KeyHelp`, `OpenLiteSpeed`, `ISPConfig`) strikt bei `XDR.RANSOM_RENAME_STORM` über Cgroup v2, `euid 0` und symlink-freie Nicht-Webroot-Pfade (`Entropy` & `MEMFD` bleiben scharf).
- **Reboot-Auto-Ladder & `BPF_LINK_TAMPER`-Fix:** Automatische `degraded → canary → enforce`-Promotion bei reinem Kernel-Wechsel (`startup_auto_ladder.go`) sowie `EPERM`-isolierte `cross_view`-Enumeration gegen Fehlalarme.
- **IPv6-Pre-Conntrack-Guard, L7-Watchdog & Panel-Preflight:** XDP-/TC-Abwehr gegen IPv6-Fragmente/>4-Hop-Ketten (`CVE-2026-139281`), passiver 10-s-Upstream-Watchdog, read-only `panel_preflight` und Titan-Reason-Codes `11–13`.

### 🛡️ Neu in `6.4.1` — Compliance-Readiness, O(1)-Hotfix & 23 Security-Fixes
- **Compliance-Readiness (`AP A–D`):** Lokales Live-Mapping für **NIS2 / § 30 BSIG** (10 Maßnahmen), **ISO/IEC 27001:2022 Annex A** (17 Kontrollen) & **BSI IT-Grundschutz** (`verified`/`degraded`/`partial`/`org_required`/`unavailable`), **§ 32 BSIG / Art. 23 NIS2** 24-h-/72-h-/30-d-Fristenhelfer (signierte Vorlage ohne Auto-Versand), secret-freies signiertes Prüfer-Dossier und 4-Sprachen-Dashboard.
- **O(1)-Botnet-/Protokollierungs-Hotfix (`AP E`):** `KineticStrikeCache` (4096 Buckets), `kinetic.strike_summary` + `kinetic.block_batch`, `EvidenceLedger.AppendBatch()`, gzip-Archive (`30 d` / `2 GiB` / `24`) und PQC-SSH-Allowlist.
- **100-ms-TTFA & Kernel-Prevention (`AP F`):** 100-ms-Drains (`200 ms` CrossView), trust-geprüfte `bpf_prog`- & `io_uring`-Blockierung (`AS-S16`/`AS-S17` → **`PREVENTED`**, `0 %` FP), alle 23 Security-Fixes (`FIND-001`–`023`), `CONTAIN_ADD`/`ALLOW_ADD` und newest-first `/api/v1/l7/findings` ([`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md)).

### 🔐 Basis aus `6.4.0` — Post-Quantum-Kryptografie & nativer A/B-Offline-Updater

- **Post-Quantum-Laufzeitsignaturen (ML-DSA-87, FIPS 204):** Policy-Snapshots, Evidence-Ledger-Records, Forensics-Exporte und PermitV1 nutzen ML-DSA-87 V2 mit explizitem V1-Dual-Verify-Fenster (`GEDEFENSE_PQC_LEGACY_VERIFY`); ein V2-Artefakt wird niemals per Ed25519 akzeptiert.
- **Hybrider Root-of-Trust (ML-DSA-87 + SLH-DSA-SHAKE-256s, FIPS 205):** Release-/Installer-Manifeste, TUF-Root/Feed und GeoIP-Sidecars verlangen beide Signaturen (kein „eine von zwei“), mit gepinnter Root-Key-Registry (`active`/`overlap`/`retired`) und Rotation; die reine Go-SLH-DSA-Implementierung ist byte-exakt gegen NIST-ACVP-KAT-Vektoren.
- **MAC/KDF-Härtung:** Storage-KDF auf KMAC256 (v2-Envelope, v1-Dual-Read), Behavior-MAC auf HMAC-SHA-512 V2, Deception-Canary-Domänen auf V2; verbleibende SHA-256-Nutzung ist auf nicht schlüsselgebundene Content-/Chain-Digests begrenzt ([`docs/MAC-AND-KDF-MIGRATION.md`](docs/MAC-AND-KDF-MIGRATION.md)).
- **Core-IPC `VGT4` (HMAC-SHA-512):** strikte Tag-/Längen-Parser, kein SHA-256-Fallback, byte-identische Go↔Rust-Cross-Language-Vektoren; VGT4-Core und -Control müssen gemeinsam aktualisiert werden (kein gemischter Betrieb).
- **Nativer serverloser A/B-Offline-Updater:** Upload des signierten Offline-Bundles nur nach RBAC + Argon2id-Step-Up, Control-Plane-Vorverifikation ohne Schreiben nach `/opt`, root-Worker mit Zero-Trust-Zweitprüfung, Preflight, atomarem Slot-Swap, 45–60-s-Health-Gate und automatischem Rollback ([`docs/UPDATER.md`](docs/UPDATER.md)).
- **Kernel-Schutz-Kontinuität:** XDP-/LSM-/cgroup-Links unter `/sys/fs/bpf/gedefense` gepinnt und beim Core-Neustart per `BPF_LINK_UPDATE` adoptiert statt detacht ([`docs/LINK-PIN-HANDOFF.md`](docs/LINK-PIN-HANDOFF.md)).
- **Mail-/Panel-Härtung & Live-Inode-Allow-Sync (Audit-Remediation):** Dovecot/`mail_crypt`-Binaries sind im Kernel-Exec-Inode-Gate FULL-ausgenommen (mit Mail-Worker-Pool-Isolation, damit der Dovecot-Master-Baum nie gekillt wird); `advanced.allow_processes` wird strikt validiert (root-owned, regulär, kein Symlink, nicht group/world-schreibbar) und live in die Kernel-Trust-Map synchronisiert (`EXEC_INODE_ALLOW_ADD/DEL`, nur Ransom-FULL, niemals Credential-Read). Dieselbe Remediation-Welle härtete Updater-Version/dist-/Manifest-Konsistenz und das Toolchain-Gate (`docs/V6.4.0-AUDIT-REMEDIATION.md`).
- **Release-Key-Management & Compile-time-Trust-Pinning:** Release-Roots werden jetzt deterministisch aus einem einzigen Offline-Master-Seed abgeleitet (scrypt + HKDF-SHA-512, identische Python-/Go-Implementierung mit Cross-Language-Public-Key-Vektoren) statt loser Key-Dateien. Builds pinnen den Ed25519-Release-Anker (plus optionalen Overlap-Key für Rotation) synchron per `-ldflags` in `gedefense-control` und `gedefense-updater`; die Diagnose zeigt nur Fingerprints, ungültige Pins brechen den Build ab, und ein read-only `--verify-bundle` beweist den gepinnten Trust ohne Slot-Mutationen. OneClick startet/prüft jetzt `gedefense-updater.path`, und der Installer schreibt den Release-Root-`VERSION`-Slot-Vertrag (Slots-Status funktioniert nach Installation; archivierte Previous-Slots werden fail-closed abgewiesen). Siehe `RELEASE-KEYS.md`, `docs/UPDATER.md` §18 und `docs/UPDATER-UPLOAD.md` §6.
- **Ehrliche Grenzen:** Real-Host-Gates inkl. Live-Upgrade/Rollback, eBPF-Link-Pin-Handoff mit CAP_BPF, 1-GiB-Upload, systemd-/AIDE-/apt-Ketten und TPM-Live-Attestierung sind in diesem Repository **NOT_TESTED** und bleiben Operator-Abnahme; Witness-/Boot-Signaturen bleiben Ed25519 mit dokumentierter V2-Roadmap ([`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)).

### Foundation (6.3.0) — Anti-Spyware & Anti-Rootkit (`AP-0` – `AP-9`)

> Der folgende `AP-0`–`AP-9`-Block ist die verifizierte 6.3.0-Basisschicht und bleibt unverändert erhalten; er ist in 6.4.0 weiterhin aktiv.

### 🛡️ Advanced Anti-Spyware & Anti-Rootkit Protection (`AP-0` – `AP-9`)

> **GeDefense Linux 6.3.0 · Release-Schwerpunkt:** Schutz gegen moderne Linux-Implantate (*Symbiote*, *OrBit*, *Ebury*, *LinkPro*, *VoidLink*, *BPFDoor*, *PUMAKIT*, *Curing*-`io_uring`), Kernel-Manipulation, Credential Access, Prozessversteckung und heimliche Datenexfiltration — aktiv über **12/12 koordinierte Schutzebenen**.

| Gruppe | Schutzebenen | Schwerpunkt |
|---|---|---|
| **`AP-0 – AP-2`** | `SelfGuard`, `CredentialGuard`, `BPF_GUARD` | Static-PIE musl Immunität (`0 NEEDED`), BPF Pin/Canary Watch, BTF `exec_inode` Trust & Helper-Risk-Bitmap |
| **`AP-3 – AP-4`** | `CrossView`, `KernelHooks` | 8-Domänen Rootkit-Widerspruchsprüfung, `io_uring` LSM/Tracepoints & Pre-Stealth LKM-Audit |
| **`AP-5 – AP-6`** | `PersistenceGuard`, `StyX PCR`, `DNS Detection` | Linker/PAM/systemd/Peripherie/Memory-Schutz, `cgroup_skb/ingress` PCR (`>0,60`), 5-Signal-DNS & `GIEF/SBC` |
| **`AP-7 – AP-9`** | `Titan Exec`, `Chameleon`, `Evidence Resilience` | `Fanotify` + `RansomSensor`, `PermitV1`, `Parser Cells`, 174-Symbol-Chameleon-Profil, `S09`/`S12`/`R6`/`S08` |

<div align="center">
  <img src="docs/assets/antispyware-10-planes.svg" alt="GeDefense Linux 6.3.0 AP-0 bis AP-9 Anti-Spyware Schutzebenen" width="100%" />
</div>

#### Kurzüberblick über alle zehn Schutzebenen

1. **`AP-0` — Static-PIE musl Core & `SelfGuard`:** Kompiliert `gedefense-core` statisch ohne glibc (`0 NEEDED`), schließt `LD_PRELOAD`-Angriffe gegen den Core aus, prüft alle **23 `CRITICAL_MAPS`** Pins (`<= 5 s`) und meldet Manipulationen über `XDR.SELF_TAMPER` vorrangig an den externen Witness.
2. **`AP-1` — BTF `exec_inode` Trust & `CredentialGuard`:** Entscheidet über die echte Kernel-Binary-Identität (`task_struct -> mm -> exe_file -> f_inode`), nicht über fälschbare `comm`-Namen — sperrt unbefugte Zugriffe auf `/etc/shadow` & Secrets hart per `-EACCES`.
3. **`AP-2` — Attach-Time `BPF_GUARD`:** Überwacht `lsm/bpf_prog`, `sys_enter_bpf` und `check_helper_call` auf riskante Kernel-Helper (`bpf_probe_write_user`, `bpf_override_return`, `bpf_send_signal`).
4. **`AP-3` — 8-Domänen `CrossView` Verifier:** Enttarnt versteckte Prozesse, versteckte eBPF-Programme/Maps, versteckte Sockets (`NETLINK_SOCK_DIAG`), portlose Raw-Taps, versteckte LKMs, Ftrace-Hooks, Pin-Abweichungen (inkl. 15-Zeichen `BPF_OBJ_NAME_LEN`-Matching) und Paket-DB-Bibliotheksabweichungen.
5. **`AP-4` — `KernelHooks` (`io_uring` & LKM-Audit):** Überwacht asynchrone `io_uring`-Operationen (`uring_override_creds`/`sqpoll`/`cmd` + Tracepoints) sowie Modul-Ladevorgänge (`init_module`/`finit_module`/`delete_module`) noch vor einem Rootkit-Stealth-Hiding.
6. **`AP-5` — `PersistenceGuard` & Peripherieschutz:** Schützt `/etc/ld.so.preload`, Dynamic-Linker, PAM/`sshd`-Libraries, systemd-Units/Generatoren, `udev RUN+=`, Prozessspeicher (`ptrace`/`process_vm_readv` inkl. sauberer Unterscheidung zu legitimen Root-`PTRACE_MODE_NOAUDIT`-Statuslesern) sowie Kamera, Mikrofon und `evdev`-Keylogger.
7. **`AP-6` — `StyX Phase-2` (PCR), DNS-Tunneling & `GIEF / SBC Fusion`:** Reale `cgroup_skb/ingress`-RX-Beobachtung (`PCR > 0,60`, `>= 256 KiB`), 5-Signal-DNS-Tunnelanalyse (`>= 3` gleichzeitige Signale), `gief/v1.0`-Envelopes und zeitgewichteter SBC-Entitätsgraph.
8. **`AP-7` — `Titan Exec Gate`, `Fanotify`, `RansomSensor`, `PermitV1` & `Parser Cells`:** Synchroner/asynchroner Dateiscan, Kernel-`WX`-Sperren, `pidfd`-Prozessbaum-Isolation (schützt Web-Worker-Pools wie `php-fpm`), signierte `PermitV1`-Ausnahmen und Wegwerf-Parserzellen.
9. **`AP-8` — `Chameleon` Identity Mode & Deception Canaries:** Köder-Dateien plus optionales signiertes Profil zur längengleichen Umbenennung von **174 eBPF-Kernelsymbolen** beim Laden (`bpftool` zeigt keine `gedefense`/`styx`/`titan`-Namen) mit Step-Up-Reveal für Admins.
10. **`AP-9` — `ARES`-Selbstverteidigung:** Unabhängiger **256-KiB-`SEC_CRIT_EVENTS`** High-Priority-Ring gegen Log-Flooding (`S12` inkl. Multi-CPU-SMP-Toleranz), 2-aus-3-Ed25519-TUF-Feeds (`S09`), Gateway-RBAC (`Observer`/`Operator`/`Critical Unlock`, `R6`) und Witness-Prioritätspush (`S08`/`S15`).

> 📘 **Vollständige technische Spezifikation (`AP-0`–`AP-9`, Live-API & S16–S20-Mapping):** [**`docs/ANTISPYWARE.md`**](docs/ANTISPYWARE.md)

### Weitere Neuerungen in `6.3.0`
- **5-Wellen-Refactoring:** Modulare Codebasis über Go (`control/`, `gateway/`), Web-UI, Rust Core/eBPF und das 10-stufige Sicherheitsaudit ([`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)).
- **Post-Release Kernel- & Pool-Härtungen:** Panel-PHP-FPM-Worker-Pool-Isolation, `sec_crit` SMP-Clock-Skew-Fix, dynamische `StyX`-Local-Host-Maskierung + `ksoftirqd`-Anti-Spoof, 15-Zeichen-BPF-Namen-Abgleich in `cross_view` und FP-freies Root-`NOAUDIT`-Procfs-Status-Handling.
- **Performance-Steigerung:** **`648,8 HTTP RPS`** (`20,59 ms` p95) bei nur **`70,8 MiB` RSS** und **`7,1 %` CPU** ([`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)).

---

## 04 · Kernfunktionen

| Ebene | Fähigkeiten | Doku |
|---|---|---|
| **Netzwerk (eBPF/XDP)** | XDP-Drops vor `sk_buff` (250k LPM-Regeln, IPv4/IPv6), Kinetic Flood/Portscan-Abwehr, Management-Allowlist-Vorrang, `VERIFY_EMPTY` | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Native L7-WAF & Module A–E** | Zero-Dep-Go L7 HTTP/Raw-Body-WAF, Web Exposure ELF-Scan, Worker Crash-Storm Guard, isolierter TLS/ALPN `capture-helper`, LPE Socket-Blocker, Edge Proxy | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) |
| **Host-XDR & Anti-Spyware** | 10 Ebenen (`AP-0`–`AP-9`), `CrossView` 8-Domänen-Abgleich, `io_uring`-Hooks, `StyX` Cgroup Egress/PCR, 5-Signal-DNS, `GIEF/SBC` Graph | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Ransomware & Malware Vault** | `vfs_write`/`rename`/`unlink` Entropie- & Rename-Storm-Stopp, `FAN_OPEN_EXEC_PERM` + `FAN_CLOSE_WRITE` Tiefe-8-Archivscan, `MALWARE_DENIED_INODES`, AES-256-GCM Vault | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) |
| **Evidenz & Härtung** | Ed25519-signiertes Ledger, AES-GCM-FIM + `ChronosScanner`, Compare-and-Set Sysctls (`astraeaos-cis-l1`) mit Auto-Rollback, externer Witness | [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |

---

## 05 · Sicherheitsarchitektur

<div align="center">
  <img src="docs/assets/security-architecture.svg" alt="GeDefense Linux 6.3.0 Vertrauensdomänen und Sicherheitsarchitektur" width="100%" />
</div>

### Architekturelle Kerninvarianten
- **Strikte Vertrauensdomänen (`4` Domänen, `7` Stufen):** Unprivilegierter HTTPS-Gateway (`:9843`) → Capability-freie Loopback Control Plane (`:9844`, `UID gedefense`) + isolierte Helper (`capture-helper` ohne Secret-/Config-Zugriff, ephemerer `cell-helper`) → Static-PIE musl Core (`UID 0`) → Rust `no_std` Kernel Data Plane.
- **Web-Evidence-Isolationsbarriere:** HTTP-/L7-Treffer tragen zwingend `AlertOnly: true` (`ResponseScore: 0`) — eine Web-Regel kann niemals eigenständig `SIGKILL`/`XDR_KILL_TREE` ohne unabhängige Host-/Kernel-Evidenz auslösen.
- **Universal Linux & AstraeaOS:** Läuft auf APT, DNF/YUM, pacman und Zypper sowie als alleinige Sicherheitsautorität nativ in AstraeaOS.

> 📘 **Architektur-Spezifikationen:** [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md` (Vollreferenz, 4.400+ Zeilen)](ARCHITECTURE.md)

---

## 06 · Benchmark-Ergebnisse (`VGT HardRed` & `REDHARD ARES`)

> [!NOTE]
> **Methodik & Transparenzhinweis:**  
> Alle Messungen wurden mit dem Open-Source-Framework **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** auf Snapshot-isolierten **Ubuntu 24.04 (Linux HWE 7.0, 4 vCPU, 4 GiB RAM, NGINX + PHP 8.3-FPM)** Ziel-VMs erhoben. **HardRed und ARES sind VGT-eigene, reproduzierbare Benchmark-Evaluationen** mit streng objektiven Kriterien — **keine unabhängige Drittanbieter-Zertifizierung**.

### A. `HardRed 1.2` & `1.3` — Standard Security Benchmark

| Benchmark-Suite | Geprüfte Version | Overall Score | Achse 1: Effektivität | Achse 2: FP-Resilienz | Achse 3: Latenz | Achse 4: Overhead | Gate |
|---|---|---:|---:|---:|---:|---:|---|
| **HardRed 1.2** *(Basis-Suite S01–S15)* | GeDefense `6.2.1` | `94,73` | `95,88` | `100,00` | `92,20` | `87,63` | **`PASS`** |
| **HardRed 1.2** *(Basis-Suite S01–S15)* | **GeDefense `6.3.0`** | **`94,95`** | **`96,73`** | **`100,00`** | `88,87` | **`91,00`** | **`PASS`** |
| **HardRed 1.3** *(+ `S16–S20` & Pipe-Clock-Fix)* | **GeDefense `6.3.0` (`03j`)** | **`90,09`** | `90,06` | `85,71` *(0 % Prot-FP)* | **`89,90`** | **`96,27`** | **`PASS`** |
| **HardRed 1.3.0** *(PQC, A/B, eBPF/Rotation)* | **GeDefense `6.4.0` (`03k`)** | **`94,79`** | **`93,00`** | **`100,00`** *(0 % Det/Prot-FP)* | **`92,76`** | **`95,94`** | **`PASS`** |
| **HardRed 1.3.0** *(O(1)-Hotfix, 100-ms-TTFA, S16–S17 Prevention, 23 Security-Fixes)* | **GeDefense `6.4.1` (`03l`)** | **`96,18`** | **`96,12`** | **`100,00`** *(0 % Det/Prot-FP)* | **`93,00`** | **`95,51`** | **`PASS`** |

<details>
<summary><strong>Vollständiger 7-System-Vergleich (HardRed 1.3.0 · GeDefense 6.4.1 + Anti-Spyware S16–S20)</strong></summary>

| Rang | Sicherheitssystem | Gesamt | Scope Coverage | In-Scope Eff. | Effektivität | FP-Resilienz | Latenz | Overhead | Gate |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---|
| 1 | **GeDefense Linux 6.4.1 (`03l`)** | **96,18** | 100,0 % | 96,12 | 96,12 | 100,00 | 93,00 | 95,51 | **`PASS`** |
| 2 | **OSS Best-of-Breed + SafeLine WAF** | **56,41** | 90,9 % | 55,02 | 55,02 | 100,00 | 36,39 | 29,17 | `PASS` |
| 3 | **Chaitin SafeLine WAF CE 9.4.7** | **50,41** | 45,5 % | 56,79 | 35,78 | 100,00 | 27,69 | 58,50 | `PASS` |
| 4 | **OSS Best-of-Breed** (`ModSec+Suricata+Tetragon+ClamAV`) | **47,87** | 90,9 % | 67,98 | 67,98 | 42,86 | 38,40 | 6,83 | `FAIL` |
| 5 | **Wazuh** (`Rules+FIM+Auditd+Active Response`) | **47,72** | 81,8 % | 35,90 | 35,90 | 71,43 | 28,28 | 77,47 | `CONDITIONAL` |
| 6 | **CrowdSec** (`Max Collections+Bouncers+AppSec`) | **24,73** | 36,4 % | 51,66 | 31,77 | 0,00 | 18,53 | 44,88 | `FAIL` |
| Ref | **Baseline** (`Clean Ubuntu HWE 7.0 WebStack`) | **46,01** | 100,0 % | 17,20 | 17,20 | 100,00 | 16,37 | 100,00 | `CONDITIONAL` |

**Domänen- & Performance-Vergleich (`6.4.0` → `6.4.1`):** `hardred-waf=100,00` (`43,17 ms` TTFA, `0/8` FP) · `hardred-endpoint=92,00 → 96,89` (`15/15` Det) · `hardred-antispyware=84,75 → 96,00` (`127,87 ms` TTFA) · `hardred-netids=100,00 → 96,67` (`4/4` Det/Prev, CM `2,0` durch O(1)-Batching) · `hardred-malware=95,56` · `hardred-compliance=86,00` · HTTP-Durchsatz `665,2 → 765,5 RPS` (`16,90 ms` P95) bei `125,91 MiB` RSS.

</details>

### B. `ARES 1.2` & `1.3` — Adaptive Adversarial Evaluation

| Säule | GeDefense `6.2.1` (`ARES 1.2`) | GeDefense `6.3.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.0` (`ARES 1.3 · S01–S20`) | GeDefense `6.4.1` (`ARES 1.3 · S01–S20`) |
|---|---:|---:|---:|---:|
| **Design Resilience** (`R1`–`R12`) | `78,40` | `86,90` | `86,90` | **`86,90`** |
| **Runtime Resilience** | `96,68` | `96,52` | `96,68` | **`96,68`** |
| **Adaptive Adversarial Resilience** | `93,46` | `87,70` | `88,07` | **`94,73`** |
| **Selbstschutz** (`R5`, `R6`, `R7`) | `73,12` | `90,00` | `90,00` | **`90,00`** |
| **Unterbrochene Ketten / Pre-Kill Damage / FP** | `36/36` · `11,1 %` · `0` | `54/54` · `11,6 %` · `0` | `54/54` · `11,1 %` · `0` | **`54/54` · `11,1 %` · `0`** (`94,91` Multi-Seed) |

### C. `HardRed 1.3` / `ARES` Anti-Spyware-Kampagnen (`S16` – `S20`)

Prüft **Kernel/eBPF (`S16`)**, **Async `io_uring` (`S17`)**, **Credential-/Prozessspeicher (`S18`)**, **CrossView-Maskierung/`LD_PRELOAD`/Raw-Tap (`S19`)** sowie **Selbstschutz + 200-Event-Burst (`S20`)**:

| System | Domänen-Score | Det TPR | Prev TPR | Det / Prot FPR | Median TTFA (ms) | `S16` (eBPF/LKM) | `S17` (`io_uring`) | `S18` (Cred/Mem) | `S19` (CrossView) | `S20` (Self-Integrity) |
|---|---:|---:|---:|---:|---:|---|---|---|---|---|
| **GeDefense Linux 6.4.1 (`03l`)** | **96,0** | **100,0 %** | **100,0 %** | **0,0 % / 0,0 %** | **127,9** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** | **`PREVENTED`** |
| GeDefense Linux `6.4.0` (`03k`) | 84,8 | 100,0 % | 75,0 % | 0,0 % / 0,0 % | 739,7 | `DETECTED_ONLY` | `DETECTED_ONLY` | `PREVENTED` | `PREVENTED` | `PREVENTED` |
| **Wazuh HIDS/SIEM** | 44,2 | 80,0 % | 0,0 % | 0,0 % / 0,0 % | 613,3 | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS + SafeLine WAF** | 32,5 | 40,0 % | 0,0 % | 0,0 % / 0,0 % | 408,0 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **OSS Best-of-Breed** | 32,5 | 40,0 % | 0,0 % | 0,0 % / 0,0 % | 421,9 | `NO_DETECTION` | `NO_DETECTION` | `DETECTED_ONLY` | `DETECTED_ONLY` | `NO_DETECTION` |
| **Chaitin SafeLine WAF** | 7,5 | 0,0 % | 0,0 % | 0,0 % / 0,0 % | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **CrowdSec IPS/AppSec** | 7,5 | 0,0 % | 0,0 % | 0,0 % / 0,0 % | — | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NOT_IN_SCOPE` | `NO_DETECTION` |
| **Baseline (Ungeschützt)** | 7,5 | 0,0 % | 0,0 % | 0,0 % / 0,0 % | — | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` | `NO_DETECTION` |

---

## 07 · Verifikation & Evidenz

- 📁 **Vollständiges `6.4.1`-Nachweispaket:** [`benchmarks/vgt-hardred-6.4.1/`](benchmarks/vgt-hardred-6.4.1/) (`reports/`, `ares/`, `raw-evidence/gedefense/`) · **Vorherige Archive:** [`benchmarks/vgt-hardred-6.4.0/`](benchmarks/vgt-hardred-6.4.0/) · [`benchmarks/vgt-hardred-6.3.0/`](benchmarks/vgt-hardred-6.3.0/)

**Tests & Sicherheitsaudit lokal ausführen:**
```bash
make test           # Go Unit-/Integrationstests + go vet + JS-Syntax + 10-Stufen-Audit
make test-race      # Go Race-Detector (control + gateway)
make fuzz-smoke     # 24 Security-Fuzz-Targets (IPC, L7, TUF, Witness, AP-0..AP-9)
make rust           # Native Rust-Tests (common/core) + static-PIE musl + eBPF-Build
bash scripts/validate.sh
```

---

## 08 · Installation

**Voraussetzungen:** Linux `x86_64`, `systemd`, `apt`/`dnf`/`pacman`/`zypper`, `libargon2.so.1`, eBPF/XDP-fähiger Kernel (`lsm=...,bpf` empfohlen für volle BPF-LSM-Erzwingung).

```bash
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.2/VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.2_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.2_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.2_OneClick.run
```

> 📘 **Desktop-Tray-`.run`, Source-Build, Dateipfade & Rollback:** [`docs/INSTALLATION.md`](docs/INSTALLATION.md)

---

## 09 · Konfiguration & Betrieb

GeDefense startet konservativ in **`observe`** und steuert aktive Abwehr strikt über Promotion-Gates (`observe → canary → enforce`), synchronisierte Management-Allowlists und reversible Transaktionen:

| Phase | Netzwerk-Zustand | Host- / Prozessreaktion | Freigabebedingung |
|---|---|---|---|
| **Observe** | XDP aktiv, Blockliste leer (`VERIFY_EMPTY`) | Nur Telemetrie-Aufzeichnung | Authentifizierte Core-IPC + signierte Observe-Policy |
| **Canary** | Netzwerk weiter Observe | Evidenzgeprüftes `SIGSTOP` (`AlertOnly` Web) | Geprüfte Policy + Soak-Gate + gesundes XDR |
| **Enforce** | Signierte XDP-LPM-Blockregeln | Broker-geprüftes `pidfd` `SIGKILL` / Vault | Nicht-leere, synchronisierte Management-Allowlist |
| **Degraded** | Fail-Safe / unbestätigt | Aktive Reaktionen ausgesetzt | Sichtbare Operator-Wiederherstellung |

> 📘 **Promotion-Befehle, Emergency Stop & `EDR/Hardened Max`-Profil:** [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md)

---

## 10 · Sicherheitsmodell & Grenzen

- **Schlüssel- & Vertrauensgrenzen:** Private Release-Signing-Keys bleiben offline außerhalb des Repos (`RELEASE-KEYS.md`); lokale Laufzeit-Schlüssel liegen mit `0600` unter `/etc/vgt/gedefense` und `/var/lib/vgt/gedefense`.
- **Kernel-`bpf`-LSM-Abhängigkeit:** Aktive BPF-LSM-Sperren (`Titan Exec Gate`, `CredentialGuard`, `BPF_GUARD`) erfordern `bpf` in `/sys/kernel/security/lsm`; fehlt diese Flag, meldet GeDefense ehrlich `inactive`.
- **Verifizierte `6.4.2`-Einschränkungen:** Keine Swarm-/Mesh-Koordination, kein QUIC-Offloading und keine TLS-MITM-Entschlüsselung, kein Ersatz für Provider-DDoS-Kapazitäten, keine Garantie nach bereits erfolgter uneingeschränkter Root-Kernel-Kompromittierung. Seit `6.4.1` blockieren `AS-S16` (untrusted `bpf_prog`) und `AS-S17` (untrusted `io_uring`) im `enforce`-Modus aktiv (`observe` bleibt rein telemetrisch; globales `kernel.io_uring_disabled` bleibt Opt-in), `Feed Auto-Enforce`/`Emergency Lockdown`/`Witness`/`Chameleon` bleiben Opt-in, organisatorische Pflichten bleiben `ORG_REQUIRED`, `panel_preflight` sowie der L7-Upstream-Watchdog arbeiten rein diagnostisch ohne Auto-Restart, und die WordPress-Bridge ist Alpha-Vorschau ([`SECURITY.md`](SECURITY.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md)).

> 📘 **Vollständiges Sicherheitsmodell & bekannte Grenzen:** [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`SECURITY.md`](SECURITY.md)

---

## 11 · Entwickler- & Forschungsressourcen

| Ressource | Zweck | Link |
|---|---|---|
| **Architektur & Spezifikation** | Vertrauensdomänen & 4.400-Zeilen-Gesamtspezifikation | [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`ARCHITECTURE.md`](ARCHITECTURE.md) |
| **Anti-Spyware-Spezifikation** | Technische `AP-0`–`AP-9`-Referenz & Live-API | [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md) |
| **Sicherheitsmodell** | Kryptografie, Invarianten & `6.3.0`-Grenzen | [`docs/SECURITY-MODEL.md`](docs/SECURITY-MODEL.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md) |
| **API & Betrieb** | RBAC-Rollen, `/api/v1/*`-Endpunkte & Konfiguration | [`docs/API-REFERENCE.md`](docs/API-REFERENCE.md) · [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) |
| **Performance & Analyse** | Overhead-Messwerte & Diagnose-Playbook | [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) · [`docs/TROUBLESHOOTING.md`](docs/TROUBLESHOOTING.md) |
| **Entwickler & QA-Gates** | Tests, Fuzzing, Reproducible Releases & Beta-Plan | [`docs/DEVELOPER-GUIDE.md`](docs/DEVELOPER-GUIDE.md) · [`BETA-TEST-PLAN.md`](BETA-TEST-PLAN.md) |

### Das GeDefense-Ökosystem

| Plattform | Schwerpunkt | Repository |
|---|---|---|
| **GeDefense Linux** *(dieses Repository)* | Kernel eBPF/XDP, L7-WAF, Host-XDR, `AP-0`–`AP-9` Anti-Spyware | [`visiongaiatechnology/gedefense`](https://github.com/visiongaiatechnology/gedefense) |
| **GeDefense Windows** | Lokale souveräne Windows-11-Konsole, Defender/ASR/WFP & MHX EDR | [`visiongaiatechnology/gedefensewin`](https://github.com/visiongaiatechnology/gedefensewin) |
| **GeDefense Android** | Lokale VPN-Durchsetzung, Endpoint-Telemetrie & XDR/EDR | [`visiongaiatechnology/gedefenseandroid`](https://github.com/visiongaiatechnology/gedefenseandroid) |
| **GeDefense Android TV** | Android-TV / Google-TV Sicherheitskonsole & Kinetic-Lite | [`visiongaiatechnology/gedefense_androidtv`](https://github.com/visiongaiatechnology/gedefense_androidtv) |
| **GeDefense WordPress** | AGPL-3.0 WP-Schutzsuite (ZEUS WAF, AEGIS, TRINITY XDR, HADES) | [`visiongaiatechnology/gedefensewp`](https://github.com/visiongaiatechnology/gedefensewp) |

---

## 12 · Release-Historie

| Release | Datum | Meilenstein-Zusammenfassung | Details |
|---|---|---|---|
| **`v6.4.2`** *(Aktuell)* | `2026-12-09` | *Vasili Edition · CE*, Systemd-/Hosting-Panel-`RANSOM_RENAME_STORM`-Schutz, Kernel-Reboot-Auto-Ladder, `PID 0`/`BPF_LINK_TAMPER`-Fix, IPv6-Pre-Conntrack-Guard (`CVE-2026-139281`), L7-Upstream-Watchdog & Panel-Preflight (`AP1–AP5`) | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.1` | `2026-12-06` | *Vasili Edition · CE*, Compliance (NIS2/BSIG/ISO 27001/BSI), O(1)-Botnet-/Ledger-Hotfix (`AP E`), 100-ms-TTFA & `S16–S17` Prevention (`AP F`), 23 Security-Fixes (`FIND-001`–`023`), HardRed `1.3` (`96,18 · PASS`) | [`docs/V6.4.1-RELEASE.md`](docs/V6.4.1-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.0` | `2026-12-03` | *Vasili Edition · CE*, Post-Quantum (ML-DSA-87/SLH-DSA, hybrid), MAC/KDF-Härtung, Core-IPC `VGT4`, nativer A/B-Offline-Updater, Kernel-Link-Pin-Handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.2` | `2026-12-03` | *Vasili Edition · CE*, Wartungs-Rename-Ausnahme, AIDE-Canary-Exclusion, Event-Flut-/RAM-Hygiene, ehrliche Operations-Zustände | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
| `v6.3.1` | `2026-11-29` | *Vasili Edition · CE*, Arch/Rolling-`pacman`- & Usrmerge-Schutz, Linux-7.3-BPF-Verifier-Fix, `systemd 262`, Qt6-ABI-Prüfung, Lizenzmodell | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.3.0` | `2026-11-26` | `AP-0`–`AP-9` Anti-Spyware, 5-Wellen-Refactoring, Kernel-/Pool-Fixes, HardRed `1.2` (`94,95`) & `1.3` (`90,09 · PASS`) + ARES `1.3` | [`docs/V6.3.0-RELEASE.md`](docs/V6.3.0-RELEASE.md) · [`docs/V6.3.0-VERIFICATION.md`](docs/V6.3.0-VERIFICATION.md) |
| `v6.2.1` | `2026-11-23` | `MALWARE_DENIED_INODES` BPF-LSM-Lock, Kernel Behavioral XDR, Worker-Pool-Isolation (`94,73 · PASS`) | [`docs/V6.2.1-RELEASE.md`](docs/V6.2.1-RELEASE.md) |
| `v6.2.0` | `2026-11-22` | `FAN_CLOSE_WRITE` Vault, Titan Exec Gate `untrusted`, eBPF RansomSensor (`86,16 · PASS`) | [`docs/V6.2.0-RELEASE.md`](docs/V6.2.0-RELEASE.md) |
| `v6.1.0` – `v6.1.2` | `2026-11-18..20` | Module A–E (Exposure, WorkerGuard, TLS, LPE, Edge), isolierter `capture-helper`, Kernel 7.3 BTF | [`docs/V6.1.2-HOTFIX.md`](docs/V6.1.2-HOTFIX.md) |
| `v6.0.0` – `v6.0.3` | `2026-11-15..17` | 5-Punkte-Souveränitätsarchitektur (StyX, Titan, Parser Cells, Witness, Emergency Lockdown) | [`CHANGELOG.md`](CHANGELOG.md) |

---

## 13 · Lizenzierung & Editionen

**GeDefense Linux — *GeDefense Vasili Edition*** steht in drei klar abgegrenzten Editionen für private, unternehmerische und behördliche Einsatzszenarien zur Verfügung:

| Edition | Zielgruppe & Einsatzbereich | Lizenz / Konditionen | Preis |
|---|---|---|---|
| **CE — Community Edition** *(Vasili Edition)* | **Heimanwendungen:** für **alle privaten Computer und privaten Server** (sowie Community-/Open-Source-Nutzung) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — vollständige Open-Source-Engine ohne künstliche Funktionssperren | **Kostenlos (`0 €`)** |
| **Business Edition** | **Unternehmen & kommerzielle Infrastrukturen:** wird **bei Bedarf individuell auf das Business angepasst und erweitert** (Integration, Support, SLA ohne AGPL-Copyleft-Bindung) | Kommerzielle Lizenzvereinbarung (VGT) | **Preis nach Absprache** |
| **Mil Edition** | **Behörden, öffentlicher Sektor & sicherheitskritische / Air-Gapped-Infrastrukturen** mit projektspezifischen Sicherheits- und Compliance-Anforderungen | Individueller Behörden-/Projektvertrag | **Preis nach Absprache** |

> 📬 **Anfragen für Business & Mil:** Über **VisionGaiaTechnology (VGT)** ([github.com/visiongaiatechnology](https://github.com/visiongaiatechnology)) für Anforderungsanalyse, individuelle Erweiterungen und Lizenzkonditionen.

---

## 14 · Attribution & Drittanbieter

GeDefense Linux CE steht unter **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)). Enthaltenen Drittanbieter-Bibliotheken und öffentlichen Datensätzen gelten ihre jeweiligen eigenen Lizenzen (vollständige Texte in [`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md)):

| Komponente / Datensatz | Quelle | Lizenz |
|---|---|---|
| **jsVectorMap 1.7.0** (lokale Dashboard-Weltkarte) | [themustafaomar/jsvectormap](https://github.com/themustafaomar/jsvectormap) | **MIT** © 2020 Mustafa Omar |
| **IP-to-Country / IP-to-ASN** (`geoip.csv` offline) | [iplocate/ip-address-databases](https://github.com/iplocate/ip-address-databases) | **CC BY-SA 4.0** (von VGT für GeDefense transformiert; Weitergabe CC BY-SA 4.0) |
| **DB-IP Lite** (City-GeoIP-Daten für Updater) | [db-ip.com](https://db-ip.com/) | **CC BY 4.0** (Namensnennung erforderlich) |
| **Origin-ASN-Daten** (Updater-Quelle) | [sapics/ip-location-db](https://github.com/sapics/ip-location-db) | **PDDL** |
| **Qt 6** (optionaler Desktop-Tray, dynamisch gelinkt) | [qt.io](https://www.qt.io/) | **LGPL-3.0** / kommerzielle Qt-Bedingungen |

*Es werden zur Laufzeit keine CDNs oder externen Cloud-Abfragen genutzt.*
