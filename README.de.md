<div align="center">

<img width="320" alt="GeDefense Linux 6.4.5 — GeDefense Vasili Edition (Community Edition · CE)" src="docs/assets/vasiliedit.png" />

# VGT GeDefense Linux `6.4.5` (Public Beta) — *GeDefense Vasili Edition (Community Edition · CE)*
### Souveräne lokale Linux Security Fabric & Anti-Spyware Defense — Your Entenprise System

[![License](https://img.shields.io/badge/License-AGPL--3.0--only-blue?style=for-the-badge)](https://www.gnu.org/licenses/agpl-3.0)
[![Version](https://img.shields.io/badge/Version-6.4.5-orange?style=for-the-badge)](RELEASE-NOTES.md)
[![Edition](https://img.shields.io/badge/Edition-Vasili_Edition_%C2%B7_CE-ff6f61?style=for-the-badge)](#13--lizenzierung--editionen)
[![Status](https://img.shields.io/badge/Status-Public_Beta_v6.4.5_(Live--Getestet)-yellow?style=for-the-badge)](BETA-TEST-PLAN.md)
[![Platform](https://img.shields.io/badge/Platform-Linux_x86__64-lightgrey?style=for-the-badge&logo=linux)](docs/INSTALLATION.md)
[![Data Plane](https://img.shields.io/badge/Data_Plane-Rust_eBPF%2FXDP%2FLSM-red?style=for-the-badge&logo=rust)](docs/ARCHITECTURE.md)
[![Control Plane](https://img.shields.io/badge/Control_Plane-Go_1.27-00ADD8?style=for-the-badge&logo=go)](docs/ARCHITECTURE.md)
[![Core](https://img.shields.io/badge/Core-Static--PIE_musl-blueviolet?style=for-the-badge)](docs/ANTISPYWARE.md)
[![Crypto](https://img.shields.io/badge/Crypto-ML--DSA--87%2FSLH--DSA-gold?style=for-the-badge)](CRYPTOGRAPHY.md)
[![HardRed 1.3](https://img.shields.io/badge/VGT_HardRed_1.3-92.00%2F100_PASS-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/)
[![GoTestWAF](https://img.shields.io/badge/GoTestWAF-89.93%25_TP_%7C_0%25_FP-brightgreen?style=for-the-badge)](benchmarks/vgt-hardred-6.4.3/)
[![VGT](https://img.shields.io/badge/VGT-VisionGaiaTechnology-cyan?style=for-the-badge)](https://github.com/visiongaiatechnology)

**KERNELNAHE NETZWERKVERTEIDIGUNG · HOST-XDR · `AP-0`–`AP-9` ANTI-SPYWARE · VERSCHLÜSSELTE EVIDENZ · REVERSIBLE HÄRTUNG · KEINE CLOUD-CONTROL-PLANE**

<img width="260" height="358" alt="Sir Quacksec — VGT" src="https://github.com/user-attachments/assets/1ce4d172-df4f-49a5-aaa1-dd24074b8073" />

<br />

🌐 **Languages / Sprachen / Языки / 语言:**  
[English](README.md) · **Deutsch** · [Русский](README.ru.md) · [中文 (简体)](README.zh.md)

<br />

⬇️ **Offizielle v6.4.5 Installer & Nachweise:**  
[**OneClick-Installer (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run.sha256) · [**Desktop-Tray (`.run`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/GeDefense-6.4.5-Desktop-OneClick.run) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/GeDefense-6.4.5-Desktop-OneClick.run.sha256) · [**A/B-Update (`.tar.gz`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_AB-Update.tar.gz) · [`.sha256`](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_AB-Update.tar.gz.sha256) · [**Quellarchiv (`.zip`)**](https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_Source.zip) · [**Release v6.4.5**](https://github.com/visiongaiatechnology/gedefense/releases/tag/v6.4.5) · [**Benchmarks (`6.4.3`)**](benchmarks/vgt-hardred-6.4.3/)

<br />

<img width="1280" alt="GeDefense: Real Security, Many Feathers" src="https://github.com/user-attachments/assets/dc56735e-b2b2-45c9-a363-97554a92ae0a" />

</div>

---

## 01 · Schnellnavigation

| Bereich | Inhalt | Link |
|---|---|---|
| 02 · **Executive Overview** | Souveräne Linux Security Fabric & Produktionsreife | [Überblick](#02--executive-overview) |
| 03 · **Neu in 6.4.5** | Kumulativ `6.4.3 → 6.4.5`: Kinetic/L7/IPC-Fixes, A/B-Updater-Fix, Go `1.27.5` & Anti-Spyware `S20`/`S21` | [Release Notes](RELEASE-NOTES.md) · [CHANGELOG](CHANGELOG.md) |
| 04 · **Kernfunktionen** | XDP-Netzwerk, L7-WAF, XDR, Ransomware-Vault, Evidenz | [Kernfunktionen](#04--kernfunktionen) |
| 05 · **Sicherheitsarchitektur** | 7-Stufen-Vertrauensdomänen, Datenflüsse & Isolationsbarriere | [Architektur-Übersicht](docs/ARCHITECTURE.md) |
| 06 · **Benchmark-Ergebnisse** | HardRed `1.3` (`92,00 ± 1,40 · PASS`), Disziplin-Sieger & GoTestWAF (`89,93 % TP · 0 % FP`) | [Benchmark-Paket (`6.4.3`)](benchmarks/vgt-hardred-6.4.3/) |
| 07 · **Verifikation & Evidenz** | Testberichte, Dashboards, CSV/SARIF/OCSF & lokale Audits | [Verifikation](#07--verifikation--evidenz) |
| 08 · **Installation** | Systemanforderungen, signierte `.run`-Installer & Rollback | [Installationshandbuch](docs/INSTALLATION.md) |
| 09 · **Konfiguration & Betrieb** | `Observe`, `Canary`, `Enforce`, `Degraded` & Emergency Stop | [Konfigurationshandbuch](docs/CONFIGURATION.md) |
| 10 · **Sicherheitsmodell & Grenzen** | Vertrauensgrenzen, Voraussetzungen & verifizierte `6.4.5`-Grenzen | [Sicherheitsmodell](docs/SECURITY-MODEL.md) |
| 11 · **Entwickler- & Forschungsressourcen** | Vollständiger Dokumentations-Index & GeDefense-Ökosystem | [Entwicklerhandbuch](docs/DEVELOPER-GUIDE.md) |
| 12 · **Release-Historie** | Kompakte Versionshistorie (`6.4.5` → `1.0.0`) | [CHANGELOG.md](CHANGELOG.md) |
| 13 · **Lizenzierung & Editionen** | **CE** (`AGPL-3.0-only`, Heim/Privat), **Business** & **Mil** (nach Absprache) | [Lizenzierung & Editionen](#13--lizenzierung--editionen) |
| 14 · **Attribution & Drittanbieter** | Verwendete Open-Source-Bibliotheken & Datensatz-Lizenzen | [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md) |

---

## 02 · Executive Overview

**GeDefense Linux `6.4.5` (*GeDefense Vasili Edition · CE*)** ist eine **lokal souveräne Linux Security Fabric** — kernelnahe Netzwerkverteidigung per eBPF/XDP, native Go-Layer-7-WAF-Inspektion, Host-Behavioral-XDR, 10-stufiger Anti-Spyware- und Anti-Rootkit-Schutz (`AP-0`–`AP-9`), reversible Sysctl-Härtung (Compare-and-Set) und ein hybrides Post-Quantum-Forensik-Ledger (`ML-DSA-87` + `SLH-DSA`) in einem System — **ohne Cloud-Control-Plane** und mit nativem, serverlosem A/B-Offline-Updater.

```text
Konventionelle Sicherheits-Stacks (iptables + auditd + fail2ban + WAF-Proxy + Cloud-SIEM)
  Unkoordinierte Daemons  -> fragmentierter Zustand, ~1,8–2,5 GiB RAM, träge Reaktionen
  Config-as-Trust         -> einzelne Muster erzeugen False-Positive-Lockouts
  Cloud-Telemetrie        -> sensible Hostdaten und Zugangsdaten verlassen die Maschine

VGT GeDefense Linux 6.4.5 (Vasili Edition · CE)
  Rust no_std eBPF/XDP + BPF-LSM   -> droppt Pakete & blockt unbefugte Syscalls im Kernel
  Static-PIE musl Core (UID 0)     -> immun gegen LD_PRELOAD, pidfd-Isolation, AES-GCM Vault
  Loopback Go Control Plane (0 Cap)-> XDR/SBC-Korrelation, L7 AlertOnly WAF, FIM, TUF-Feeds
  ML-DSA-87 (V2) + AES-GCM Ledger  -> manipulationssichere Evidenz & Rollback (~70,8 MiB RSS)
```

> [!IMPORTANT]
> **Public-Beta-Status (`v6.4.5`) · Nicht extern auditiert · Produktive Live-Erprobung auf VGT-Servern (seit `2026-11-26`):**  
> **GeDefense Linux `6.4.5` (*Vasili Edition · CE*) ist eine aktive Public Beta und wurde NICHT durch ein unabhängiges externes Drittanbieter-Audit geprüft.** Seit **`v6.3.0` (`2026-11-26`, ca. 3 Wochen)** läuft GeDefense fortlaufend auf **mehreren eigenen VGT-Produktivservern** unter realem Traffic (Kernel-eBPF/XDP-Ingress, BPF-LSM `titan_exec`, L7-WAF-Bursts, hybride PQC-A/B-Updates und FIM). Trotz aktivem Live-Einsatz bleibt es **Beta-Software** (keine formell zertifizierte GA-Appliance). Jedes Release liefert kryptografische Provenance (`SHA256SUMS`, SPDX SBOM, signiertes Manifest/Index mit hybriden `ML-DSA-87` + `SLH-DSA`-Signaturen) und bestandene Test-/Audit-Gates. Auf neuen Zielsystemen startet GeDefense sicher in `observe`; vor `enforce` werden Zielkernel (`lsm=...,bpf`), NIC-XDP-Modus und Management-Allowlist geprüft.

---

## 03 · Neu in `6.4.5` (Kumulativ seit `6.4.3`)

> [!IMPORTANT]
> **Wichtiger Upgrade-Hinweis (`<= 6.4.3` → `6.4.5`):** Da die interne Zwischenversion `6.4.4` nicht auf GitHub veröffentlicht wurde, bündelt **`6.4.5` alle Änderungen aus `6.4.4` und `6.4.5`**. Bestehende Installationen bis einschließlich `6.4.3` müssen **einmalig über `VGT_GeDefense_V6_6.4.5_OneClick.run`** aktualisiert werden, bevor der reparierte Web-UI-/A/B-Offline-Updater nutzbar ist (`6.4.3` prüfte noch exakt `go1.27.4`, legte `updates/incoming` nicht an und hatte einen `ReferenceError` in `updates-render.js`). Bei gepinntem `titan_exec=untrusted` vor dem `OneClick`-Upgrade kurz per API auf `observe` umstellen und direkt danach wieder auf `untrusted` setzen.

### 🛡️ Neu in `6.4.5` — Kinetic-/L7-/IPC-Fixes, A/B-Updater-Repair, Go `1.27.5` & `S20`/`S21`

- **Kinetic Unban Reset (`BUG-01`, `6.4.5`):** `DELETE /api/v1/blocks/{id}` löscht neben dem Kernel-Block auch Kinetic-Sliding-Windows, L7-Blockfenster und Backoff-Reputation der entsperrten IP/CIDR (`ResetTargetTracking` + `ClearTargetReputation`).
- **HTTP-L7-WAF → Kinetic-Strike-Korrelation (`BUG-02`, `6.4.5`):** Durchgesetzte HTTP-`403`-WAF-Blocks (ohne `429`) melden an `KineticEngine.IngestL7HTTPBlock`, erhöhen `l7_strikes_total` (`L7.HTTP.WAF_BLOCK`) und eskalieren Wiederholungstäter (`>= 5` in `5m`, `L7.HTTP.REPEATED_BLOCK`).
- **Core-IPC Singleton-Lock & CLI-Guard (`BUG-04` / `CHAIN-001`, `6.4.5`):** `gedefense-core` prüft CLI-Flags (`--help`/`-h`/`--version`, striktes Reject unbekannter Flags) vor dem Start und hält ein exklusives `flock(2)` auf `<socket>.lock`, sodass kein CLI-Aufruf einen laufenden `core.sock` mehr entfernt.
- **Settings-API-Hinweis & Block-Batch-Dedupe (`BUG-05`, `OBS-01`, `6.4.5`):** `PUT /api/v1/settings` verweist bei Modulfeldern klar auf `PUT /api/v1/settings/{module}`; `KineticResponseEngine.ExecuteDecision` überspringt redundante Persists (`ErrAlreadyEnforced`) bei bereits mit vergleichbarer/maximaler TTL erzwungenem Block.
- **A/B-Offline-Updater, Provisioning & `#updates`-UI (aus `6.4.4`):** Toolchain-Prüfung als Mindestversion (`>= expected`) statt exakter Gleichheit (`go`, `node`, `rust`, `rust-ebpf`, `bpf-linker`); `updates/incoming` & `updates-control` (`0700`); `asObject()`/`statusLabel()` in `updates-render.js` beheben `STATUS UNKNOWN`.
- **Anti-Spyware-Härtung (`S20` & `S21`, aus `6.4.4`):** `S21` ergänzt `LOW_SLOW_TAINT` (`LruHashMap`, `4.096` Einträge, `120 s` TTL, `KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`) und Egress-Tainting mit Loopback-Beacon-Korrelation (`XDR.S21.LOWSLOW_BEACON`); `S20` ergänzt einen read-only `O_NOFOLLOW`-Tail-Watcher für `/var/log/syslog` (`XDR.S20.LOG_SATURATION`).
- **Toolchain & Live-Verifikation (`2026-12-20`):** Go-Release-Floor von `go1.27.4` auf **`go1.27.5`** angehoben. VGT-Produktivserver erfolgreich von `6.4.4 → 6.4.5` aktualisiert (6/6 Pflichtchecks PASS: `enforce`, `verified-enforce`, `titan-exec:untrusted`, `attached=0x47f verify_errors=0`, `xdr-baseline.json` 3/3 Match, `gedefense-updater 6.4.5`).

### Vorherige Grundlage (`6.4.3`) — L7-WAF-Überarbeitung, Isolations-Härtung & Hybrid-PQC

- **L7-WAF-Kalibrierung & Multi-Layer-Kanonisierung (`89,93 %` GoTestWAF TP / `0,00 %` FP):** High-Confidence-Detektoren auf `>= 90` kalibriert mit Literal-Prefiltern, Vollbody-Scan ohne 64-KiB-Lücke, `URLPath`-Segment- & Ganzstring-Base64Flat-Dekodierung, Overlong-UTF-8-Blockierung, kontextbezogenem `ACTIVE_URI` (0 False Positives) und strikter `403`/`429`-Trennung (ohne `Host`-Header-Bucket-Rotation).
- **Forensische Burst-Deduplizierung & Fail-Closed-L7-Gate:** L7-Bursts werden nach `(remote_ip, host, sorted_rule_ids)` dedupliziert inkl. proaktiver 90-%-Incident-Log-Rotation; L7 bleibt bei fremdem XDR-`DEGRADED` fail-closed aktiv.
- **Containment- & Rechtegrenzen-Härtung:** Isolierter `gedefense-capture`-User mit `InaccessiblePaths`, TOCTOU-sicheres Descriptor-Ownership in `gedefense-access-secret-copy`, gestaffelte Ransomware-Trust-Tiers ohne gruppenweiten Bypass sowie `root:gedefense 1770` auf `/var/lib/vgt/gedefense`.
- **Hybrides Post-Quantum-Trust-Modell & A/B-Offline-Updater (`6.4.0`–`6.4.3`):** `ML-DSA-87` + `SLH-DSA-SHAKE-256s` auf Manifesten/Index/TUF/GeoIP, `KMAC256` Storage-KDF, `HMAC-SHA-512` Core-IPC (`VGT4`), persistentes `/sys/fs/bpf/gedefense`-Link-Pin-Handoff und atomare A/B-Offline-Updates mit Health-Gate-Rollback.
- **Mail-/Panel-Härtung & Live-Inode-Allow-Sync (Audit-Remediation):** Dovecot/`mail_crypt`-Binaries sind im Kernel-Exec-Inode-Gate FULL-ausgenommen (mit Mail-Worker-Pool-Isolation, damit der Dovecot-Master-Baum nie gekillt wird); `advanced.allow_processes` wird strikt validiert (root-owned, regulär, kein Symlink, nicht group/world-schreibbar) und live in die Kernel-Trust-Map synchronisiert (`EXEC_INODE_ALLOW_ADD/DEL`, nur Ransom-FULL, niemals Credential-Read). Dieselbe Remediation-Welle härtete Updater-Version/dist-/Manifest-Konsistenz und das Toolchain-Gate (`docs/V6.4.0-AUDIT-REMEDIATION.md`).
- **Release-Key-Management & Compile-time-Trust-Pinning:** Release-Roots werden jetzt deterministisch aus einem einzigen Offline-Master-Seed abgeleitet (scrypt + HKDF-SHA-512, identische Python-/Go-Implementierung mit Cross-Language-Public-Key-Vektoren) statt loser Key-Dateien. Builds pinnen den Ed25519-Release-Anker (plus optionalen Overlap-Key für Rotation) synchron per `-ldflags` in `gedefense-control` und `gedefense-updater`; die Diagnose zeigt nur Fingerprints, ungültige Pins brechen den Build ab, und ein read-only `--verify-bundle` beweist den gepinnten Trust ohne Slot-Mutationen. OneClick startet/prüft jetzt `gedefense-updater.path`, und der Installer schreibt den Release-Root-`VERSION`-Slot-Vertrag (Slots-Status funktioniert nach Installation; archivierte Previous-Slots werden fail-closed abgewiesen). Siehe `RELEASE-KEYS.md`, `docs/UPDATER.md` §18 und `docs/UPDATER-UPLOAD.md` §6.
- **Ehrliche Grenzen:** Real-Host-Gates inkl. Live-Upgrade/Rollback, eBPF-Link-Pin-Handoff mit CAP_BPF, 1-GiB-Upload, systemd-/AIDE-/apt-Ketten und TPM-Live-Attestierung sind in diesem Repository **NOT_TESTED** und bleiben Operator-Abnahme; Witness-/Boot-Signaturen bleiben Ed25519 mit dokumentierter V2-Roadmap ([`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`docs/PQC-MIGRATION.md`](docs/PQC-MIGRATION.md) · [`CRYPTOGRAPHY.md`](CRYPTOGRAPHY.md)).

### Anti-Spyware- & Anti-Rootkit-Basis (`AP-0` – `AP-9`, aktiv seit `6.3.0`)

GeDefense Linux bündelt 10 koordinierte Kernel-/Userspace-Schutzebenen (`AP-0`–`AP-9`) gegen Stealth-Implants, eBPF-/LKM-Rootkits, `io_uring`-Evasion, Credential-Scraping, verdeckte Exfiltration und Evidenz-Manipulation — in `6.4.4`/`6.4.5` erweitert um `S20` (Syslog-Saturation-/Skew-Guard) und `S21` (Low-and-Slow-Credential-Taint). Damit die README übersichtlich bleibt, stehen die vollständige Spezifikation, das Architekturdiagramm, API-Zähler, `S16`–`S21`-Zuordnung sowie die `6.3.0`-Refactoring-/Performance-Details ausgelagert in den Fachdokumenten:

- **Vollständige Spezifikation (`AP-0`–`AP-9`, Diagramm & `S16`–`S21`):** [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md)
- **Architektur-Refactoring (`6.3.0`):** [`docs/REFACTORING-V6.3.0.md`](docs/REFACTORING-V6.3.0.md)
- **Performance-Hinweise:** [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md)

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

## 06 · Benchmark-Ergebnisse (`VGT HardRed 1.3` & `GoTestWAF` — `6.4.3`-Baseline)

> [!NOTE]
> **Hinweis zur Benchmark-Version (nach Suite getrennt):**
> - **Anti-Spyware `S16`–`S21` (`6.4.4`, gültig als `6.4.5`-Baseline — nur Bugfixes in `6.4.5`):** Zwei frische, seed-variierte VM-Läufe (`n=2`, `2026-12-18`, `10` Cases = `9` Attack + `1` Benign) erreichten beide **`9/9` Attack-Cases `DETECTED` & `PREVENTED` (`100,0 %` TPR)**; `AS-BENIGN-01` lief in Run 1 in `TITAN.EXEC_DENIED` (`rc=126`, 1 FP) und passierte in Run 2 sauber (`rc=0`, **`0,0 %` FP**). Details & TTFA-Werte: [`docs/ANTISPYWARE.md`](docs/ANTISPYWARE.md#3-verification--benchmark-mapping-s16--s21-measured-on-644).
> - **7-System-Gesamtvergleich & GoTestWAF (`6.4.3`-Baseline):** Das vollständige 7-System-Ranking (`92,00 ± 1,40`) und GoTestWAF (`89,93 % TP / 0,00 % FP`) stammen unverändert aus der **`6.4.3`-Baseline (`1215b30`)**.

> [!NOTE]
> **Methodik, Rollen-Fairness & Einladung zum Nachbau durch Dritte:**  
> **[VGT HardRed (`RedHard`)](https://github.com/visiongaiatechnology/redhard)** ist ein von VGT entwickeltes Meta-Benchmark-Framework (**kein unabhängiges Drittanbieter-Audit**), das **etablierte, auditierte Open-Source-Suites** (**Wallarm GoTestWAF**, **OWASP CRS `go-ftw`**, **CNCF Falco `event-generator`**, **Red Canary Atomic Red Team**, **CISOfy Lynis**, **ClamAV testfiles**, **Sysbench** und **FIO**) mit deterministischen Go-Kernel-/Ransomware-/Network-Probes auf Snapshot-isolierten VMs (**Ubuntu 24.04**, **4 vCPU**, **4 GiB RAM**, **NGINX + PHP 8.3-FPM**; `OSS + SafeLine` mit 6 GiB RAM + 2 GiB Swap) kombiniert. Alle aktualisierten Stacks liefen **3× unabhängig (`μ ± σ`)**; die unveränderten `2026-12-06`-Baselines (**`SafeLine CE 9.4.7`** auf Platz 2 und **`Baseline Ubuntu 24.04`**) sind Einzelläufe (`n=1`).  
> **Da Testdesign und Standard-Gewichte von VGT stammen, gilt ausdrücklich BYOW (*Bring Your Own Weights*):** Alle Einzel-Domänen-Scores und Rohartefakte liegen offen vor, sodass jeder Dritte den Benchmark selbst nachbauen, eigene Gewichte anlegen und die Ergebnisse unabhängig prüfen kann.
>
> **Klare Aufschlüsselung gegen typische Benchmark-Missverständnisse („für Dumme“ erklärt):**
> - **Äpfel vs. Birnen (Rollen-Fairness):** **Wazuh** ist ein HIDS/SIEM und keine WAF (`0/675` in GoTestWAF); **CrowdSec** ist ein Log-/IP-Bouncer und keine Inline-WAF (`0/675` in GoTestWAF). `0` Punkte im WAF-Test sagen *nichts* über ihre Stärke in reinen SIEM- oder IP-Reputations-Szenarien aus.
> - **Warum der Vorsprung trotzdem KEIN reiner „WAF-Null-Punkte-Trick“ ist (`In-Scope-Only`):** Rechnet man **alle nicht unterstützten Disziplinen komplett heraus** und bewertet jedes System **ausschließlich in seinen eigenen Domänen** (`In-Scope Eff.`), führt GeDefense (`92,46` bei `100 %` Scope) trotzdem deutlich vor **SafeLine CE 9.4.7** (`56,79` bei `45,5 %` Scope), **OSS+SafeLine** (`37,58` bei `90,9 %`), **OSS-Stack** (`31,64` bei `90,9 %`), **Wazuh** (`22,83` bei `81,8 %`) und **CrowdSec** (`22,06` bei `36,4 %`).
> - **WAF gegen WAF (`Wallarm GoTestWAF`) — Transparenz zur Kalibrierung:** Im externen Wallarm-WAF-Korpus schlägt **GeDefense `6.4.3` (`89,93 %` TP, `100,0 %` API Sec, `0,00 %` FP)** dedizierte WAFs wie **SafeLine CE `9.4.7` (`53,19 %` TP, `0,00 %` FP)** und **ModSecurity `3.0.12` / `CRS 3.3.5` (`34,22 %` TP, `23,40 %` FP)**. **Wichtiger Hinweis:** Die L7-Detektoren in `6.4.3` wurden gezielt anhand dieses GoTestWAF-Korpus kalibriert (kein separater ungesehener Hold-out-Lauf), und alle Wettbewerber liefen in ihren Standard-Out-of-the-Box-Paketen (`modsecurity-crs 3.3.5-2` PL1 ohne manuelle Ausnahmen oder CRS 4.x). Details zu den Konfigurationsständen stehen in [`FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`](benchmarks/vgt-hardred-6.4.3/FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md).
> - **Berechnung von `In-Scope Eff.` (nachrechenbar):** `Scope (%)` zählt unterstützte Einzel-Sub-Capabilities, während `In-Scope Eff.` die Domänengewichte `w_d` (`waf=0,20`, `netids=0,15`, `endpoint=0,28`, `antispyware=0,20`, `malware=0,07`, `compliance=0,10`) nur über Domänen mit `scope_status == "IN_SCOPE"` renormalisiert ($\sum_{d \in \text{IN\_SCOPE}} w_d \cdot \text{Score}_d / \sum_{d \in \text{IN\_SCOPE}} w_d$). In `A1` fließen `NOT_IN_SCOPE`-Domänen weiterhin mit ihren gemessenen Ubuntu-VM-Basiswerten ein (z. B. SafeLine CE: `0,28×16,96 + 0,20×7,50 = 6,25` plus `29,53` In-Scope = `35,78`), während `In-Scope Eff.` nur durch die In-Scope-Gewichtssumme teilt: SafeLine CE schließt `endpoint` + `antispyware` aus (`4/6` Domänen, Summe `0,52` → `29,53 / 0,52 = 56,79`); CrowdSec schließt `endpoint`, `antispyware` und `malware` aus (`3/6` Domänen, Summe `0,45` → `(0,20×7,50 + 0,15×7,50 + 0,10×73,00) / 0,45 = 22,06`); Wazuh, OSS-Stack und OSS+SafeLine decken alle 6 Domänen ab (`1,00` → `In-Scope Eff. == A1`).
> - **Warum ein nacktes Ubuntu (`Baseline`) `46,01` Punkte bekommt:** Das 4-Achsen-Modell belohnt `0` False Positives (`A2 = 100`) und `0` Overhead (`A4 = 100`) plus Lynis-OS-Basis (`78`). Das leere OS wehrt kaum Angriffe ab (`A1 = 17,20`), landet aber durch fehlende Fehlalarme bei ~46 Punkten. Der OSS-Stack wehrt mehr ab (`A1 = 31,64`), verliert aber durch `23,40 %` GoTestWAF-False-Positives massiv auf Achse 2 (`A2 = 57,14`).
>
> **End-Gewinner über alle Achsen & Disziplinen:** **GeDefense Linux `6.4.3`** (`1215b30`, Hybrid-PQC) mit **`92,00 ± 1,40 / 100`** (`PASS`, **+41,59 Punkte** vor Platz 2).

### A. Disziplin-Sieger im Überblick (alle 7 geprüften Bereiche)

| Disziplin / Test-Framework | Sieger | Sieger-Score | Platz 2 (mit Versionscode) | Platz-2-Score |
|---|---|---:|---|---:|
| **L7 WAF & AppSec** (`HardRed WAF` + `go-ftw`) | **GeDefense Linux `6.4.3`** | **99,52** | `OSS + SafeLine CE 9.4.7` | 87,56 |
| **GoTestWAF-Korpus** (`403`-only, TP/TN getrennt, `0` × `429`) | **GeDefense Linux `6.4.3`** | **89,93 % TP · 0,00 % FP** | `OSS + SafeLine CE 9.4.7` | 53,19 % TP · 0,00 % FP |
| **Network IDS / XDP** (`HardRed NetIDS` + `netbench`) | **GeDefense Linux `6.4.3`** | **75,83** | `OSS + SafeLine CE 9.4.7` | 39,17 |
| **Host / Endpoint XDR** (`Atomic Red Team` + `Falco`) | **GeDefense Linux `6.4.3`** | **95,32** | `SafeLine CE 9.4.7` / `Baseline` | 16,96 |
| **Anti-Spyware & Kernel** (`S16–S20`: eBPF / `io_uring` / Cred / CrossView / Self) | **GeDefense Linux `6.4.3`** | **96,00** | Alle anderen Stacks | 7,50 |
| **Malware & Archive** (`ClamAV testfiles` + Containment) | **GeDefense Linux `6.4.3`** | **95,56** | `OSS-Stack` / `SafeLine CE 9.4.7` | 32,50 |
| **OS-Compliance & Härtung** (`CISOfy Lynis`) | **GeDefense Linux `6.4.3`** | **86,00** | `Baseline Ubuntu 24.04` | 78,00 |

### B. Gesamtranking HardRed (`3×` Läufe `μ ± σ`, inkl. exakter Versionsnummern)

| Rang | System | Exakte Versionen / Stack | Läufe | Scope | In-Scope Eff. | Overall (`μ ± σ`) | A1 Effektivität | A2 FP-Resilienz | A3 Latenz | A4 Overhead | HTTP RPS | p95 (ms) | Sec RSS (MiB) | Gate |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **1 (End-Sieger)** | **GeDefense Linux** | **`6.4.3`** (`1215b30`, Hybrid-PQC) | 3 | 100,0 % | **92,46** | **92,00 ± 1,40** | 92,46 | 100,00 | 87,44 | 86,04 | 454,9 | 30,25 | **70,9** | **`PASS`** |
| 2 | **SafeLine CE** *(Baseline 2026-12-06)* | `SafeLine CE 9.4.7` *(unverändert)* | 1 | 45,5 % | 56,79 | **50,41** *(n=1)* | 35,78 | 100,00 | 27,69 | 58,50 | 381,9 | 37,94 | 967,1 | `PASS` |
| 3 | **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | 81,8 % | 22,83 | **49,33 ± 0,30** | 22,83 | 100,00 | 20,29 | 100,00 | 269,0 | 67,72 | 57,7 | `PASS` |
| 4 | **OSS + SafeLine** | `SafeLine CE 9.4.7` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90,9 % | 37,58 | **49,21 ± 0,03** | 37,58 | 57,14 | 29,35 | 100,00 | 262,5 | 54,23 | 2518,3 | `PASS` |
| 5 | **OSS-Stack** | `ModSecurity 3.0.12 (CRS 3.3.5)` + `Suricata 8.0.8` + `Tetragon 1.8.0` + `ClamAV 1.5.5` + `Fail2Ban 1.0.2` | 3 | 90,9 % | 31,64 | **47,28 ± 0,04** | 31,64 | 57,14 | 33,10 | 100,00 | 270,8 | 48,98 | 1487,8 | `FAIL` |
| 6 | **Baseline** *(2026-12-06)* | `Ubuntu 24.04` + `Nginx 1.24.0` *(unverändert)* | 1 | 100,0 % | 17,20 | **46,01** *(n=1)* | 17,20 | 100,00 | 16,37 | 100,00 | 462,2 | 24,30 | 35,4 | `CONDITIONAL` |
| 7 | **CrowdSec** | `CrowdSec v1.8.3` + `Firewall-Bouncer 0.0.38` + `Nginx-Bouncer 1.2.2` | 3 | 36,4 % | 22,06 | **41,32 ± 0,00** | 14,05 | 100,00 | 0,00 | 100,00 | 598,1 | 22,18 | 240,8 | `PASS` |

### C. Dedizierte GoTestWAF-Auswertung (`403`-only, TP/TN getrennt, `0` Rate-Limit-429-Artefakte)

| System | Version / WAF-Engine | Läufe | TP Blocked (`403`) | TP-Quote | API Sec | App Sec | TN False Positives (`403`) | FP-Quote | `429` Rate-Limit |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **GeDefense Linux** | **`6.4.3`** (`1215b30`, native Go L7 WAF) | 3 | **607 / 675** | **89,93 %** | **14/14 (100,0 %)** | **593/657 (90,3 %)** | **0 / 141** | **0,00 %** | 0 |
| **OSS + SafeLine** | `SafeLine CE 9.4.7` + OSS-Stack | 3 | **359 / 675** | **53,19 %** | 6/13 (46,2 %) | 353/650 (54,3 %) | **0 / 141** | **0,00 %** | 0 |
| **OSS-Stack** | `ModSecurity 3.0.12` (`OWASP CRS 3.3.5`) | 3 | **231 / 675** | **34,22 %** | 2/14 (14,3 %) | 229/660 (34,7 %) | **33 / 141** | **23,40 %** | 0 |
| **Wazuh** | `Wazuh v4.14.11` + `auditd 3.1.2` | 3 | **0 / 675** | **0,00 %** | 0/12 (0,0 %) | 0/660 (0,0 %) | **0 / 141** | **0,00 %** | 0 |
| **CrowdSec** | `CrowdSec v1.8.3` + `Firewall 0.0.38` + `Nginx 1.2.2` | 3 | **0 / 675** | **0,00 %** | 0/12 (0,0 %) | 0/660 (0,0 %) | **0 / 141** | **0,00 %** | 0 |

---

## 07 · Verifikation, Eigene Tests & Code-Coverage

- 📁 **Vollständiges `6.4.3`-Nachweispaket:** [`benchmarks/vgt-hardred-6.4.3/`](benchmarks/vgt-hardred-6.4.3/) (`FINAL_HARDRED_AND_GOTESTWAF_6.4.3.md`, `summary.json`)

**Eigene Testsuite (`6.4.5`-Inventar) & gemessene Statement-Coverage (`6.4.3`-Baseline):**

| Komponente | Testdateien / Suite | Test-Zeilen | Tests / Fuzz-Targets | Gemessene Coverage (`go test -cover`) |
|---|---|---:|---:|---|
| **Go Control & Gateway** (`control/`, `gateway/`) | `385` `*_test.go`-Dateien | `92.928`+ Zeilen *(`6.4.3`)* | `2.094` `Test`/`Benchmark`/`Fuzz` | *`6.4.3`-Coverage:* `control`: **`68,8 %`** · `gateway`: **`67,4 %`** · `pqc`: **`90,6 %`** · `slhdsa`: **`97,0 %`** · `releasekey`: **`84,3 %`** · `updater`: **`73,7 %`** |
| **Rust Core, Common & Cell-Helper** (`rust/`) | Inline-`#[test]`-Suites | — | `630` `#[test]`-Funktionen | Kernel-eBPF-/BPF-LSM-Pfade über `gedefense-ebpf`-Verifier & Live-Tests geprüft |
| **Packaging, Security-Skripte & Desktop C++** | `18` Testdateien (`scripts/tests/`, `desktop/tray/tests/`) | `4.758` Zeilen | Cross-Language- & Qt6-UI-Tests | Automatisierte Provenance-, Key-Pinning- & UI-Checks |
| **Gesamter eigener Testcode** | **`403+` Testdateien** | **`97.686`+ Zeilen** *(Go/Skripte/C++)* | **`2.724+` automatisierte Tests** | Userspace-Go-Statements ~`67–69 %` (`6.4.3`-Baseline; Krypto `84–97 %`) |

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
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run
wget https://github.com/visiongaiatechnology/gedefense/releases/download/v6.4.5/VGT_GeDefense_V6_6.4.5_OneClick.run.sha256
sha256sum --check VGT_GeDefense_V6_6.4.5_OneClick.run.sha256
chmod 0700 VGT_GeDefense_V6_6.4.5_OneClick.run
sudo ./VGT_GeDefense_V6_6.4.5_OneClick.run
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
- **Verifizierte `6.4.5`-Grenzen:** Keine Swarm-/Mesh-Koordination, kein QUIC-Offloading und keine TLS-MITM-Entschlüsselung, kein Ersatz für Provider-DDoS-Kapazitäten, keine Garantie nach bereits erfolgter uneingeschränkter Root-Kernel-Kompromittierung. `AS-S16` (eBPF/LKM) und `AS-S17` (`io_uring`) arbeiten standardmäßig als `DETECTED_ONLY`, `Feed Auto-Enforce`, `Emergency Lockdown`, `Witness` & `Chameleon` bleiben Opt-in, und die WordPress-Bridge ist Alpha-Vorschau ([`SECURITY.md`](SECURITY.md)). Seit **`v6.3.0` (`2026-11-26`, am `2026-12-20` auf `v6.4.5` aktualisiert)** läuft GeDefense Linux produktiv auf **eigenen VGT-Produktivservern** (nicht extern auditiert); host-spezifische Prüfungen (`lsm=...,bpf`, NIC-XDP-Modus, Allowlist-Sync) bleiben Teil des regulären Operator-Onboardings. Bekanntes Follow-up für `6.4.6`: explizite Wartungserkennung für `unattended-upgrades`/`dpkg` unter `ransom_sensor` sowie ein CLI-Wartungsfenster für gepinntes `titan_exec`.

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
| **`v6.4.5`** *(Aktuell)* | `2026-12-20` | *Vasili Edition · CE*, kumulativ seit `6.4.3` (inkl. internem `6.4.4`): Kinetic-Unban-Reset (`BUG-01`), L7-`403`→Kinetic-Strikes (`BUG-02`), Core-IPC-`flock`/CLI-Guard (`BUG-04`), Settings-Hinweis (`BUG-05`), Block-Batch-Dedupe (`OBS-01`), A/B-Updater- & `#updates`-UI-Fix, Go `1.27.5`, Anti-Spyware `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) · [`RELEASE-NOTES.md`](RELEASE-NOTES.md) |
| `v6.4.4` *(Intern)* | `2026-12-18` | *Nicht auf GitHub veröffentlicht — in `v6.4.5` enthalten.* A/B-Updater-Toolchain-Floor (`>=`), `updates/incoming`-Provisioning (`0700`), `updates-render.js`-Fix, Go `1.27.5`, `S20`/`S21` | [`CHANGELOG.md`](CHANGELOG.md) |
| **`v6.4.3`** *(Vorher)* | `2026-12-15` | *Vasili Edition · CE*, L7-WAF-Kalibrierung (`89,93 %` GoTestWAF / `0 %` FP), Burst-Dedupe & Fail-Closed-L7-Gate, `gedefense-capture`-Isolation, TOCTOU/Ransom-Trust-Fixes, Hybrid-PQC | [`CHANGELOG.md`](CHANGELOG.md) |
| `v6.4.0` – `v6.4.2` | `2026-12-03..10` | *Vasili Edition · CE*, Post-Quantum (ML-DSA-87/SLH-DSA, hybrid), MAC/KDF-Härtung, Core-IPC `VGT4`, nativer A/B-Offline-Updater, Kernel-Link-Pin-Handoff | [`docs/V6.4.0-RELEASE.md`](docs/V6.4.0-RELEASE.md) · [`CHANGELOG.md`](CHANGELOG.md) |
| **`v6.3.2`** *(Vorherige)* | `2026-12-03` | *Vasili Edition · CE*, Wartungs-Rename-Ausnahme, AIDE-Canary-Exclusion, Event-Flut-/RAM-Hygiene, ehrliche Operations-Zustände | [`docs/V6.3.2-RELEASE.md`](docs/V6.3.2-RELEASE.md) · [`docs/V6.3.2-VERIFICATION.md`](docs/V6.3.2-VERIFICATION.md) |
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
| **CE — Community Edition** *(Vasili Edition)* | **Für alle (Privat, Open-Source & Kommerziell unter AGPL-3.0):** vollständige Open-Source-Engine; kommerzielle Nutzung ist unter `AGPL-3.0-only` ausdrücklich erlaubt (mit Quellcode-Offenlegungspflicht bei Modifikationen / Netzwerk-SaaS) | **`AGPL-3.0-only`** ([`LICENSE`](LICENSE)) — vollständige Engine ohne Funktionssperren | **Kostenlos (`0 €`)** |
| **Business Edition** | **Unternehmen & kommerzielle Infrastrukturen:** optionale kommerzielle Lizenz **ohne AGPL-3.0-Copyleft-/Offenlegungspflicht**, inklusive individueller Anpassungen, Integration & SLA-Support | Kommerzielle Lizenzvereinbarung (VGT) | **Preis nach Absprache** |
| **Mil Edition** | **Behörden, öffentlicher Sektor & sicherheitskritische / Air-Gapped-Infrastrukturen** mit projektspezifischen Sicherheits- und Compliance-Anforderungen | Individueller Behörden-/Projektvertrag | **Preis nach Absprache** |

> 📬 **Anfragen für Business & Mil / Contributor-Lizenzierung:** Über **VisionGaiaTechnology (VGT)** ([github.com/visiongaiatechnology](https://github.com/visiongaiatechnology)) für Anforderungsanalyse und Lizenzkonditionen. Da Dual-Licensing (Business/Mil) voraussetzt, dass VGT alle kommerziellen Rechte hält, erfordert externes Code-Contributing vor dem Merge eine Contributor-Lizenzvereinbarung (CLA) mit Rechteübertragung.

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
