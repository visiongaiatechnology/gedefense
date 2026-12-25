# Architecture Map: VGT GeDefense Linux 7.0.0

// STATUS: DIAMANT VGT SUPREME — TECHNICAL ARCHITECTURE SPECIFICATION & DATA TREE
// CLASSIFICATION: VOLLSTÄNDIGE ARCHITEKTURKARTE (V7.0.0 FINAL-SYNC 2026-12-25, /vgt-analyticer)
// TARGET RELEASE: V7.0.0 — GeDefense Modular Architecture + Glass Amethyst UI (Public Beta, Quellstand)
// EVIDENZBASIS: Quellcode, Routing-Tabellen, systemd-Units, JS-Imports, ADRs 0001–0011, Arch-Guard & Depmatrix
// ÄNDERUNG: auf den verifizierten V7.0.0-Quellstand (Wellen 0–5B & 6–7) gehoben; alle Kennzahlen live gemessen

> **Geltung:** Diese Karte beschreibt den tatsächlich vorhandenen V7.0.0-Quellstand auf Branch `refactor/v7-modularization`.
> Wo Dokumentation und Code voneinander abweichen, gilt der Code. Nicht eindeutig belegbare Beziehungen sind mit `UNGEKLÄRT` markiert.
> Kennzahlen dieses Stands (live gemessen 2026-12-25): **2.172 Dateien**, **1.288 Go-Dateien (304.535 Zeilen inkl. Tests)**,
> **341 Rust-Dateien (96.699 Zeilen inkl. vendored `aya`)**, **100 JS-Dateien (30.532 Zeilen)**, **20 CSS-Dateien (9.090 Zeilen)**,
> **39 Go-Pakete (`control/internal/`: 34 Verzeichnisse, 460 Prod + 193 Test; Root: 195 echte Prod + 35 Compat-Fassaden)**,
> **164 authentifizierte Control-Routen**, **32 Dashboard-Ansichten**, **9 systemd-Units**.
> **Architektur-Invarianten:** `TestArchitectureBoundaries` erzwingt `L1 → 2a → 2b → 2c → L3 → L4` (140 Kanten, 0 Verletzungen);
> größte SCC von `192` (W2C) auf **`94`** (**−51,0 %**) reduziert. Linux-x86_64/systemd-spezifisch.

---

## Architecture Index

1. [Systemüberblick & Vertrauensdomänen](#s1)
2. [Globaler Architekturbaum](#s2)
3. [Modul-Dokumentation](#s3)
   - 3.1 [Public Access Gateway](#m-gateway) · 3.2 [Control-Bootstrap & Konfiguration](#m-bootstrap) · 3.3 [HTTP-API, Auth, RBAC & Middleware](#m-http) · 3.4 [State, Telemetrie & Persistenz](#m-state) · 3.5 [Runtime-/Fabric-Settings](#m-settings) · 3.6 [Kinetic Defense](#m-kinetic) · 3.7 [L7-WAF & Edge](#m-l7) · 3.8 [CMS-Defense, PHP-Runtime, TLS-Sensor](#m-cms) · 3.9 [Web-Posture, WorkerGuard, LPE-Guard](#m-webposture) · 3.10 [XDR-Kern](#m-xdr) · 3.11 [XDR-Kernelsensoren / Anti-Spyware AP-0–AP-9](#m-xdrkernel) · 3.12 [Evidence, Forensik & Quarantäne-Evidenz](#m-evidence) · 3.13 [Cases & Review-Queue](#m-cases) · 3.14 [FIM, Boot-Trust, Hardening, Paket-/Kernel-Advisories](#m-integrity) · 3.15 [Policy, Release, Transaktionen, Permits & Response](#m-release) · 3.16 [Krypto, Speicher, PQC & Signaturen](#m-crypto) · 3.17 [Threat Intelligence, Feeds & TUF](#m-feeds) · 3.18 [Deception, Airlock & Quarantäne](#m-deception) · 3.19 [StyX Egress & Beacon/PCR/DNS-Tunnel](#m-styx) · 3.20 [Titan Integrity & Titan Exec Gate](#m-titan) · 3.21 [Parser Cells](#m-parser) · 3.22 [Emergency Lockdown](#m-lockdown) · 3.23 [Out-of-Band Witness](#m-witness) · 3.24 [Gaia Cells](#m-cells) · 3.25 [Compliance](#m-compliance) · 3.26 [A/B-Updater & Update-Window](#m-updates) · 3.27 [Capture-Helper](#m-capture) · 3.28 [Core-IPC](#m-coreipc) · 3.29 [Overview, Geo & Angreiferkarte](#m-overview) · 3.30 [Test-Mode block_without_ban (Arbeitsstand 2026-12-23)](#m-testmode) · 3.31 [Chameleon](#m-chameleon) · 3.32 [Shared Security Guards](#m-guards) · 3.33 [Rust: gedefense-ebpf](#m-rust-ebpf) · 3.34 [Rust: gedefense-core](#m-rust-core) · 3.35 [Rust: gedefense-common](#m-rust-common) · 3.36 [Rust: gedefense-cell-helper](#m-rust-cell) · 3.37 [Desktop Tray](#m-desktop) · 3.38 [Integration, Packaging, Release & Skripte](#m-integration) · 3.39 [Dokumentation, Benchmarks & Testdata](#m-docs)
4. [Dashboard & Frontend-Architektur](#s4)
5. [CSS- / UI-Architektur](#s5)
6. [API-Architektur (vollständiges Endpoint-Verzeichnis)](#s6)
7. [Systemweite Datenflüsse](#s7)
8. [Shared / Core Dependencies](#s8)
9. [Architektur-Relationen (Mermaid)](#s9)
10. [Technische Datei- & Symbol-Referenz](#s10)
11. [Architektur-Auffälligkeiten & offene Punkte](#s11)
12. [Doc-/Runbook-Landkarte](#s12)

---

<a id="s1"></a>
## 1. Systemüberblick & Vertrauensdomänen

GeDefense Linux ist eine lokale, cloud-unabhängige Security Fabric aus vier Schichten: **Nutzer-Gateway → Go-Control-Plane
→ privilegierter Rust-Core → Rust/no_std-eBPF im Kernel**. Die Control-Plane ist absichtlich capability-frei; privilegierte
Kernel-/Dateioperationen laufen ausschließlich im Root-Core, im isolierten Capture-Helper, im Parser-Cell-Helper oder im
gehärteten Updater. Web-/L7-Evidenz ist `AlertOnly` (`ResponseScore: 0`) und kann allein keinen Host-Prozess töten.

| Vertrauensdomäne | Prozess / Dienst (Unit) | Laufzeitprofil | Endpunkte / Speicher | Hauptcode |
|---|---|---|---|---|
| Öffentliches Gateway | `gedefense-access` (`gedefense-access.service.in`) | User `gedefense-access`, TLS `:9843`, Session/RBAC/CSRF | Login, Session-Cookies, `/gateway/*`, Reverse-Proxy → `127.0.0.1:9844` | `gateway/main.go`, `gateway/routes_proxy.go`, `gateway/sessions.go`, `gateway/rbac.go`, `gateway/stepup.go`, `gateway/update_upload.go` |
| Control-Plane | `gedefense-control` (`gedefense-control.service`) | User `gedefense`, `CapabilityBoundingSet=` leer, Loopback `:9844` | HTTP-API `/api/v1/*`, SSE `/api/v1/stream`, L7-Sockets `/run/vgt-gedefense-l7/*.sock` | `control/main*.go`, `control/server*.go`, `control/*.go` |
| Isolierter Capture-Helper | `gedefense-control --capture-helper` (`gedefense-capture-helper.service`) | User `gedefense-capture`, nur `CAP_NET_RAW CAP_NET_ADMIN` | `/run/vgt-gedefense-capture/capture.sock`; `AF_PACKET`/`CN_PROC` | `control/capture_helper*.go` |
| Privilegierter Core | `gedefense-core` (`gedefense-core.service`) | root, `CAP_BPF CAP_NET_ADMIN CAP_PERFMON CAP_SYS_ADMIN CAP_SYS_RESOURCE CAP_KILL`; statisch (musl) | `/run/vgt-gedefense/core.sock`, `/run/gedefense-scan/scan.sock`, `/sys/fs/bpf/gedefense` | `rust/gedefense-core/src/*`, `rust/gedefense-common/src/*` |
| Kernel-Datenpfad | eBPF-Objekt `gedefense-ebpf` (vom Core geladen) | Kernel-Verifier, XDP/TC, BPF-LSM, Tracepoints, Kprobes, cgroups | Maps/Pins unter `/sys/fs/bpf/gedefense` | `rust/gedefense-ebpf/src/*`, `control/coreipc*.go` |
| Parser-Cell-Helper | `gedefense-cell-helper` (`gedefense-cell-helper.service`) | root, Gruppe `gedefense`; Cap-Set für Namespaces/Cgroups | `/run/vgt-gedefense/cell-helper.sock`, Profile `/etc/vgt/gedefense/parser-profiles.conf` | `rust/gedefense-cell-helper/src/*`, `control/parser_cells*.go` |
| Updater | `gedefense-updater` (`gedefense-updater.service`/`.path`) | root, oneshot; prüft signierte Bundles erneut | `/var/lib/vgt/gedefense/updates/*`, `/opt/vgt/gedefense/releases/*` | `control/cmd/gedefense-updater`, `control/internal/updater`, `control/update_*.go` |
| Provisioning | `gedefense-provision` (`gedefense-provision.service`) | root, oneshot | `/etc/vgt`, `/var/lib/vgt`, Rechte/Secrets | `packaging/scripts/gedefense-provision` |
| BPF-Dateisystem | `gedefense-bpffs.service` | root, `CAP_SYS_ADMIN` | mountet `bpffs`/`tracefs`, legt `/sys/fs/bpf/gedefense` an | `packaging/systemd/gedefense-bpffs.service` |

**Kerninvarianten:**

- **Kein Cloud-Zwang:** lokale Go-/Rust-Binaries, lokale Policy-/Evidence-/Feed-Dateien; keine externe Runtime-CDN.
- **Fail-closed an den Sicherheitsgrenzen:** persistierte Settings werden mit HMAC authentifiziert (History-MAC);
  Policy und Evidence nutzen **Dual-Verify-Migration** (V1 Ed25519 **oder** V2 ML-DSA-87, je Record/Policy); Root-/Release-/
  TUF-/GeoIP-Artefakte sind **hybrid** (ML-DSA-87 + SLH-DSA-SHAKE-256s) signiert; Evidence ist hash-verkettet und signiert.
- **Privilege Separation:** Go-Control schreibt weder Kernel-Maps noch `/opt`; alle Mutationen laufen über authentifizierte
  Core-IPC (`VGT4`, HMAC-SHA-512) bzw. Root-Worker. Kernel-Links werden über bpffs-Pins mit `BPF_LINK_UPDATE` übernommen.
- **Ehrliche Degradierung:** fehlt BTF/BPF-LSM/XDP oder schlägt ein Gate fehl, melden Status/Engine `inactive`, `degraded`
  bzw. Blocker; es gibt keine stille Ersatzbehauptung. `protection.gaps` listet jede fehlende Schutzbedingung.
- **Reversible Wirkung:** automatische Antworten laufen über `ResponseEngine`/`TransactionEngine` mit TTL, Verify und Rollback;
  Lockdown und Updater besitzen explizite Recovery-/Health-Gate-Pfade.

**Funktionale Ausbaustufen (seit der 5.2.0-Karte):** 6.0.0 fügte Anti-Spyware/CrossView/StyX/Titan/Notfall-Punkte hinzu; 6.1.0
Module A–E (Web-Exposure, WorkerGuard, TLS-Sensor, LPE-Guard, Edge-Proxy); 6.3.0 AP-0–AP-9, Refactoring in kleine Dateien, RBAC;
6.4.0 Post-Quanten-Kryptografie (ML-DSA-87, eigenes SLH-DSA-SHAKE-256s, hybride Signaturen) und nativer A/B-Offline-Updater;
6.4.1 Compliance-Katalog NIS2/BSIG/ISO 27001/BSI; 6.4.3 L7-WAF-Kalibrierung/Canonicalization/Incident-Log-DoS-Härtung; 6.4.5
Kinetic-Unban-Reset, L7→Kinetic-Strike-Korrelation, Core-IPC-Singleton-Lock, A/B-Updater-Fix und Anti-Spyware S20/S21.
Der Arbeitsstand 2026-12-23 ergänzt den TTL-begrenzten **Test-Mode `block_without_ban`** (siehe §3.30 und `AGENTS.md`).

---

<a id="s2"></a>
## 2. Globaler Architekturbaum

```text
GeDefense Linux 7.0.0 (Branch: refactor/v7-modularization)
├── control/                         Go-Control-Plane (195 echte Prod + 35 Compat-Fassaden im Root; 0 externe Go-Deps)
│   ├── main*.go, config*.go          Composition Root, Wiring, Konfiguration, Startup-Supervisor
│   ├── server.go, server_handlers_middleware.go, server_handlers_web.go (//go:embed web)
│   ├── server_handlers_*.go, server_test_mode.go    dünne api*Host-Adapter → internal/httpapi
│   ├── state*.go, block_expiry.go    State-/Snapshot-Hub & Persistenz (clientSnapshot/stream)
│   ├── *_compat*.go                  35 Compat-Fassaden (21 test-gepinnt, 14 Zero-Logic-Adapter)
│   ├── cmd/gedefense-updater/        privilegierter Updater-Worker (Go, v7.0.0)
│   ├── cmd/vgt-release-sign/         Release-Signierwerkzeug
│   ├── internal/                     34 Verzeichnisse (460 Prod + 193 Test), striktes Schicht-DAG:
│   │   ├── [L1]  contracts, config, secguard, releasekey (+ pqc, pqc/slhdsa)
│   │   ├── [2a]  updater (+ bundletool Tool-Root), coreipc, testmode, evidence
│   │   ├── [2b]  settings, policy
│   │   ├── [2c]  state
│   │   ├── [L3]  edgeproxy, flowguard, lpeguard, webposture, workerguard, compliance,
│   │   │         capture, feeds (+ TUF-Trust-Core), deception, witness, gaiacells,
│   │   │         parsercells, lockdown, integrity, kinetic, styx, titan/{integrity,exec},
│   │   │         l7 (34 Dateien ≤500 Z.), xdr/{sensors,core}     [21/21 L3-Domänen]
│   │   └── [L4]  httpapi (14 Handler-Module, RBAC-Krypto, Response, RateLimit, Metrics)
│   ├── pqc/, pqc/slhdsa/             ML-DSA-87-Hybrid, KMAC, SLH-DSA-SHAKE-256s + ACVP-KAT-Vektoren
│   └── web/                          eingebettetes V7 Glass Amethyst Dashboard (Dark-Only, 4 Sprachen)
├── gateway/                         öffentliches TLS-Gateway (Go, Modul vgt.local/gedefense-access)
├── rust/
│   ├── gedefense-ebpf/              no_std eBPF: XDP/TC, LSM-Hooks, Tracepoints, Kprobes, Maps
│   ├── gedefense-core/              privilegierter Rust-Core (Loader, IPC-Dispatch, alle Kernel-Module)
│   ├── gedefense-common/            Wire-/ABI-Typen zwischen eBPF, Core und Go
│   ├── gedefense-cell-helper/       Parser-Cell-Helper (Sandbox, Seccomp, Export, Replay)
│   └── vendor/aya/                  gepatchte aya-Bibliothek (vendored)
├── packaging/                       systemd-Units, Provisoning-Skripte, Templates, tmpfiles, sysusers
├── scripts/                         Installer, Release-/Signier-/Validierungs-/Audit-/SCA-Skripte
├── desktop/tray/                    Qt-/C++-Desktop-Tray (optional)
├── integration/{astraeaos,linux,nginx}/   OS-/Webserver-Integration
├── docs/                            Detaildokumente (ANTISPYWARE, POINT1…5, UPDATER, L7-INLINE-PRODUCER, …)
├── benchmarks/                      HardRed-/GoTestWAF-Nachweise (6.2.1 … 6.4.3/6.4.1)
├── testdata/kinetic/                Corpus/Fixtures für Kinetic-Tests
├── ARCHITECTURE.md                  diese Karte
├── README*.md, CHANGELOG.md, docs/operations/RELEASE-NOTES.md, SECURITY.md, docs/security/THREAT-MODEL.md, docs/security/CRYPTOGRAPHY.md
├── docs/operations/OPERATIONS.md, docs/audits/VALIDATION.md, docs/operations/BUILD-RUNBOOK.md, docs/operations/ONECLICK-INSTALL.md, docs/security/RELEASE-KEYS.md, docs/audits/PRODUCTION-BETA-GATE.md
├── Makefile, gedefense.toml, geoip.csv(.sha256), malware-hashes.sha256, TOOLCHAINS.lock, VERSION
└── .github/workflows/               CI/Gates (u. a. ci.yml, linux-host-qualification.yml)
```

Die logische Modulzuordnung weicht von der Ordnerstruktur ab: Der Go-Compiler sieht **ein** Paket `main` im `control`-Root;
die Unterteilung unten ist die funktionale Landkarte, nicht eine Compile-Boundary. `control/internal/*` und `control/pqc` sind
getrennte Pakete; `gateway` ist ein eigenes Go-Modul (`vgt.local/gedefense-access`).

### 2.1 Verzeichnis → Architektur

| Pfad | Architekturbereich | Dokumentiert in |
|---|---|---|
| `control/*.go` (Root) | Control-Plane-Module, HTTP-API, Engines | §3.2–3.32 |
| `control/cmd/gedefense-updater` | A/B-Updater-Worker | §3.26 |
| `control/cmd/vgt-release-sign` | Offline-Release-Signatur | §6/§3.26 |
| `control/internal/updater` | Bundle-/Slot-/Apply-Logik, Trust-Pins | §3.26 |
| `control/internal/releasekey` | Release-Key-Ableitung/-Verify | §3.16 |
| `control/internal/{edgeproxy,flowguard,lpeguard,webposture,workerguard}` | Module A–E (Hilfsbibliotheken); tatsächliche Nutzer u. a. `edge_proxy.go`, `tls_sensor.go`, `overview_connections.go`, `web_exposure.go`, `worker_guard*.go`, `lpe_guard.go:21` | §3.7–3.9 |
| `control/pqc`, `control/pqc/slhdsa` | Post-Quanten-Signatur/KMAC | §3.16 |
| `control/web` | eingebettetes Dashboard | §4, §5 |
| `gateway` | öffentliches HTTPS-Gateway | §3.1 |
| `rust/gedefense-*` | Kernel-Datenpfad, privilegierter Core, ABI, Cell-Helper | §3.33–3.36 |
| `packaging`, `scripts`, `release` | Installation, systemd, Signierung, Update, Validierung | §3.38 |
| `desktop/tray` | C++/Qt-Tray | §3.37 |
| `integration/*` | OS-/Nginx-/AstraeaOS-Integration | §3.38 |
| `docs`, `benchmarks`, `testdata`, `.github` | Dokumentation, Nachweise, Fixtures, CI | §3.39 |

---

<a id="s3"></a>
## 3. Modul-Dokumentation

Jedes Modul nennt Zweck, Fähigkeiten, zugehörige Dateien, Dashboard-Integration, Abhängigkeiten und umgekehrte Verwendung.
Die Dateilisten enthalten die **aktuellen** Dateinamen (inkl. der 2026-12-23-Ergänzungen); Tests sind als `*_test.go` im
jeweiligen Verzeichnis zu finden und werden hier nicht einzeln aufgeführt, sofern nicht ausdrücklich genannt.

<a id="m-welle3d"></a>
### 3.0 Welle 3D — State-Hub-Entkopplung & Engine-Extraktion (Stand 2026-12-24)

Die nachfolgenden Modulabschnitte beschreiben weiterhin auch die historischen Root-Dateien; seit **Welle 3D** (René-Freigabe
F1–F5, Option D) liegen Status-DTOs, schmale Ports und die verbliebenen Welle-3-Engines in Layer 2c/3. Die Einzel-ADRs
0005–0009 und `control/internal/*/README.md` sind maßgeblich:

| Bereich | Neue Heimat (L3) | Root bleibt (bewusst) |
| --- | --- | --- |
| Status-/Incident-DTOs + Ports | `internal/state` (S1–S3e: Release/Witness/Startup, XDR/GIEF/SBC/Permit, Cases/Gaia, FIM/Titan, Kinetic/Coverage, L7/Web, `ports.go`) | `State`, `Snapshot`, `clientSnapshot`, Persistenz, Lock-Reihenfolge |
| Deception + CanarySensor | `internal/deception/{types,ports,engine,material,policy,deploy,access,sensor,transport}.go` | Handler/Routen, XDR-Wiring, `deception_compat.go` (SCC-frei), `deception_compat_test.go` (test-only) |
| Witness | `internal/witness/*.go` (16 Dateien; `StatePort`, Http-Client, Checkpoint/Outbox/Export) | `witness_priority.go`, `witness_api.go` Handler, `witness_compat_test.go` (test-only), APIServer |
| GaiaCells + CellGuard | `internal/gaiacells/{ports,adapter,wire,validate,local,transaction,guard}.go` | Cell-LSM in `xdr_correlator.go`, `cells_compat.go`, APIServer/Handler |
| ParserCells-Manager/Kernel/Supervision | `internal/parsercells/{ports,aliases,manager,manager_ops,kernel,supervision}.go` + Clientkern (3A) | `parser_cells_api.go`, `parser_cells_client_compat.go`, `parser_cells_compat.go` |
| Lockdown | `internal/lockdown/{ports,aliases,lockdown,lockdown_engine,lockdown_phases,lockdown_status,lockdown_triggers,lockdown_maintenance}.go` | `lockdown_api.go`, `lockdown_compat.go`, APIServer |
| Feeds/TUF-Trust-Core | `internal/feeds/{tuf_manifest,tuf_manifest_verify,tuf_guard,tuf_regex,tuf_epoch,feeds_manifest}.go` (B2) + bisheriger Feed-Kern (3C) | `feeds.go`/`feeds_manager.go`/`feeds_store.go`/`feeds_apply.go`, `tuf_gate.go`, `feed_signing_*`, `threat_intel_fabric.go`, `tuf_shadow.go`, `tuf_compat.go` |

**Ports statt State-Pointer:** `state.EventSink`, `state.IncidentSink`, `state.EvidenceRecorder`, `state.EvidenceGate`,
`state.CheckpointSource`, `state.SensorStateSource`, `state.CellsSource`, `state.CellsStatusSource`,
`state.ParserCellsStatusSource`, `state.IncidentWindowSource`, neues `State.Incidents()` sowie engine-lokale Ports
(`gaiacells.{TransactionPort,ParserCellsBurner,GuardPorts}`, `lockdown.{StatePort,EvidencePresence,TransactionReverser,ParserCellsSource,CellConfiner}`,
`parsercells.{StatePort,Ports,ExportScanner,HostFacts}`). **Kein `State`-Embedding, kein Lock-Split, kein `Snapshot` in L3.**
`EvidenceLedgerPresent()` liefert die dynamische Ledger-Presence für Lockdown; PQC bleibt über fail-closed Hooks
(`TUFVerifyOptions.HybridRootVerifier`/`LegacyEd25519Allowed`) im Root, nicht in L3.

**SCC-Effekt (gemessen, `go/types`):** 190 (3C) → 187 (S3e) → 185 (Deception) → 179 (Witness) → 175 (GaiaCells) → 171
(ParserCells) → 168 (Lockdown) → **163 (Feeds-TUF)**. Details: `../7.0-verification/welle3/WELLE3D-REPORT.md`.

<a id="m-welle45"></a>
### 3.0b Welle 4 (L3-Komplettierung) & Welle 5/5B (`internal/httpapi`, Stand V7.0.0)

Mit den **ADRs 0010 & 0011** sind sämtliche **21/21** Layer-3-Domänen sowie die Layer-4-HTTP-Schicht `internal/httpapi` umgesetzt und per `TestArchitectureBoundaries` (39 Pakete, 140 Kanten, 0 Verletzungen) erzwungen:

| Welle / Paket | Layer | Extrahierter Kern | Root-Rest (bewusst) | SCC (`files/edges/sccs/largest/nontrivial`) |
| --- | --- | --- | --- | --- |
| W4 `internal/integrity` | L3 | FIM, Chronos, Package-Integrity, BootTrust, Kernel-Advisories, Hardening/Sysctl, Mitigation-Guard | `integrity_compat.go`, Handlers, Startup-Wiring | `280/1477/124/151/161` |
| W4 `internal/kinetic` | L3 | Detektor, 22 Regeln, Live-Fenster, Response-Gates 0–8, XDR-Kontext | `kinetic_compat.go`, Self-IP-Guard, Runtime-Loop | `278/1455/123/150/160` |
| W4 `internal/styx` | L3 | Egress, Beacon, Phase-2-PCR, Policy-Syncer, Cgroup-Inode-Resolver | `styx_compat.go`, `styx_policy.go`, `styx_views.go` | `271/1417/122/144/154` |
| W4 `internal/titan/{integrity,exec}` | L3 | Titan-Integrity-Engine, Exec-Gate-Plan/Syncer/Status & §3.3-Parser | `titan*_compat.go`, `titan_integration.go`, `titan_exec_events.go` | `263/1364/127/131/141` |
| W4 `internal/l7` | L3 | 34 Prod-Dateien ≤500 Z. (WAF, Detectors, TLS, Inline-Edge, Server, Discovery; stdlib-only, panikfrei) | `l7_compat.go`, `l7_integration.go`, `l7_integration_api.go` | `240/1233/127/108/118` |
| W4 `internal/xdr/{sensors,core}` | L3 | Airlock, BPF-/CredGuard, Ransom, Syslog, DNS-Tunnel; Types, DAG, Rules, Baseline, Log/Recovery/Archiv, Low-Slow | `xdr_*_compat.go`, `deceptionCorrelatorAdapter`, dünne Brücken | **`226/1178/127/96/103`** (−50,0 % vs. W2C `192`) |
| W5/5B `internal/httpapi` | **L4** | Response, Disclosure-Allowlist, RateLimit/Replay, RBAC-Typen/Guards/Krypto, **12 Handler-Familien** (`test_mode`, `undo`, `compliance`, `transactions`, `feeds`, `integrity`, `titan_styx`, `updates`, `kinetic`, `xdr`, `defense`, `permits`, `antispyware`) + `metrics.go` | `httpapi_compat.go`, dünne `api*Host`-Adapter, `server.go` Mux, `middleware`, `web`, `lifecycle`, `clientSnapshot`/`stream` | **`222/1141/125/94/101`** (−51,0 % vs. W2C `192`) |

Vollständige Details: [`docs/architecture/ADRs/0010-wave4-domain-extractions-l3.md`](docs/architecture/ADRs/0010-wave4-domain-extractions-l3.md), [`docs/architecture/ADRs/0011-wave5-httpapi-layer4-and-v7-cut.md`](docs/architecture/ADRs/0011-wave5-httpapi-layer4-and-v7-cut.md) und [`control/internal/README.md`](control/internal/README.md).

---

<a id="m-gateway"></a>
### 3.1 Public Access Gateway (`gateway`)

**Zweck:** Unprivilegierter HTTPS-Reverse-Proxy und einzige öffentliche Angriffsfläche der Control-Plane. Terminiert TLS,
zeigt Login-/MFA-nahe Step-Up- und Session-Flows, setzt Sicherheits-Cookies und proxyt authentifizierte Requests an
`http://127.0.0.1:9844`; das Backend-Token verbleibt serverseitig.

**Fähigkeiten:** Argon2id-Passwort-KDF (`auth_kdf.go`, `argon2_linux.go`), zeitlich begrenzte, rotierbare Sessions
(`sessions.go`, `session_rotation.go`), Rollen- und Critical-Action-Step-Up (`rbac.go`, `stepup.go`), Origin-/CSRF-Prüfung,
Rate-Limits (`ratelimit.go`), TLS-Dateien/Pinning (`tls*.go`), Upload-/Update-Proxy (`update_upload.go`), Login-/Logout-Seiten
(`routes_proxy.go`), Gateway-eigene Self-Checks und Backend-Auth-Denial-Meldungen an die Control-Plane.

**Zugehörige Dateien:**
```text
gateway/argon2_linux.go
gateway/auth_kdf.go
gateway/crypto_helpers.go
gateway/go.mod
gateway/logo.go
gateway/main.go
gateway/mascot.go
gateway/ratelimit.go
gateway/rbac.go
gateway/routes_proxy.go
gateway/session_rotation.go
gateway/sessions.go
gateway/stepup.go
gateway/tls.go
gateway/tls_files.go
gateway/update_upload.go
```

**Dashboard-Integration:** Das Gateway liefert die HTML-Shell/Assets aus und proxyt `/api/v1/*`, SSE-Streams sowie
`/assets/*`; Login- und Session-Status sind von jeder Dashboard-Seite unabhängig. Der Browser sieht niemals das Backend-Token.

**Abhängigkeiten:** `control` Control-API (`/api/v1/status`, `/api/v1/auth/*`, `/api/v1/gateway/auth-denials`,
`/api/v1/updates/*`); systemd `gedefense-access.service.in`; TLS-Zertifikate; libargon2 über cgo (`argon2_linux.go`).
**Wird verwendet von:** Browser, Update-Upload, API-Clients; Kontrollfluss zurück in `gateway/routes_proxy.go:protectedProxy`.

**Anomalien:** Gateway-Routen sind nicht Teil der 164 Control-Routen; siehe §6.2. `update_upload.go` und
`control/server_handlers_updates.go` teilen den Update-Flow, haben aber getrennte Authentisierungs-/Größenlimits.

---

<a id="m-bootstrap"></a>
### 3.2 Control-Bootstrap, Konfiguration & Startup-Supervisor

**Zweck:** Prozessstart, Konfigurationsladen/Validieren, Wiring aller Engines, Startreihenfolge, Liveness/SD-Notify,
Memory-Hygiene und Systemkontrolle.

**Fähigkeiten:** CLI-Flags (`main.go`), Runtime-Wiring (`main_wire.go`, `main_runtime.go`), TOML-Parser/Validierung mit
Defaults (`config_parser*.go`, `config_defaults.go`, `config_validate.go`, `config_types.go`), Instanz-Singleton-Lock
(`instance_lock.go`), systemd-Ready/Status (`sdnotify.go`), Startup-Module/Supervisor/Auto-Ladder
(`startup_*.go`), System-/Trust-/Detection-Fabriken (`system_fabric.go`, `trust_fabric.go`, `detection_fabric.go`),
Kernel-Feature-Erkennung (`platform_caps.go`), Telemetrie/Desktop-Status (`telemetry_*.go`, `desktop_status*.go`),
Speicherhygiene (`memory_hygiene.go`), System-Restart (`system_restart.go`), Preflight (`preflight.go`).

**Zugehörige Dateien:**
```text
control/config.go
control/config_defaults.go
control/config_parser.go
control/config_parser_sections.go
control/config_types.go
control/config_validate.go
control/desktop_status.go
control/desktop_status_linux.go
control/desktop_status_other.go
control/detection_fabric.go
control/instance_lock.go
control/main.go
control/main_runtime.go
control/main_wire.go
control/memory_hygiene.go
control/platform_caps.go
control/preflight.go
control/sdnotify.go
control/startup_auto_ladder.go
control/startup_modules.go
control/startup_supervisor.go
control/status_core_mode.go
control/system_fabric.go
control/system_restart.go
control/telemetry_linux.go
control/telemetry_other.go
control/trust_fabric.go
```

**Dashboard-Integration:** `GET /api/v1/status`, `/bootz`, `/livez`, `/readyz` und SSE liefern die Bootstrap-/Systemwerte;
die Seite `system` und das Setup-Wizard nutzen diese Daten. Der Setup-Wizard (`setup-wizard.js`) spiegelt Teile des
Aktivierungsablaufs aus `AGENTS.md` §3.

**Abhängigkeiten:** alle Control-Engines (Wiring in `main_wire.go`), `settings`-Store, `state`, `release`, `core`.
**Wird verwendet von:** jeder Control-Prozess, systemd (`ExecStart`), Updater-Worker, Installer/Provisioning.

---

<a id="m-http"></a>
### 3.3 HTTP-API, Authentifizierung, RBAC & Middleware

**Zweck:** Der gesamte HTTP-Server der Control-Plane auf `127.0.0.1:9844`: Routing, Auth/RBAC, CSRF-/Origin-Schutz,
Rate-Limits, Replay-Schutz, Evidence-Intent-Gate, JSON-Fehlerdisziplin und SSE.

**Fähigkeiten:** 164 Routen (`server.go` + `server_handlers_*.go`), Bearer-Token-Auth mit konstantem Vergleich,
Rollenmodell `observer` (GET) / `operator` (Mutationen) in `rbac*.go`, Critical-Unlock/Step-Up für privilegierte Aktionen,
Mutation-Replay-Schutz über `X-VGT-Request-ID`, Evidence-Gate bei geschlossenem Ledger, Security-Header/CSP
(`server_handlers_middleware.go`), Rate-Limit/Brute-Force-Lockout, SSE (`/api/v1/stream`), Status-/Metricshandler
(`server_handlers_overview.go`), Human-Readable-Operatorfehler (`api_operator_messages.go`), temporäre Allowlist und
Test-Mode-Routen. Handler-Dateien: `server_handlers_{defense,defense_feeds,integrity,kinetic,lifecycle,middleware,overview,
permits,settings,support,titan_styx,transactions,updates,web,xdr,antispyware,compliance}.go`, `server_settings.go`,
`server_temporary_allowlist.go`, `server_test_mode.go`.

**Zugehörige Dateien:**
```text
control/api_operator_messages.go
control/rate_limit.go
control/rbac.go
control/rbac_auth.go
control/rbac_guard.go
control/rbac_types.go
control/server.go
control/server_handlers_antispyware.go
control/server_handlers_compliance.go
control/server_handlers_defense.go
control/server_handlers_defense_feeds.go
control/server_handlers_integrity.go
control/server_handlers_kinetic.go
control/server_handlers_lifecycle.go
control/server_handlers_middleware.go
control/server_handlers_overview.go
control/server_handlers_permits.go
control/server_handlers_settings.go
control/server_handlers_support.go
control/server_handlers_titan_styx.go
control/server_handlers_transactions.go
control/server_handlers_web.go
control/server_handlers_xdr.go
control/server_settings.go
control/server_temporary_allowlist.go
```

**Dashboard-Integration:** Frontend ruft alle Seiten über den in `control/web/api.js` zentralisierten `api()`-Wrapper
(`Authorization: Bearer …`, `X-VGT-Request-ID`, JSON/SSE); die Routen liefern die View-Daten. Siehe §4/§6.

**Abhängigkeiten:** `State`, `SettingsStore`, `PolicyStore`, `ReleaseController`, `EvidenceLedger`, `CaseEngine`, `XDREngine`,
`KineticEngine`, `L7Engine`, `Titan`, `Styx`, `ParserCellManager`, `Witness`, `UpdateWindow`.
**Wird verwendet von:** Gateway-Proxy, Dashboard, Update-Upload, CLI-Skripte, Tests, `gateway/auth-denials`-Reporting.

---

<a id="m-state"></a>
### 3.4 State, Telemetrie & Persistenz

**Zweck:** Zentraler, mutexgeschützter In-Memory-Zustand mit Snapshot-Projektion, Event-/Incident-Ringen, Blocks,
Settings-Spiegel, Schutzstatus und persistierten Zustandsdateien.

**Fähigkeiten:** `State` (`state.go`) mit Mutex, Blocks/Block-Deadlines, Events (Cap 250), Incidents, XDR-/L7-/Evidence-
Status, Sensor-Coverage, `KineticTelemetry`, `settings`-Spiegel und `testMode`-Zähler; `Snapshot()` (`state_metrics.go`)
liefert eine konsistente Projektion; `deriveProtectionStatus()` berechnet `protection.gaps/summary/effective`;
`state_persist.go` enthält Zustands-/Evidence-/Incident-Operationen (kein Datei-I/O; Events existieren nur im Ring/SSE,
`state_persist.go:302-321`); die Ablage erfolgt über Stores: Blocks in `policy.json` (`policy.go:732`, `config.go:41`),
Incidents in `incidents.jsonl` (`config.go:71`, `xdr_incidents.go:26-43`), FIM-Baseline in `fim-baseline.enc`
(`main_wire.go:148`), Runtime-Settings in `runtime-settings.json` + `.key` (`config.go:81`). `block_expiry.go` verwaltet
TTL-Abläufe; `SetSettings()` nur über zentrale Apply-Pfade. `security.go`/`security_roots.go` bündeln Validierungs-/Pfad-Härtung.

**Zugehörige Dateien:**
```text
control/block_expiry.go
control/state.go
control/state_metrics.go
control/state_persist.go
```

**Dashboard-Integration:** `/api/v1/status` liefert `Snapshot` (plus Top-Level `test_mode` im Wrapper
`server_handlers_overview.go:status`); SSE sendet Snapshots/Events; fast jede View liest daraus (`views_overview.js`,
`js/state.js`, `xdr.js`, `kinetic.js`, `protection.js`, …).

**Abhängigkeiten:** `RuntimeSettings`, `EvidenceLedger`, `FIMEngine`, `TitanEngine`, `TransactionEngine`, `CaseEngine`,
`GaiaCellsAdapter`, `ParserCellManager`, `KineticTelemetry`, `SensorCoverage`.
**Wird verwendet von:** allen Engines und Handlern; `main_wire.go` ruft `state.SetSettings(settings.Get())`.

---

<a id="m-settings"></a>
### 3.5 Runtime-Settings & Fabric Settings Engine

**Zweck:** Versionierter, authentifizierter Runtime-Settings-Store mit Modul-Namespaces, Schema, Vorschau/Diff, Apply,
Historie und Rollback.

**Fähigkeiten:** `SettingsStore` (`runtime_settings.go`, `runtime_settings_store.go`) mit HMAC-SHA-256/MAC über Settings und
History, atomarem Persist, Revision/History; Schema und Modul-Metadaten (`fabric_schema.go`), Validierung
(`fabric_settings_validate.go`, `runtime_settings_apply.go`, `module_settings_v61.go`), Preview/Diff/Risiko/Apply-Klassen
(`fabric_settings.go`, `fabric_settings_projection.go`), Import/Export/Search/Drift (`fabric_surface*.go`), getrennte
23 Fabric-Namespaces (`fabric_settings.go:78-87`): `kinetic`, `network`, `protection`, `xdr`, `l7`, `threat_intel`,
`hardening`, `integrity`, `boot_trust`, `policy_trust`, `forensics`, `system`, `detection`, `styx`, `titan_exec`,
`parser_cells`, `lockdown`, `witness`, `web_exposure`, `worker_guard`, `tls_sensor`, `lpe_guard`, `edge_proxy`; zusätzlich
das Pointer-Feld `test_mode` (`*TestModeSettings`, `omitempty`; kein Fabric-Listeneintrag). `titan`/`feeds` sind **keine**
Settings-Namen; Titan-Exec heißt `titan_exec`, Feeds laufen unter `threat_intel`. **Test-Mode-Validierung:** CIDR-Pflicht, TTL-Pflicht/max. 24 h, IPv4 ≥ /24, IPv6 ≥ /64, keine
Default-Routen; `validateRuntimeSettings` toleriert beim Laden ein abgelaufenes Fenster (pure Decision behandelt es inaktiv).

**Zugehörige Dateien:**
```text
control/fabric_schema.go
control/fabric_settings.go
control/fabric_settings_projection.go
control/fabric_settings_validate.go
control/fabric_surface.go
control/fabric_surface_api.go
control/module_settings_v61.go
control/module_settings_v61_edge.go
control/runtime_settings.go
control/runtime_settings_apply.go
control/runtime_settings_store.go
control/runtime_settings_types.go
```

**Dashboard-Integration:** `settings`-View (Tabs via `fabric-settings.js`, `fabric-surface.js`, Loader/Apply in
`js/views_overview.js`), `GET/PUT /api/v1/settings/{module}`, Preview/History/Schema/Search; `fabric-settings.js`
mountet dieselben Fabric-Tabs in 22 Views (`FABRIC_MODULES`, `initFabricSettingsTabs`), die `GET /api/v1/settings/{module}`
lazy laden. `settings/schema`, `/settings/drift`, `/settings/history` werden bereits beim App-Init geladen
(`app.js` / `fabric-surface.js`). Test-Mode hat eigene API, aber (noch) keine dedizierte Web-UI.

**Abhängigkeiten:** `State`, `APIServer.applyRuntimeSettings` (verteilt an XDR, L7, Feeds, Witness, Integrity, System,
Release, Kinetics, etc.), Krypto-Key-Material, `validateRuntimeSettings`.
**Wird verwendet von:** allen Konfigurations-Handlern, `main_wire.go`, `parser_cells`, `hardening`, `updater`.

---

<a id="m-kinetic"></a>
### 3.6 Kinetic Defense Engine (XDP/TC + Response-Pipeline)

**Zweig:** Netzwerk-Verteidigung auf Basis von eBPF/XDP-Drops, Flood-/Portscan-/Subnet-Erkennung und automatischer
Containment-Entscheidung mit Sicherheitsgates.

**Fähigkeiten:** Sliding-Window-/Strike-/Velocity-/Portscan-Tracking (`kinetic_engine.go`, `kinetic_eval.go`,
`kinetic_rules.go`, `kinetic_probes.go`, `kinetic_types.go`, `kinetic_cache.go`), Live-/Event-/Source-/Map-Projektionen
(`kinetic_live.go`), Response-Gates (`kinetic_response.go`: Emergency Stop → Allowlist → Broad-Sector → AutoContain-Scope →
Subnet-Evidence → Live Release/Sensor/Policy → Token Bucket → Backoff-TTL → Mode/AddBlock → Core-Sync),
Batch-Commit/Cleanup (`kinetic_runtime.go`), XDR-Kontext/Incident-Anreicherung (`kinetic_xdr_context.go`).
**Test-Mode:** `ExecuteDecision` prüft nach Gate 6 (Backoff-TTL) und vor Gate 7 (Enforcement-Mode) `testModeSuppressesIPBan(...)`; bei Treffer kein `AddBlockAt`/
`coreAddContainment`, aber Incident, Evidence (`block_without_ban`, `would_ttl_seconds`), Zähler und Sentinel
`ErrSuppressedByTestMode`. L7-403-Strikes werden über `l7`-Sink korreliert (`kinetic_rules.go`, `BUG-02`).

**Zugehörige Dateien:**
```text
control/kinetic_cache.go
control/kinetic_engine.go
control/kinetic_eval.go
control/kinetic_live.go
control/kinetic_probes.go
control/kinetic_response.go
control/kinetic_rules.go
control/kinetic_runtime.go
control/kinetic_types.go
control/kinetic_xdr_context.go
```

**Dashboard-Integration:** `kinetic`-View (`control/web/kinetic.js`, `geo-map.js` mit jsVectorMap `#kineticGeoMap`) mit
`/api/v1/kinetic/*`, `/api/v1/blocks`, `/api/v1/allowlist`; Overview-Threat-Map (`overview-map*.js`), Protection Center
(`protection.js`).

**Abhängigkeiten:** `coreipc` (`CoreClient.ContainAdd/Delete`, `AllowAdd/Delete`), `State`, `ReleaseController`, `PolicyStore`,
`SettingsStore`, `XDREngine`/`Correlator`, `L7Engine`-Sink, `test_mode`.
**Wird verwendet von:** XDP/TC-Ingress-Events, L7-Strike-Korrelation, `server_handlers_kinetic.go`,
`server_handlers_defense.go`, `release_gate.go` (Auto-Degrade/Readiness).

---

<a id="m-l7"></a>
### 3.7 L7-WAF, Normalisierung, Edge-Proxy & TLS-ClientHello

**Zweck:** Native Go-Inspektion auf HTTP/Anwendungsebene inklusive Inline-Edge-Socket als Reverse-Proxy vor dem
Webserver-Origin; TLS-ClientHello-/SNI-Auswertung ohne MITM-Entschlüsselung.

**Fähigkeiten:** Request-Normalisierung/Decode/Kanonisierung (`l7_normalize.go`, `l7_decode.go`, `l7_canonical_643.go`),
Regel-Familien/Detektoren mit Prefilter (`l7_detectors.go`, `l7_detector_prefilter.go`, `l7_candidates*.go`,
`l7_types.go`), JSON-/Form-/Multipart-/Raw-Body-Grenzen und Airlock-Anbindung (`l7_raw_body_airlock.go`, `l7_body_fastpass.go`),
SQL-/Template-/Encoding-Erkennung (`l7_sql.go`, `l7_text_chunks.go`), Rate-Limits (`l7_rate_limit.go`), Response-
Inspektion (`l7_response.go`), HTTP-Server auf Unix-Socket (`l7_server.go`: `/v1/inspect`, `/v1/tls/clienthello`), Inline-
Proxy mit Upstream-Watchdog (`l7_edge.go`, `l7_upstream_watchdog.go`), Socket-Peer-Credentials (`l7_peer_linux.go`),
Webserver-Discovery/Selbsttest/Integration (`l7_discovery_linux.go`, `l7_selftest.go`, `l7_integration*.go`), TLS-Sensor
(`l7_tls.go`), Settings/Defaults (`l7_fabric_settings.go`, `l7_validate.go`), Typen (`l7_types.go`).

**Zugehörige Dateien:**
```text
control/l7_body_fastpass.go
control/l7_candidates.go
control/l7_candidates_query.go
control/l7_canonical_643.go
control/l7_decode.go
control/l7_detector_prefilter.go
control/l7_detectors.go
control/l7_discovery_linux.go
control/l7_discovery_other.go
control/l7_edge.go
control/l7_engine.go
control/l7_fabric_settings.go
control/l7_integration.go
control/l7_integration_api.go
control/l7_normalize.go
control/l7_peer_linux.go
control/l7_peer_other.go
control/l7_rate_limit.go
control/l7_raw_body_airlock.go
control/l7_response.go
control/l7_selftest.go
control/l7_server.go
control/l7_sql.go
control/l7_text_chunks.go
control/l7_tls.go
control/l7_types.go
control/l7_upstream_watchdog.go
control/l7_validate.go
```

**Dashboard-Integration:** `l7`-View (`control/web/l7.js`, `l7-integration.js`) → `/api/v1/l7/findings`,
`/api/v1/l7/integration`, `/api/v1/l7/selftest`, `/api/v1/status`. `cms`-View und Protection Center lesen L7-Zähler aus
Snapshot; `inline_healthy`, `mode`, `blocked_total`, `requests_total` erscheinen in `status.l7`/Dashboard-Karten.

**Abhängigkeiten:** `State`, `SettingsStore`, `XDREngine` (Findings/Incidents), `AirlockInspector`, `ReleaseController`
(`canBlock`), `CoreClient` (TLS-Sensor/Capture), `KineticEngine`-HTTPBlockSink, `CMS`-Bridge.
**Wird verwendet von:** Nginx-`proxy_pass` über `unix:/run/vgt-gedefense-l7/edge.sock`, Gateway-Web-Schutz, CMS-Traffic,
Test-Mode (L7 bleibt unberührt).

---

<a id="m-cms"></a>
### 3.8 CMS-Defense, PHP-Runtime & TLS-Sensor

**Zweck:** CMS-spezifische Angriffsflächen-/Integritätsprüfung (WordPress etc.), PHP-Laufzeitkontext und
TLS-Handshake-/ALPN-Telemetrie des `gedefense-capture-helper`.

**Fähigkeiten:** CMS-Status/Metadaten, Bridge-Key-Rotation/Revoke (`cms.go`, `cms_api.go`, `cms_stat_linux.go`,
`cms_stat_other.go`), PHP-FPM-/Runtime-Kontext (`php_runtime.go`), Edge-Proxy-Konfiguration (`edge_proxy.go`), TLS-Sensor-
Status/Flows/Handshakes (`tls_sensor.go`, `tls_sensor_api.go`). Reine Linux-spezifische Teile via `*_linux.go`/`*_other.go`.

**Zugehörige Dateien:**
```text
control/cms.go
control/cms_api.go
control/cms_stat_linux.go
control/cms_stat_other.go
control/edge_proxy.go
control/php_runtime.go
control/tls_sensor.go
control/tls_sensor_api.go
```

**Dashboard-Integration:** `cms`-View (`cms.js`, `cms.css`) → `/api/v1/cms`, `/api/v1/cms/bridge/rotate`,
`/api/v1/cms/bridge/revoke`; `tls-sensor`-View (`v61/tls.js`, `v61/tls.css`) → `/api/v1/tls-sensor/{status,flows,handshakes}`;
`edge-proxy`-View (`v61/edge.js`, `v61/edge.css`) → `/api/v1/edge-proxy/{status,restart}`.

**Abhängigkeiten:** `l7`, `CoreClient`/Capture-Helper, `SettingsStore`, `XDREngine`.
**Wird verwendet von:** `server_handlers_*`, Nginx-Integration, Dashboard.

---

<a id="m-webposture"></a>
### 3.9 Web-Posture: Web Exposure, WorkerGuard & LPE-Guard

**Zweck:** Externe Web-Expositions-Erkennung, Schutz von Web-Worker-Pools und LPE-Oberflächenbegrenzung (Module A–D aus
6.1.0, `v61_engines.go` bündelt die Engine-Verdrahtung).

**Fähigkeiten:** Web-Exposure-Scan/Advisories/Katalog (`web_exposure.go`, `internal/webposture`), WorkerGuard
Prozess-/Cgroup-Erkennung, Crash-Storm-/Lifecycle-Schutz (`worker_guard*.go`, `internal/workerguard`), LPE-Guard-Plan/
Apply (Socket-Policy, StyX-Profil, ASLR; `lpe_guard.go`, `internal/lpeguard`), Panel-Preflight (`panel_preflight_*.go`),
Plattformunterschiede via `*_other.go`.

**Zugehörige Dateien:**
```text
control/lpe_guard.go
control/panel_preflight_linux.go
control/panel_preflight_other.go
control/v61_engines.go
control/web_exposure.go
control/worker_guard.go
control/worker_guard_api.go
control/worker_guard_lifecycle.go
control/worker_guard_sources.go
```

**Dashboard-Integration:** Views `web-exposure` (`v61/exposure.js`, `exposure.css`), `worker-guard` (`v61/workers.js`,
`workers.css`), `lpe-guard` (`v61/lpe.js`, `lpe.css`) mit den jeweiligen `/api/v1/{web-exposure,worker-guard,lpe-guard}/*`-
Routen; `lpe-guard/apply` nur Operator und mit bestätigtem Plan.

**Abhängigkeiten:** `worker_guard`-Scan (Basis für LPE-Socket-Policy), StyX-/Settings-Pfad, Core (ASLR/Sysctl),
Audit-/Evidence-Ledger.
**Wird verwendet von:** `main_wire.go` (`v61`-Engines), Dashboard, `AGENTS.md` §3.4–3.6.

---

<a id="m-xdr"></a>
### 3.10 XDR-Kern: Regeln, Verhalten, Lineage, Korrelation, Incidents & Recovery

**Zweck:** Host-, Netzwerk- und L7-Ereignisse zu bewerteten Incidents/Ketten korrelieren, verhaltensbasiert anreichern,
Antwortentscheidungen treffen und forensisch persistieren.

**Fähigkeiten:** Prozess-/Netzwerk-Sampling (`xdr.go`, `xdr_linux.go`), Regel-Engine/Profile/Overrides (`xdr_rules.go`),
DAG-/Lineage-/Behavior-Modelle (`xdr_dag.go`, `xdr_lineage.go`, `behavior.go`), Incident-Dedupe/Ring/Log
(`xdr_incidents.go`, `xdr_log.go`), Korrelation/Graph (`xdr_correlator.go`), Recovery/Repair (`xdr_recovery*.go`),
Schutz paketierter systemd-Infrastrukturdienste vor der Ransomware-Rename-Storm (`xdr_systemd_services.go`) und Ransom-Events (Freeze → Tree-Kill/GROUP_CONT, `xdr_ransom.go`), SBC-Fusion/GIEF/Explainability (`sbc_*.go`,
`gief*.go`, `explainability.go`), L7-/Low-Slow-/DNS-Tunnel-Erkennung (`xdr_l7.go`, `xdr_low_slow.go`, `dns_tunnel*.go`),
Ransomware-Prozessbezug (`ransom_proc.go`), Morpheus RASP (`morpheus_rasp.go`), Allow-Sync/Baseline
(`xdr_allow_sync.go`, `xdr_baseline*.go`), Kernel-Sensor-Anbindung (§3.11).

**Zugehörige Dateien:**
```text
control/behavior.go
control/dns_tunnel.go
control/dns_tunnel_report.go
control/dns_tunnel_signals.go
control/explainability.go
control/gief.go
control/gief_types.go
control/morpheus_rasp.go
control/ransom_proc.go
control/sbc_fusion.go
control/sbc_graph.go
control/sbc_types.go
control/xdr.go
control/xdr_allow_sync.go
control/xdr_baseline.go
control/xdr_baseline_startup.go
control/xdr_correlator.go
control/xdr_dag.go
control/xdr_incidents.go
control/xdr_l7.go
control/xdr_lineage.go
control/xdr_linux.go
control/xdr_log.go
control/xdr_other.go
control/xdr_ransom.go
control/xdr_recovery.go
control/xdr_recovery_api.go
control/xdr_rules.go
control/xdr_systemd_services.go
control/xdr_types.go
```

**Dashboard-Integration:** `xdr`-View (`control/web/xdr.js`) → `/api/v1/status`, `/api/v1/xdr/{profiles,integrity,integrity/verify,recovery,sec-crit,sbc,review*,permits*,incidents/*/ack}`, `/api/v1/chameleon/*`; `antispyware`, `threat-intel`, `protection`, `overview` lesen Status/Incidents aus Snapshot; `forensics` (`loadQuarantine`/`loadCases`) versorgt Cases/Quarantäne. SSE verteilt neue Incidents live.

**Abhängigkeiten:** `State`, `EvidenceLedger`, `PolicyStore`, `ResponseEngine`, `CaseEngine`, `ResponseEngine`,
`CoreClient` (Kernel-Sensoren), `SettingsStore`, `ReleaseController`.
**Wird verwendet von:** `KineticEngine`-Kontext (`kinetic_xdr_context.go`), L7-Findings, `server_handlers_xdr.go`,
`compliance_*`, `cases.go`, XDR-Kernelsensoren (sie speisen Incidents).

---

<a id="m-xdrkernel"></a>
### 3.11 XDR-Kernelsensoren / Anti-Spyware (AP-0–AP-9, S16–S21)

**Zweck:** Kernelnahe Erkennung von Rootkits, versteckten Prozessen/Sockets/LKMs, Credential-Diebstahl, Prozess-Manipulation,
Persistenz, Ransomware, `io_uring`-Evasion, Self-Tamper und Low-and-Slow-Exfiltration — gespeist aus eBPF-Maps/Ringbufs.

**Fähigkeiten (Go-Steuerung + Parser):** `xdr_bpfguard*` (Attach-Time-BPF-Rootkit-Wächter), `xdr_credguard*`
(Credential/Prozessmemory), `xdr_crossview*` (8-Domänen-Abgleich `/proc`/Netlink/BPF-IDs), `xdr_execinode`
(BTF-Inode-Trust), `xdr_kernel_hooks*` (LKM/Ftrace/Kernel-Hooks), `xdr_persistence*` (Persistenzpfade/Dateien/Sessions),
`xdr_sec_crit*` (Security-Critical-Events/Flood-Schutz), `xdr_selfguard` (SelfGuard/Canary), `xdr_syslog_guard.go`
(Log-Saturation/Syslog), `xdr_low_slow.go` (S21-Taint/opening), `xdr_maintenance.go`/`xdr_panel_maintenance.go`
(systemd-/Panel-Schutz), `xdr_prevention_core.go`/`xdr_prevention_trust.go` (Kernel-Prevention-Vertrauen), jeweils
`*_policy.go`-Sync und `*_report.go`-Status. **AP-Stufen (10 Defense Planes, `docs/ANTISPYWARE.md`):** AP-0 Static-PIE-musl-Core & SelfGuard; AP-1 BTF `exec_inode` &
CredentialGuard; AP-2 Attach-Time `BPF_GUARD`; AP-3 8-Domain CrossView; AP-4 `KernelHooks` (`io_uring`, LKM-Audit); AP-5
PersistenceGuard/Memory-Scraping/Peripheral Guard; AP-6 StyX-Phase-2 (PCR)/DNS-Tunnel/GIEF-SBC-Fusion; AP-7 Titan-Exec,
Fanotify, RansomSensor, PermitV1 & Parser Cells; AP-8 Chameleon & Deception-Canaries; AP-9 ARES Self-Defense. **S20/S21
(6.4.4/6.4.5):** S20 read-only `O_NOFOLLOW`-Tail-Watcher für `/var/log/syslog` (`XDR.S20.LOG_SATURATION`); S21
`LOW_SLOW_TAINT` (`LruHashMap`, 4.096 Einträge, 120 s TTL, `KERNEL_PROBE_KIND_LOW_SLOW_OPEN = 5`) + Egress-Tainting
(`XDR.S21.LOWSLOW_BEACON`).

**Zugehörige Dateien (Go):**
```text
control/xdr_bpfguard.go
control/xdr_bpfguard_inode_linux.go
control/xdr_bpfguard_inode_other.go
control/xdr_bpfguard_policy.go
control/xdr_bpfguard_report.go
control/xdr_credguard.go
control/xdr_credguard_policy.go
control/xdr_crossview.go
control/xdr_crossview_policy.go
control/xdr_crossview_report.go
control/xdr_execinode.go
control/xdr_kernel.go
control/xdr_kernel_hooks.go
control/xdr_kernel_hooks_policy.go
control/xdr_kernel_hooks_report.go
control/xdr_low_slow.go
control/xdr_maintenance.go
control/xdr_panel_maintenance.go
control/xdr_persistence.go
control/xdr_persistence_policy.go
control/xdr_persistence_report.go
control/xdr_prevention_core.go
control/xdr_prevention_trust.go
control/xdr_sec_crit.go
control/xdr_sec_crit_flood.go
control/xdr_sec_crit_report.go
control/xdr_selfguard.go
control/xdr_syslog_guard.go
```

**Dashboard-Integration:** `antispyware`-View (`js/views_antispyware.js`, CSS `v61/base.css`) → `/api/v1/antispyware/status`; XDR-Incident-Details in `xdr`/`forensics`; `overview`-Statuskarten, Protection Center; S20/S21: `XDR.S20.LOG_SATURATION` / `XDR.S21.LOWSLOW_BEACON`.

**Abhängigkeiten:** `CoreClient`/`coreipc_*.go`-Parser, eBPF-Maps, `State`, `EvidenceLedger`, `SettingsStore`,
`ReleaseController` (Enforce-Gates), `XDR`-Korrelator.
**Wird verwendet von:** `XDREngine.evaluate`, `xdr_correlator.go`, `server_handlers_antispyware.go`, `compliance_eval.go`.

---

<a id="m-evidence"></a>
### 3.12 Evidence Ledger, Forensik & Audit-Export

**Zweck:** Manipulationserkennbare, signierte, verschlüsselte Evidenzkette für sicherheitsrelevante Ereignisse inklusive
Rotation, Archivierung, Prüf-/Exportwegen.

**Fähigkeiten:** Append-only-Ledger (`evidence_ledger.go`, `evidence_ledger_crypto.go`, `evidence_batch.go`,
`evidence_batch_recovery.go`), Hash-Kette/Checkpoints/Signaturen (Ed25519 V1 legacy + ML-DSA-87 V2, `pqc_evidence.go`),
Verify-/Query-Pfade (`evidence_ledger_query.go`, `evidence_record_verify.go`), Rotation/Retention/Archiv-Gzip
(`evidence_rotation.go`, `evidence_retention_policy.go`, `evidence_archive_gzip.go`), Forensik-Service/Export
(`forensics.go`, `forensics_fabric.go`, `pqc_forensics.go`). Seit Test-Mode: optionale Evidenzfelder `action`,
`test_mode`, `would_ttl_seconds`, `rule_id` (omitempty, kanonisch ans Ende gestellt — Alt-Records byte-identisch).

**Zugehörige Dateien:**
```text
control/evidence_archive_gzip.go
control/evidence_batch.go
control/evidence_batch_recovery.go
control/evidence_ledger.go
control/evidence_ledger_crypto.go
control/evidence_ledger_query.go
control/evidence_record_verify.go
control/evidence_retention_policy.go
control/evidence_rotation.go
control/forensics.go
control/forensics_fabric.go
```

**Dashboard-Integration:** `integrity`-/`boot`-/`forensics`-Views nutzen `/api/v1/evidence`, `/api/v1/evidence/verify`,
`/api/v1/forensics/export`, `/api/v1/xdr/integrity*`, `/api/v1/cases`, `/api/v1/quarantine`.

**Abhängigkeiten:** `State`, `StorageCipher` (`storage_crypto.go`), Signaturschlüssel (Ed25519/ML-DSA-87, `pqc_*.go`),
Witness-Outbox, CaseEngine, Settings (Retention).
**Wird verwendet von:** fast allen Sicherheitsengines (Kinetic, XDR, Auth-Middleware, Actions, Test-Mode).

---

<a id="m-cases"></a>
### 3.13 Cases & Review-Queue

**Zweck:** Korrelierte Incidents zu bearbeitbaren Fällen bündeln und menschliche Prüfungen persistent/queued verwalten.

**Fähigkeiten:** `cases.go` (CaseEngine, IngestIncident, Fingerprints, Statuswechsel, Case-Observations/-Titel-
Empfehlungen), `review_queue*.go` (API, Store, Typen, bounded TTL/Dedupe), Persistenz/Recovery, API-
Handler (`server_handlers_xdr.go` u. a.).

**Zugehörige Dateien:**
```text
control/cases.go
control/review_queue.go
control/review_queue_api.go
control/review_queue_store.go
control/review_queue_types.go
```

**Dashboard-Integration:** `xdr`-/`forensics`-Views und `/api/v1/cases` (Status/Reklassifizierung), Review-Queue-Panel
(`/api/v1/xdr/review*`).

**Abhängigkeiten:** `State`, `EvidenceLedger`, `XDREngine.Incidents`, `server_handlers_xdr.go`.
**Wird verwendet von:** Compliance-Reports (offene Fälle), Forensics-UI, Incident-Lifecycle.

---

<a id="m-integrity"></a>
### 3.14 FIM, Boot-Trust, Hardening, Paket- & Kernel-Advisories

**Zweck:** Datei-/Paket-/Boot-Integrität und reversible System-Härtung (CIS/BSIG-Basis) mit Nachweisen.

**Fähigkeiten:** FIM-Baseline/Scan/Release-Rebaseline (`fim.go`, `fim_rebaseline.go`, `chronos_fim.go`,
`integrity_watch_linux.go`, `integrity_fabric.go`), Paketintegritäts-Scanner (`package_integrity*.go`), Measured-Boot/TPM/
UEFI-Trust & Boot-Bewertung (`boot_trust*.go`), Hardening-Posture/CIS-Katalog (`hardening_posture*.go`), Sysctl-Profil-
Transaktionen (`hardening_sysctl.go`, `hardening_fabric.go`), Mitigation-Guard/Restore (`mitigation_guard.go`,
`mitigation_restore.go`), Kernel-Advisory-DB/Evaluation (`kernel_advisories_*.go`).

**Zugehörige Dateien:**
```text
control/boot_trust.go
control/boot_trust_eval.go
control/boot_trust_local.go
control/boot_trust_tpm.go
control/boot_trust_uid_linux.go
control/boot_trust_uid_other.go
control/chronos_fim.go
control/fim.go
control/fim_rebaseline.go
control/hardening_fabric.go
control/hardening_posture.go
control/hardening_posture_cis.go
control/hardening_sysctl.go
control/integrity_fabric.go
control/integrity_watch_linux.go
control/integrity_watch_other.go
control/kernel_advisories_db.go
control/kernel_advisories_eval.go
control/mitigation_guard.go
control/mitigation_restore.go
control/package_integrity.go
control/package_integrity_linux.go
control/package_integrity_other.go
```

**Dashboard-Integration:** `integrity`-View (`js/views_logs_audit.js`; Malware-Scan-Block aus `js/views_xdr_spyware.js`
mit `app.js`-Handler) → `/api/v1/fim*`, `/api/v1/evidence*`, `/api/v1/package-integrity*`, `/api/v1/malware/scan`;
`boot`-View → `/api/v1/boot-trust`; `hardening`-View (`js/views_overview.js`) →
`/api/v1/hardening/posture`, `/api/v1/kernel/exposure`, `/api/v1/kernel/mitigation*`, `/api/v1/transactions/*`.

**Abhängigkeiten:** `State`, `CoreClient` (Sysctl/Hardening-Profile), FIM-Verschlüsselung, `SettingsStore`, `PolicyStore`,
`EvidenceLedger`, `Titan`-Rebaseline.
**Wird verwendet von:** `release_gate`/Readiness, Integrity-Middleware, Compliance-Bewertung, `transaction`-Applier.

---

<a id="m-release"></a>
### 3.15 Policy, Release-Gate, Transaktionen, Permits & ResponseEngine

**Zweck:** Steuerungs- und Freigabeschicht: signierte Policies, Phasenmodell Observe/Canary/Enforce, reversible
Transaktionen, PermitV1-Ausnahmen und TTL-basierte Prozessantworten.

**Fähigkeiten:** Policy-Persistenz/Signatur/Verify (`policy.go`, `pqc_policy.go`), Release-Phasen/Safety-Gates/Soak/
Auto-Degrade/Readiness (`release.go`, `release_gate.go`, `release_soak.go`, `release_manifest.go`), Transaktions-Engine
mit Preview/Apply/Verify/Reverse + Applier (`transactions.go`, `transactions_reconcile.go`, `hardening_sysctl.go`,
`system_restart.go`), PermitV1-Broker/Store/Profile/Eval (`permit_broker.go`, `permit_eval.go`, `permit_profiles.go`,
`permit_store*.go`, `permit_types.go`, `pqc_permit.go`), reversible Prozessantworten (`response_engine.go`),
Signatur-/Root-of-Trust-Wege (`pqc_signer.go`, `pqc_rootsign*.go`, `trust_fabric.go`).

**Zugehörige Dateien:**
```text
control/permit_broker.go
control/permit_eval.go
control/permit_profiles.go
control/permit_store.go
control/permit_store_lifecycle.go
control/permit_store_validate.go
control/permit_types.go
control/policy.go
control/release.go
control/release_gate.go
control/release_manifest.go
control/release_soak.go
control/response_engine.go
control/transactions.go
control/transactions_reconcile.go
```

**Dashboard-Integration:** `release`-View wird aus `js/state.js` (Snapshot) gerendert; Formulare/Handler in `app.js` →
`/api/v1/release/{transition,emergency-stop,emergency-stop/clear}`. `protection`-View (`protection.js`) nutzt zusätzlich
`/api/v1/release/readiness`; `/api/v1/release` existiert als Route, wird aber von `api.js:getRelease` nur importiert und
nirgends aufgerufen. `policy`-View (Snapshot + Fabric-Tab `policy_trust`), `xdr`-Permits, `hardening`/`settings`-
Transaktionen.

**Abhängigkeiten:** `SettingsStore`, `State`, `PolicyStore`, `CoreClient` (Kernel-Policy-Verifikation), `EvidenceLedger`,
`CaseEngine`, `Titan`, `Styx`, `L7`, `XDREngine`.
**Wird verwendet von:** sämtlichen aktiven Antwortpfaden und jedem Phasenwechsel; Test-Mode greift nur in Antwortpfade ein,
nicht in Release-Gates.

---

<a id="m-crypto"></a>
### 3.16 Krypto, Speicherverschlüsselung, PQC & Release-Signatur

**Zweck:** Vertrauensanker für ruhende Daten, Signaturen, IPC-Schutz und Release-/Feed-/Permit-Verifikation.

**Fähigkeiten:** AES-256-GCM-Storage-Envelope/KDF (`storage_crypto.go`, `kdf_storage.go`), HMAC-/KMAC-MAC-Pfade
(`mac_behavior.go`, `mac_incident.go`, `pqc_*.go`), ML-DSA-87 (Go-1.27-Stdlib), hybride Root-/Release-/TUF-/GeoIP-
Signaturen (ML-DSA-87 + SLH-DSA-SHAKE-256s; `pqc_rootsign.go`, `release_manifest.go`), eigene
SLH-DSA-SHAKE-256s-Implementierung mit KAT-Vektoren (`control/pqc/slhdsa`), KMAC256 (`control/pqc/kmac.go`),
Policy-/Evidence-/Forensik-/Permit-Signaturschemata (`pqc_policy.go`, `pqc_evidence.go`, `pqc_forensics.go`,
`pqc_permit.go`), Root-/Offline-Signatur (`pqc_rootsign*.go`, `releasekey`), Dual-Verify-Migrationsfenster.
**Wichtig:** Policy und Evidence sind **Dual-Verify** (jeweils V1 Ed25519 **oder** V2 ML-DSA-87, keine gemeinsame
Hybridsignatur); hybrid signiert werden nur Root-/Release-/TUF-/GeoIP-Artefakte.
Roots werden deterministisch aus Seed abgeleitet; Builds pinnen Release-Public-Keys per ldflags.

**Zugehörige Dateien:**
```text
control/kdf_storage.go
control/mac_behavior.go
control/mac_incident.go
control/pqc_evidence.go
control/pqc_forensics.go
control/pqc_permit.go
control/pqc_policy.go
control/pqc_rootsign.go
control/pqc_rootsign_keys.go
control/pqc_signer.go
control/storage_crypto.go
```

**Dashboard-Integration:** Keine eigene View; Status-/Policy-/Evidence-Fingerprints und Signatur-/Verify-Ergebnisse
erscheinen in `integrity`, `policy`, `settings`, `release`, `compliance`.

**Abhängigkeiten:** Go-Stdlib Krypto (`crypto/mlkem?`/ML-DSA nach Go-1.27, SHA-3/SHAKE, Ed25519) und Eigenbibliotheken
unter `control/pqc/`; `SettingsStore`; `PolicyStore`; `EvidenceLedger`; Release-Pin `internal/updater`.
**Wird verwendet von:** allen Signatur-/Verify-Pfaden, Settings, Evidence, Forensik, Feeds, Updater, Tests
(`*_test.go`, `control/pqc/**`).

---

<a id="m-feeds"></a>
### 3.17 Threat Intelligence, Feeds, TUF & Feed-Signierung

**Zweck:** signed/verifizierte Threat-Intel-Daten (Block-/Correlate-/Annotate-Indizes), TUF-Manifest-/Schutz-/Epoch-
Gates und sichere Anwendung auf Kernel-Regeln.

**Fähigkeiten:** FeedManager/Store/Apply/Manifest (`feeds.go`, `feeds_manager.go`, `feeds_store.go`, `feeds_apply.go`,
`feeds_manifest.go`), TUF-Manifest/Verify/Guard/Gate/Shadow/Epoch (`tuf_*.go`), Status `NEVER_SYNCED`/OK/PARTIAL/ERROR.
Der reine Feed-Kern liegt seit Welle 3C in `internal/feeds/` (Layer 3; nur Stdlib + `internal/config` +
`internal/settings`): Parser/JSON-/Content-Type-Bounds (`parser.go`), Token-/SSRF-/Anti-Poisoning-Validierung
(`token.go`, `prefix.go`, `reserved.go`), Threat-Index/Fingerprint/Masken (`index.go`), Line-Klassifikation `classify.go`,
Typen/State-Envelope/Signaturdomäne `types.go`, `LockState` `lock.go`, Transient-Fehler `transient.go`. Root-Fassade
`feeds_compat.go` hält Altnamen; `ThreatIntelLock` bleibt als dünner Mutex-/Feldadapter (unveränderter Test). Feed-
Signaturprüfung (`feed_signing_verify.go`, `feed_tuf_manifest.go`) und `feeds_apply.go` synchronisieren Indizes in
Core/Kinetic.
**Opt-in:** Auto-Enforce bleibt standardmäßig aus; TUF-Vertrauen muss gepinnt sein.

**Zugehörige Dateien:**
```text
control/feed_signing_verify.go
control/feed_tuf_manifest.go
control/feeds.go
control/feeds_apply.go
control/feeds_compat.go
control/feeds_manager.go
control/feeds_manifest.go
control/feeds_store.go
control/internal/feeds/classify.go
control/internal/feeds/index.go
control/internal/feeds/lock.go
control/internal/feeds/parser.go
control/internal/feeds/prefix.go
control/internal/feeds/reserved.go
control/internal/feeds/token.go
control/internal/feeds/transient.go
control/internal/feeds/types.go
control/threat_intel_fabric.go
control/tuf_epoch.go
control/tuf_gate.go
control/tuf_guard.go
control/tuf_manifest.go
control/tuf_manifest_verify.go
control/tuf_regex.go
control/tuf_shadow.go
```

**Dashboard-Integration:** `threat-intel`-View (`control/web/threat-intel.js`) → `/api/v1/feeds/status`,
`/api/v1/feeds/sync`, `/api/v1/feeds/apply`; Overview/Protection zeigen Feed-Status/Geo.

**Abhängigkeiten:** `SettingsStore`, `CoreClient`, `KineticEngine`, `State`, TUF-Roots/Signing-Keys, `EvidenceLedger`.
**Wird verwendet von:** `main_wire.go`, `release_gate`/Readiness (Feed-Blocker), `compliance_eval.go`.

---

<a id="m-deception"></a>
### 3.18 Deception, Airlock & verschlüsselte Quarantäne

**Zweck:** Köder/Täuschung (Honeytokens, Canaries, Deception-Testzugriff), sichere Inspektion von Uploads/Requests und
verschlüsselte Aufbewahrung von Malware-Proben.

**Fähigkeiten:** Deception-Engine/Tokens/Testzugriff (`deception.go`, `canary_sensor.go`), Airlock für Upload-/Raw-Body-
Inspektion (`airlock.go`, `airlock_request_body.go`), Go-seitige Quarantäne-API/Metadaten/Pruning (`quarantine.go`, `quarantine_prune.go`); der verschlüsselte Vault
(AES-256-GCM), Pfadschutz und Restore liegen im Rust-Core (`rust/gedefense-core/src/quarantine/crypto.rs`, `store.rs`,
`path_guard.rs`). PQC-Forensik (`pqc_forensics.go`), Core-
Quarantäne-Anbindung über `coreipc_quarantine_prune.go`/`coreipc_malware_quarantine.go`.

**Zugehörige Dateien:**
```text
control/airlock.go
control/airlock_request_body.go
control/canary_sensor.go
control/deception.go
control/quarantine.go
control/quarantine_prune.go
```

**Dashboard-Integration:** `forensics`-View (`loadQuarantine`/`loadCases` in `js/views_xdr_spyware.js`) → `/api/v1/quarantine*`,
`/api/v1/quarantine/prune`, `/api/v1/cases*`; Malware-Scan-Block sitzt in der `integrity`-View (`js/views_logs_audit.js`,
`js/views_xdr_spyware.js`, Button in `app.js`) → `/api/v1/malware/scan`. `xdr`-View nutzt `/api/v1/chameleon/*`.
`/api/v1/deception/test-access` ist API-only (kein Web-Aufrufer; §6.4).

**Abhängigkeiten:** `State`, `EvidenceLedger`, `AirlockInspector` in L7, `CoreClient` (Malware-Fanotify/Quarantäne),
`StorageCipher`.
**Wird verwendet von:** `L7Engine` (Raw-Body/Upload-Airlock), `XDREngine` (Malware-Findings), `server_handlers_*`.

---

<a id="m-styx"></a>
### 3.19 StyX: Cgroup-Egress, Beacon-/PCR-/DNS-Tunnel-Erkennung & Policy-Sync

**Zweck:** ausgehende Netzwerkflüsse pro Cgroup beobachten/begrenzen (Egress-Policy), Beacon-/Exfil-Muster erkennen und
Policy in den Kernel synchronisieren.

**Fähigkeiten:** Egress-Policy/Engine (`styx_egress.go`, `styx_policy.go`, `styx_settings.go`), Policy-Plan/Syncer/Status
(`styx_policy_plan.go`, `styx_syncer*.go`), Cgroup-Auflösung (`styx_cgroup_resolve.go`, `styx_cgroup_inode_linux.go`),
Beacon-/Flow-Metriken (`styx_beacon.go`, `styx_flow_metrics.go`), Phase-2-PCR/DNS-Tunnel (`styx_phase2*.go`),
API-Handler (`server_handlers_titan_styx.go`, `styx_rules` etc.). Kernel-Hooks: `rust/gedefense-ebpf/src/styx_egress.rs`,
`ingress_flow.rs`, `cell_lsm.rs`-Bezug.

**Zugehörige Dateien:**
```text
control/styx_beacon.go
control/styx_cgroup_inode_linux.go
control/styx_cgroup_inode_other.go
control/styx_cgroup_resolve.go
control/styx_egress.go
control/styx_flow_metrics.go
control/styx_phase2.go
control/styx_phase2_pcr.go
control/styx_phase2_report.go
control/styx_phase2_sessions.go
control/styx_policy.go
control/styx_policy_plan.go
control/styx_settings.go
control/styx_syncer.go
control/styx_syncer_status.go
```

**Dashboard-Integration:** `styx`-View (`v61/v6-styx.js`, `v61/v6.css`) und Overview/Protection-Karten →
`/api/v1/styx/status`, `/api/v1/styx/beacons`, `/api/v1/styx/rules`; Style-/Settings-Sync über `GET/PUT /api/v1/settings/styx`.

**Abhängigkeiten:** `SettingsStore`, `CoreClient` (StyxPolicy-/Kernel-Sync), `State`, `XDREngine` (Beacon-Incidents),
`ReleaseController` (Enforce-Gates), Cgroup-Resolver, WorkerGuard.
**Wird verwendet von:** `v61_engines.go`/`main_wire.go`, `LPE-Guard` (`StyxProfile`), Dashboard, XDR.

---

<a id="m-titan"></a>
### 3.20 Titan Integrity & Titan-Exec-Gate

**Zweck:** Dateiintegritäts-/Kontrabande-Erkennung (Titan) und BPF-LSM-Ausführungs-Gate für unveränderte, vertrauenswürdige
Binaries (`titan_exec`) mit BTF-Offsets.

**Fähigkeiten:** Titan-Engine/Policy/Sync/Trust/Package-Sensoren (`titan.go`, `titan_api.go`, `titan_policy_compile.go`,
`titan_sync.go`, `titan_trust.go`, `titan_sensor_linux.go`, `titan_package_linux.go`, `titan_rebaseline.go`), Titan-Exec-
Settings/Plan/Events/Syncer/Status (`titan_exec_*.go`), `titan_integration.go`. **Kernel:** `rust/gedefense-ebpf/src/
titan_exec.rs`, Common `titan_exec.rs`, Core `titan_exec.rs`/`titan_status.rs`/`btf_offsets/titan.rs`.
**Ablauf:** Settings-Plan → Allowlist/Policy-Compile → Core-IPC-Sync → BPF-LSM (`bprm_check_security`/`mmap_file`);
Kernel-Modus `untrusted`/`strict` erzeugt Audit/Deny-Events; Link-Pin (`lsm_link=pinned`) überlebt Core-Restart.

**Zugehörige Dateien:**
```text
control/titan.go
control/titan_api.go
control/titan_exec_events.go
control/titan_exec_plan.go
control/titan_exec_settings.go
control/titan_exec_syncer.go
control/titan_exec_syncer_status.go
control/titan_integration.go
control/titan_package_linux.go
control/titan_package_other.go
control/titan_policy_compile.go
control/titan_rebaseline.go
control/titan_sensor_linux.go
control/titan_sensor_other.go
control/titan_sync.go
control/titan_trust.go
```

**Dashboard-Integration:** `titan`-View (`js/views_titan_styx.js`) → `/api/v1/titan/{status,events,policy,quarantine,contain}`;
`titan-exec`-View (`v61/v6-titan.js`) → `/api/v1/titan/exec/status` (der Endpoint `/titan/exec/events` ist API-only);
`hardening`/`integrity`-Bezüge.

**Abhängigkeiten:** `CoreClient`/BTF, BPF-LSM, `SettingsStore`, `PolicyStore`, `FIMEngine` (Baseline/Rebaseline),
`EvidenceLedger`, `ReleaseController`.
**Wird verwendet von:** `integrity_watch`/FIM-Kontrabande, `release_gate` (Readiness), `AGENTS.md` §3.11 (Wartungsregel).

---

<a id="m-parser"></a>
### 3.21 Parser Cells (`gedefense-cell-helper`)

**Zweck:** Riskante Parser (Archive, Medien, Fremdformate) isoliert in kurzlebigen, sandboxed Zellen/Cgroups ausführen.

**Fähigkeiten:** Profil-/Settings-Validierung (`parser_cells_settings.go`), Manager/Supervision/Operations
(`parser_cells_manager*.go`, `parser_cells_supervision.go`), Kernel-/Cgroup-Integration (`parser_cells_kernel.go`), IPC-
Client/Codec/Payload (`internal/parsercells/` seit Welle 3A, Layer 3, stdlib-only), API-Handler (`parser_cells_api.go`),
Rust-Helfer (`rust/gedefense-cell-helper`: Lifecycle, Seccomp, Sandbox, Protokoll/Replay, Export). Profile in
`/etc/vgt/gedefense/parser-profiles.conf` (root-owned 0640, Hash-gepinnt; leerer Default = Fail-safe). Der Root-Adapter
`parser_cells_client_compat.go` hält die historischen `parserCell*`-Namen; Manager/Kernel/Supervision/API bleiben bis zur
State-/Snapshot-Hub-Entkopplung Root.

**Zugehörige Dateien:**
```text
control/parser_cells_api.go
control/parser_cells_kernel.go
control/parser_cells_manager.go
control/parser_cells_manager_ops.go
control/parser_cells_settings.go
control/parser_cells_supervision.go
control/parser_cells_client_compat.go
control/internal/parsercells/client.go
control/internal/parsercells/client_transport.go
control/internal/parsercells/client_frame.go
control/internal/parsercells/client_codec.go
control/internal/parsercells/client_payload.go
```

**Dashboard-Integration:** `parser-cells`-View (`v61/v6-cells.js`, `v61/v6.css`) → `/api/v1/parser-cells*` (Status, Liste,
Open/Inputs/Burn/Freeze/Export); `system`-Karten.

**Abhängigkeiten:** `CellHelper`-Prozess (`gedefense-cell-helper.service`), Profile/Binaries, Cgroup v2, Seccomp,
`SettingsStore`, `EvidenceLedger`, `State`.
**Wird verwendet von:** `Airlock`/XDR-Parserpfade (Analyse verdächtiger Dateien), Dashboard, Tests.

---

<a id="m-lockdown"></a>
### 3.22 Emergency Lockdown

**Zweck:** Notfall-Sofortmaßnahme (opt-in) zur Begrenzung von Netz/USB/Thunderbolt/Prozessen/Brokern/Zellen mit sicherem
Clear-/Recovery-Pfad.

**Fähigkeiten:** Lockdown-Engine/API/Phasen/Trigger/Maintenance/Settings/Status (`lockdown*.go`), Core-IPC
(`coreipc_hardening_lockdown.go`), USB-Lockdown im Rust-Core (`lockdown_usb.rs`, `lockdown_uevent.rs`), Kernel-Hooks
(`lockdown*.rs`). Operator-Rolle + Bestätigungsphrasen (`TRIGGER LOCKDOWN`, `CLEAR:LOCKDOWN`), Replay-/Evidence-Pflicht;
**kein** Critical-Step-Up (die Critical-Unlock-Liste in `rbac.go:264-272` deckt Lockdown nicht ab). Status zeigt armed/phase/limits.

**Zugehörige Dateien:**
```text
control/lockdown.go
control/lockdown_api.go
control/lockdown_engine.go
control/lockdown_maintenance.go
control/lockdown_phases.go
control/lockdown_settings.go
control/lockdown_status.go
control/lockdown_triggers.go
```

**Dashboard-Integration:** `lockdown`-View (`v61/v6-lockdown.js`, `v61/v6.css`) → `/api/v1/lockdown/{status,arm,trigger,clear}`;
Setup-Wizard-Statusprüfung.

**Abhängigkeiten:** `CoreClient`/Lockdown-Broker, `SettingsStore`, `State`, `ReleaseController`, `PolicyStore`.
**Wird verwendet von:** `release_gate`/Readiness-Status, `system_restart.go` (Guard), Dashboard, Tests.

---

<a id="m-witness"></a>
### 3.23 Out-of-Band Witness

**Zweck:** Externe, vom Lokalsystem getrennte Verankerung von Evidence-/Ledger-Checkpoints, um lokale Trunkierung/
Manipulation nachweisbar zu machen.

**Fähigkeiten:** Witness-Engine/Client/Outbox/Priority/Checkpoint/Export/API (`witness*.go`), Settings/Status, signierte
Challenges/Receipts, read-only Export (`witness_export*.go`), Outbox-Retry (priorität), Core-/Lockdown-unabhängige
Persistenz. **Opt-in** (nicht Standard).

**Zugehörige Dateien:**
```text
control/witness.go
control/witness_api.go
control/witness_checkpoint.go
control/witness_client.go
control/witness_engine.go
control/witness_export.go
control/witness_export_readonly.go
control/witness_outbox.go
control/witness_priority.go
control/witness_settings.go
```

**Dashboard-Integration:** `witness`-View (`v61/v6-witness.js`, `v61/v6.css`) → `/api/v1/witness/{status,checkpoint,push,...}`;
Integritäts-/Forensik-Karten.

**Abhängigkeiten:** `EvidenceLedger`, `SettingsStore`, externe Witness-Gegenstelle/Netzwerk (opt-in), `State`.
**Wird verwendet von:** `evidence`-Rotation/Schutz, `release_gate` (Readiness-Hinweise), `server_handlers_*`.

---

<a id="m-cells"></a>
### 3.24 Gaia Cells (AstraeaOS-Isolationsfabric)

**Zweck:** Integration mit AstraeaOS-„Gaia Cells" für prozess-/cgroup-basierte Isolation, Confinement und Transaktionen.

**Fähigkeiten:** Cells-Engine/Adapter/local/transaction/cell-guard (`cells*.go`, `cell_guard.go`), API `/api/v1/cells*`,
Kernel-Cell-LSM-Policy-Sync (`desiredCellLSMPolicies` in `xdr_correlator.go`, `rust/gedefense-ebpf/src/cell_lsm.rs`),
Zustände: `local_registry` (Reason: Runtime nicht installiert), `runtime_unavailable`, `platform_unsupported`,
`authentication_unavailable`, `disabled`, `online` (`cells.go:190-214`); auf Standard-Linux typischerweise
`local_registry`/`platform_unsupported`. Sockets: `/run/gaia-cells/control.sock` (Config), Fallbacks
`/run/gaia-cells/gaia-cells.sock` und `/run/astraea/key-broker.sock` (`platform_caps.go:45-46`). Cells-Transaktionen laufen
über TransactionEngine.

**Zugehörige Dateien:**
```text
control/cell_guard.go
control/cells.go
control/cells_local.go
control/cells_transaction.go
```

**Dashboard-Integration:** `system`-View (`loadCells` in `js/views_xdr_spyware.js`, Snapshot-Renderer `js/state.js`) →
`/api/v1/cells`, `/api/v1/cells/preview`; `/api/v1/system/restart` aus `app.js`; Overview-Karten. `loadCells` ruft
`/cases*`/`/quarantine*` **nicht** auf (die gehören zu `forensics`).

**Abhängigkeiten:** AstraeaOS-Gaia-Daemon (extern), `CoreClient`/Cell-LSM, `TransactionEngine`, `State`, `XDREngine`,
`SettingsStore`.
**Wird verwendet von:** XDR-Korrelation/Incident-Confinement (`cell_guard.go`), Compliance, Dashboard, AstraeaOS-Integration.

---

<a id="m-compliance"></a>
### 3.25 Compliance (NIS2, § 30/32 BSIG, ISO 27001, BSI)

**Zweck:** Live-Mapping der technischen Controls auf Normen/Kataloge, evidenzbasierte Statusbewertung und Berichtsentwürfe.

**Fähigkeiten:** Compliance-Katalog/Typen/reine Bewertung in `internal/compliance/` (Layer 3, stdlib-only: NIS2/ISO/BSI-
Kataloge, `EvaluateFramework`, `TechnicalLevel`, `BoundedText`; 31 Controls), Root-Adapter (`compliance_eval.go`) sammelt
Live-Fakten aus Snapshot/FIM/Evidence/Cases/Feeds/Policy; Report/Export bleibt Root (`compliance_report.go`,
`server_handlers_compliance.go`) mit Vorfalls-Meldehelfern (24 h/72 h/30 d-Deadlines) und signierten Auditor-Dossiers.
Statuswerte (`internal/compliance/types.go`): `verified`, `degraded`, `partial`, `org_required`, `unavailable` (kein
`not_applicable`). Keine Zertifizierungsbehauptung; Katalog/Konstanten sind statisch, kein Laufzeit-Fetch.

**Zugehörige Dateien:**
```text
control/compliance_eval.go
control/compliance_report.go
control/compliance_compat.go
control/internal/compliance/types.go
control/internal/compliance/catalog.go
control/internal/compliance/catalog_iso_bsi.go
control/internal/compliance/catalog_nis2.go
control/internal/compliance/eval.go
```

**Dashboard-Integration:** `compliance`-View (`control/web/compliance.js`, `compliance.css`) →
`/api/v1/compliance/{status,incidents,incident-report,export}`.

**Abhängigkeiten:** `State`, `EvidenceLedger`, `FIMEngine`, `CaseEngine`, `ReleaseController`, `SettingsStore`.
**Wird verwendet von:** Dashboard, `AGENTS.md`-Compliance-Hinweisen, Release-/Audit-Berichten.

---

<a id="m-updates"></a>
### 3.26 A/B-Offline-Updater & Update-Window

**Zweck:** Signierte Offline-Bundles uploaden, prüfen, in einen inaktiven A/B-Slot schreiben, atomar umschalten und per
Health-Gate automatisch zurückrollen.

**Fähigkeiten:** Gateway-Upload (`gateway/update_upload.go`), Control-Upload/Preverify/Staging (`server_handlers_updates.go`,
`update_staging*.go`, `update_window.go`), Root-Worker (`control/cmd/gedefense-updater`: `main.go`, `apply.go`, `preflight.go`),
Slot-/Bundle-/Trust-Pinning (`control/internal/updater`: `bundle.go`, `extract.go`, `slot.go`, `verify*.go`,
`manifest.go`, `health.go`, `preflight.go`, `releasebuild.go`, `semver.go`, `targz.go`, `window.go`, `updater.go`,
`hybridsign.go`, `bundle_secure_path_test.go`, `bundletool/`), Release-Signaturwerkzeug (`control/cmd/vgt-release-sign`), Finalisierung/
Rebaseline (`update_finalize.go`, `scripts/post-update-rebaseline.sh`), Window-/Fristen/Health-Gates
(`update_window.go`, `server_handlers_updates.go`), Updater-Unit (`packaging/systemd/gedefense-updater.*`). Version bleibt
in `VERSION`/`control/main.go`; Toolchain-Floor ≥ Go 1.27.5.

**Zugehörige Dateien:**
```text
control/server_handlers_updates.go
control/update_finalize.go
control/update_staging.go
control/update_staging_jobs.go
control/update_window.go
```

**Dashboard-Integration:** `updates`-View (`updates/updates-api.js`, `updates-view.js`, `updates-render.js`, `css/updates.css`)
→ `/api/v1/updates/{status,upload,reject,window/open,window/close,finalize}`; Gateway-Proxy für Upload.

**Abhängigkeiten:** `ReleaseController`, `PolicyStore`, `FIMEngine`, `EvidenceLedger`, `SettingsStore` (Update-Window),
`internal/updater`, Release-Keys, systemd-Slots.
**Wird verwendet von:** `AGENTS.md` §7.1, Installer/Release-Skripten, Gateway.

---

<a id="m-capture"></a>
### 3.27 Capture-Helper (isolierter AF_PACKET/CN_PROC-Sensor)

**Zweck:** Rohpaket-/Prozessereignis-Capture mit minimalen Rechten getrennt vom Control-Prozess, damit ein Parserfehler
nicht an Secrets/Control-State gelangt.

**Fähigkeiten:** Capture-Helper-Subcommand in `gedefense-control` (`main.go` `--capture-helper`), Wire/Client/Server in
`internal/capture/` (seit Welle 3B, Layer 3, **nur Stdlib**: `capture.go`, `wire.go`, `validate.go`, `path.go`,
`client.go`, `peer_linux.go`, `server_linux.go`, `run_linux.go`), Root-Adapter (`capture_helper_compat*.go`) mit
injizierter Runtime für `flowguard.OpenCapture`, `workerguard.RunProcConnector` und `sdNotify`; AF_PACKET-/
NETLINK_CONNECTOR-Leseschleife, Unix-Socket `/run/vgt-gedefense-capture/capture.sock` (0660, Runtime-Dir 0750,
SO_PEERCRED-Allowlist, bounded Frames/Conns), L7-TLS-/DNS-Capture-Anbindung; `gedefense-capture-helper.service` mit User
`gedefense-capture`, `CAP_NET_RAW CAP_NET_ADMIN`, `IPAddressDeny=any` (laut SECURITY-MODEL).

**Zugehörige Dateien:**
```text
control/capture_helper_compat.go
control/capture_helper_compat_linux.go
control/capture_helper_other.go
control/internal/capture/capture.go
control/internal/capture/wire.go
control/internal/capture/validate.go
control/internal/capture/path.go
control/internal/capture/client.go
control/internal/capture/peer_linux.go
control/internal/capture/server_linux.go
control/internal/capture/run_linux.go
```

**Dashboard-Integration:** Keine direkte View; gespeiste TLS/Flow-/DNS-Daten erscheinen in L7/TLS-Sensor/XDR/Overview.

**Abhängigkeiten:** Kernel `AF_PACKET`/`NETLINK_CONNECTOR`, Control-Plane-IPC, TLS-Sensor/WorkerGuard-Parser, Core.
**Wird verwendet von:** `tls_sensor.go:138` (`openPacketSource`, AF_PACKET) und `worker_guard_sources.go:194`
(`runProcExitSource`, CN_PROC); Control ist Client am Helper-Socket `/run/vgt-gedefense-capture/capture.sock`.
`l7_tls.go` hat **keinen** Capture-Bezug.

---

<a id="m-coreipc"></a>
### 3.28 Core-IPC (`VGT4`, CoreClient & Parser)

**Zweck:** Einziger privilegierter Kanal zwischen Go-Control und Rust-Core; kapselt alle Kernel-/Dateisystem-
Kommandos und parst deren Antworten/Events.

**Fähigkeiten:** `CoreClient`-Transport, Auth-Framing (VGT4 HMAC-SHA-512, Domain-Trennung, Replay-/Nonce-/Zeitfenster;
`coreipc.go`, `coreipc_auth.go`, `coreipc_key.go`), Kommando-/Event-Parser je Modul: Netz/Containment (`coreipc_network.go`),
CrossView, BPF-Guard, CredGuard, Exec-Inode, Exec-Titan, Kernel-Hooks, Persistence, DNS, SecCrit, SelfGuard,
Styx-Ingress, Worker, XDR-Kernel, Quarantäne/Malware, Hardening/Lockdown, Ransom. Tests fuzz-en die Parser.

**Zugehörige Dateien:**
```text
control/coreipc.go
control/coreipc_auth.go
control/coreipc_bpf_guard.go
control/coreipc_credguard.go
control/coreipc_crossview.go
control/coreipc_crossview_parse.go
control/coreipc_dns.go
control/coreipc_exec_titan.go
control/coreipc_execinode.go
control/coreipc_hardening_lockdown.go
control/coreipc_kernel_hooks.go
control/coreipc_key.go
control/coreipc_malware_quarantine.go
control/coreipc_network.go
control/coreipc_persistence.go
control/coreipc_persistence_parse.go
control/coreipc_quarantine_prune.go
control/coreipc_ransom.go
control/coreipc_sec_crit.go
control/coreipc_selfguard.go
control/coreipc_styx_ingress.go
control/coreipc_worker.go
control/coreipc_xdr_kernel.go
```

**Dashboard-Integration:** Indirekt: alle Kernel-States in `/api/v1/status`, `antispyware/status`, `kinetic/*`, `xdr/*`,
`titan/*`, `styx/*`, `lockdown/*`, `hardening/posture` stammen aus Core-IPC-Antworten; Status zeigt `core_connected` und
`core_mode`.

**Abhängigkeiten:** Rust-Core-IPC (`rust/gedefense-core/src/ipc/*`), Unix-Socket `/run/vgt-gedefense/core.sock`, HMAC-Key,
`State`, `SettingsStore`.
**Wird verwendet von:** praktisch allen Go-Engines (`kinetic`, `l7`, `xdr`, `titan`, `styx`, `parser_cells`, `lockdown`,
`fim`, `hardening`, `evidence-rotation` etc.).

---

<a id="m-overview"></a>
### 3.29 Overview, GeoIP & Angreiferkarte

**Zweck:** Aggregierte Lagebilder (Threat-Map, Verbindungen, Situation, Attack-Intel) und Geo-Zuordnung für das Dashboard.

**Fähigkeiten:** GeoIP-Datenbanklookup/Origin (`geoip.go`, `geo_origin.go`; Daten `geoip.csv` + SHA-256), Overlay-
Projektionen (`overview_map.go`, `overview_situation.go`, `overview_connections*.go`, `overview_attack_intel.go`),
Frontend-Renderer `overview-map*.js`, `overview-map-data.js`, `overview-map-renderer.js`, `overview-connections.js`,
`overview-attack-intel.js`; `/api/v1/overview/{threat-map,connections,situation}`. `geo-map.js` gehört zur Kinetic-View.

**Zugehörige Dateien:**
```text
control/geo_origin.go
control/geoip.go
control/overview_attack_intel.go
control/overview_connections.go
control/overview_connections_linux.go
control/overview_connections_other.go
control/overview_map.go
control/overview_situation.go
```

**Dashboard-Integration:** `overview`-View (Startseite; `app.js`, `overview-map*.js`, `overview-attack-intel.js`,
`overview-connections.js`, `overview-map.css`, `overview-connections.css`, `charts.js`, `setup-wizard.css` für
Erststart-Panel). `geo-map.js` gehört zur `kinetic`-View (jsVectorMap `#kineticGeoMap`).

**Abhängigkeiten:** `State`, `XDREngine`/Kinetic/XDR Incidents, `GeoIP`-CSV, `SettingsStore` (Kartenoptionen), Frontend
`vendor/jsvectormap`.
**Wird verwendet von:** Dashboard-Startseite, Protection Center, Incident-Karten.

---

<a id="m-testmode"></a>
### 3.30 Test-Mode `block_without_ban` (Arbeitsstand 2026-12-23, nicht in einem Release-Tag)

**Zweck:** Zeitlich begrenzte, CIDR-gebundene Unterdrückung **nur** der persistenten IP-Sperre für Test-/RedTeam-Launches, ohne
Detektion, L7-Block, XDR-Prozessantwort, Policy, Evidence oder Incident abzuschalten. Kein Ersatz für `allowlist/temporary`
(dieses nimmt eine IP aus der Abwehr; Test-Mode lässt alle Schilde scharf und zählt `would_ban`).

**Fähigkeiten:** `TestModeSettings` (Pointer, `omitempty`; `enabled`, `allowed_cidrs`, `suppress_kinetic_bans`,
`suppress_xdr_ip_bans`, `expires_at`, `reason`) in `RuntimeSettings`; reine Funktion
`testModeSuppressesIPBan(settings,target,source,now)`; atomarer Zähler + letztes Ziel/Zeit/Regel; Audit-/Evidence-Events
`MODE.TEST_MODE_ENABLED`, `MODE.TEST_MODE_SUPPRESSED_BAN`, `MODE.TEST_MODE_EXPIRED`, `MODE.TEST_MODE_DISABLED`; API
`GET/POST/DELETE /api/v1/test-mode` (auth, Operator bei Mutation, Replay-ID); Validierung erfordert CIDR + TTL (≤24 h),
verbietet `0.0.0.0/0`, `::/0`, IPv4 < /24, IPv6 < /64; abgelaufen = automatisch inaktiv; `protection.gaps` enthält
`test_mode_no_ip_ban`; `/api/v1/status` Top-Level `test_mode`; Prometheus `gedefense_test_mode_suppressed_bans_total`.
Kinetic: kein `AddBlockAt`/`coreAddContainment`, Incident + Evidence `action="block_without_ban"` + `would_ttl_seconds`,
Sentinel `ErrSuppressedByTestMode`. XDR: kein `coreAddContainment`/`AddBlock`, Evidence
`action="would_contain_ip_suppressed"`; manuelle Operator-Blocks nie unterdrückt. Gates 0–4 (inkl. 2.5) bleiben zuerst aktiv.

**Zugehörige Dateien:**
```text
control/server_test_mode.go
control/test_mode.go
```

**Dashboard-Integration:** (noch) keine dedizierte Web-View/JS-Aufrufer; ausschließlich API und Status-Felder. Dashboard
zeigt den Gap/Suffix über `protection` und Top-Level `test_mode` im Status-JSON.

**Abhängigkeiten:** `RuntimeSettings`/`SettingsStore`, `State`, `KineticResponseEngine.ExecuteDecision`,
`XDREngine.quarantineRemote`, `EvidenceLedger` (neue optionale Felder), `server.go`-Routen, RBAC-Middleware.
**Wird verwendet von:** Betrieb/AGENTS.md §4, RedHard/Genesis-Testläufen; **nicht** von `AddBlock` (manuell), L7, FIM,
Release-Gate.

**Doku:** `AGENTS.md` §4; Tests in `control/test_mode_test.go` und `control/test_mode_xdr_response_test.go`; dieses Dokument dokumentiert keinen Commit.

---

<a id="m-chameleon"></a>
### 3.31 Chameleon (AP-8)

**Zweck:** Opt-in-Tarnung/Kernel-Symbol-Obfuskation zur Erschwerung von Signatur-/Rootkit-Erkennung des Agents selbst.

**Fähigkeiten:** Manifest-/Namens-/Datei-/ELF-Patch-Pfade auf Go-Seite (`chameleon.go`, `chameleon_manifest.go`), API
`/api/v1/chameleon/{status,reveal}`; Rust-Core `chameleon.rs`/`chameleon/*`, signiertes Installationsmanifest
`scripts/apply-chameleon-profile.sh` (default aus). **Opt-in, riskant, nicht Default.**

**Zugehörige Dateien:**
```text
control/chameleon.go
control/chameleon_manifest.go
```

**Dashboard-Integration:** `xdr`-View (`xdr.js`) → `/api/v1/chameleon/{status,reveal}`; der Setup-Wizard ruft Chameleon
derzeit nicht auf, `settings`/`compliance` haben keine direkte Chameleon-Bindung.

**Abhängigkeiten:** Settings/Manifest, Rust-Core-Chameleon-Module, Release-/Signaturprüfung.
**Wird verwendet von:** `xdr_selfguard`/Schutzstatus, Tests.

---

<a id="m-guards"></a>
### 3.32 Shared Security Guards (Pfad-Jail, Validierung, Root-Helfer)

**Zweck:** Gemeinsame Sicherheitsprimitive für Pfad-/Zielvalidierung, Root-/Symlink-Schutz und Security-Grundfunktionen.

**Fähigkeiten:** Path-Jail (`path_jail_linux.go`, `path_jail_other.go`), Root-/Pfad-Validierung (`security_roots.go`,
`security.go`), Typ-/Normalisierungshelfer, Fehler-/Opaque-Regeln. **Tatsächliche Nutzer:** `path_jail*` nur in
`airlock.go:596,884` und `deception.go:462,540-572`; `security_roots.go` in `main_wire.go:142` und
`detection_fabric.go:238`; `security.go` für Dashboard-Token/Origin (`main_wire.go:52`,
`server_handlers_middleware.go:243`). (Eine vollständige statische Dead-Code-Analyse wurde nicht durchgeführt; siehe §11.)

**Zugehörige Dateien:**
```text
control/path_jail_linux.go
control/path_jail_other.go
control/security.go
control/security_roots.go
```

**Dashboard-Integration:** Keine; sicherheitsrelevante Fehler erscheinen über API-Fehlertexte in den Views.

**Abhängigkeiten:** Go-Stdlib, `Config`, Dateisystem-Rechte.
**Wird verwendet von:** `evidence_ledger`, `fim`, `quarantine`, `airlock`, `server_handlers_*`, `parser_cells_*`.

---

<a id="m-rust-ebpf"></a>
### 3.33 Rust: `gedefense-ebpf` (no_std Kernel-Datenpfad)

**Zweck:** Sämtliche Kernel-Hooks: XDP/TC-Ingress, BPF-LSM (Exec/Cred/BPF-Guard/SecCrit/Titan/Cell-LSM), Tracepoints,
Kprobes, Iterator, Map-Definitionen, Ringbuf-Events.

**Fähigkeiten:** XDP-Ingress/Flow-Parsing (`ingress_xdp.rs`, `ingress_flow.rs`, `net_parse.rs`, `ipv6_guard.rs`), LSM-Hooks
(`exec_inode.rs`, `credential_guard.rs`, `bpf_guard.rs`, `titan_exec.rs`, `sec_crit.rs`, `cell_lsm.rs`, `kernel_hooks/*`),
Persistenz/DNS/StyX/Low-Slow/Ransom/XDR-Kernel/Worker-Guard (`persistence/*`, `dns_capture/*`, `styx_egress.rs`,
`low_slow.rs`, `ransom.rs`, `xdr_kernel.rs`, `worker_guard.rs`), Maps/Ringbuf/Treiber-ABI (`maps.rs`, `util.rs`, `iter.rs`).
**Go-Steuerung:** `control/xdr_*.go`, `coreipc_*.go`, `bpf_guard`/`credential_guard`-Policy-Sync. Default-OFF für
opt-in-Gates (z. B. Titan/Lockdown), LSM benötigt `lsm=...,bpf`.

**Zugehörige Dateien:**
```text
rust/gedefense-ebpf/Cargo.toml
rust/gedefense-ebpf/src/bpf_guard.rs
rust/gedefense-ebpf/src/cell_lsm.rs
rust/gedefense-ebpf/src/credential_guard.rs
rust/gedefense-ebpf/src/dns_capture.rs
rust/gedefense-ebpf/src/dns_capture/emit.rs
rust/gedefense-ebpf/src/dns_capture/parse.rs
rust/gedefense-ebpf/src/dns_capture/syscall.rs
rust/gedefense-ebpf/src/exec_inode.rs
rust/gedefense-ebpf/src/ingress_flow.rs
rust/gedefense-ebpf/src/ingress_xdp.rs
rust/gedefense-ebpf/src/ipv6_guard.rs
rust/gedefense-ebpf/src/iter.rs
rust/gedefense-ebpf/src/kernel_hooks.rs
rust/gedefense-ebpf/src/kernel_hooks/emit.rs
rust/gedefense-ebpf/src/kernel_hooks/io_uring.rs
rust/gedefense-ebpf/src/kernel_hooks/layout.rs
rust/gedefense-ebpf/src/kernel_hooks/lifecycle.rs
rust/gedefense-ebpf/src/kernel_hooks/modules.rs
rust/gedefense-ebpf/src/kernel_hooks/window.rs
rust/gedefense-ebpf/src/low_slow.rs
rust/gedefense-ebpf/src/main.rs
rust/gedefense-ebpf/src/maps.rs
rust/gedefense-ebpf/src/net_parse.rs
rust/gedefense-ebpf/src/persistence.rs
rust/gedefense-ebpf/src/persistence/events.rs
rust/gedefense-ebpf/src/persistence/hooks.rs
rust/gedefense-ebpf/src/persistence/paths.rs
rust/gedefense-ebpf/src/ransom.rs
rust/gedefense-ebpf/src/sec_crit.rs
rust/gedefense-ebpf/src/styx_egress/
rust/gedefense-ebpf/src/titan_exec/
rust/gedefense-ebpf/src/util.rs
rust/gedefense-ebpf/src/worker_guard.rs
rust/gedefense-ebpf/src/xdr_kernel/
```

**Dashboard-Integration:** Keine direkte; Status/Counters aus Maps über Core-IPC in Antispyware/XDR/Titan/StyX-Karten.

**Abhängigkeiten:** `aya-ebpf =0.2.1`, `gedefense-common`, Kernel-Verifier, BTF (`btf_offsets` im Core), `bpf-linker`.
**Wird verwendet von:** `rust/gedefense-core` (Loader/Attach/Drain), `control/coreipc_*`, `hardening`/Security-Module.

---

<a id="m-rust-core"></a>
### 3.34 Rust: `gedefense-core` (privilegierter Daemon)

**Zweck:** Root-Prozess, der das eBPF-Objekt lädt/attached, dessen Maps/Ringbufs überwacht und die gesamte privilegierte
Sicherheitslogik ausführt; spricht ausschließlich über authentifizierte IPC mit Go.

**Fähigkeiten (Module):** `ebpf_loader.rs`, `bpf_guard.rs`, `credential_guard.rs`, `exec_inode.rs`, `kernel_hooks.rs`,
`persistence.rs`, `dns_capture.rs`, `sec_crit.rs`, `xdr_kernel.rs`, `titan_exec.rs`, `styx_flow.rs`/`styx_ingress.rs`,
`lockdown*.rs`, `quarantine/` (verschlüsselter Store), `ransom/`, `malware/` (Fanotify/Hash-Scan), `archive_*.rs`,
`chameleon/`, `cross_view/` (8-Domänen-Prozess-/Socket-/LKM-Abgleich), `process_tree/` (Maintenance/Panel/Signals),
`self_defense/` (Pins/Canary/Heal/Handles), `canary/`, `btf_offsets/`, `sysctl_broker/` (Welle 6: `mod`, `profiles`,
`state`, `compare_set`, `reassert`, `sysctl`, `dispatch`), `worker_guard.rs`,
`link_handoff/` (Pin-Adoption/BPF_LINK_UPDATE), `ipc/` (Server, MAC, Dispatch je Modul), `poller.rs`,
`btf_validate.rs`, `on_write*.rs`, `main.rs`. CLI-Guard + Socket-Lock (`BUG-04`: `validate_cli_args`, `acquire_socket_lock`).

**Zugehörige Dateien:**
```text
rust/gedefense-core/Cargo.toml
rust/gedefense-core/src/archive_deflate.rs
rust/gedefense-core/src/archive_gzip.rs
rust/gedefense-core/src/archive_scan.rs
rust/gedefense-core/src/archive_tar.rs
rust/gedefense-core/src/archive_tests.rs
rust/gedefense-core/src/archive_zip.rs
rust/gedefense-core/src/bpf_guard.rs
rust/gedefense-core/src/bpf_guard/attach.rs
rust/gedefense-core/src/bpf_guard/drain.rs
rust/gedefense-core/src/bpf_guard/helpers.rs
rust/gedefense-core/src/bpf_guard/tests.rs
rust/gedefense-core/src/btf_offsets.rs
rust/gedefense-core/src/btf_offsets/exec_inode.rs
rust/gedefense-core/src/btf_offsets/layout.rs
rust/gedefense-core/src/btf_offsets/parser.rs
rust/gedefense-core/src/btf_offsets/tests.rs
rust/gedefense-core/src/btf_offsets/titan.rs
rust/gedefense-core/src/btf_validate.rs
rust/gedefense-core/src/canary.rs
rust/gedefense-core/src/canary/manifest.rs
rust/gedefense-core/src/canary/probes.rs
rust/gedefense-core/src/canary/tests.rs
rust/gedefense-core/src/canary/watcher.rs
rust/gedefense-core/src/chameleon.rs
rust/gedefense-core/src/chameleon/audit.rs
rust/gedefense-core/src/chameleon/elf.rs
rust/gedefense-core/src/chameleon/file.rs
rust/gedefense-core/src/chameleon/manifest.rs
rust/gedefense-core/src/chameleon/names.rs
rust/gedefense-core/src/chameleon/patch.rs
rust/gedefense-core/src/chameleon/tests.rs
rust/gedefense-core/src/chameleon/tests_elf.rs
rust/gedefense-core/src/credential_guard.rs
rust/gedefense-core/src/credential_guard_tests.rs
rust/gedefense-core/src/cross_view.rs
rust/gedefense-core/src/cross_view/attach.rs
rust/gedefense-core/src/cross_view/bpf_ids.rs
rust/gedefense-core/src/cross_view/libraries.rs
rust/gedefense-core/src/cross_view/modtrace.rs
rust/gedefense-core/src/cross_view/netlink.rs
rust/gedefense-core/src/cross_view/procfs.rs
rust/gedefense-core/src/cross_view/scan.rs
rust/gedefense-core/src/cross_view/sockets.rs
rust/gedefense-core/src/cross_view/tests.rs
rust/gedefense-core/src/cross_view/wire.rs
rust/gedefense-core/src/dns_capture.rs
rust/gedefense-core/src/dns_capture/qname.rs
rust/gedefense-core/src/dns_capture/tests.rs
rust/gedefense-core/src/ebpf_loader.rs
rust/gedefense-core/src/exec_inode.rs
rust/gedefense-core/src/exec_inode/attach.rs
rust/gedefense-core/src/exec_inode/drain.rs
rust/gedefense-core/src/exec_inode/policy.rs
rust/gedefense-core/src/exec_inode/tests.rs
rust/gedefense-core/src/exec_inode/ttl.rs
rust/gedefense-core/src/exec_inode_ap1_tests.rs
rust/gedefense-core/src/ipc/dispatch_lockdown.rs
rust/gedefense-core/src/ipc/dispatch_net.rs
rust/gedefense-core/src/ipc/dispatch_quarantine.rs
rust/gedefense-core/src/ipc/dispatch_titan.rs
rust/gedefense-core/src/ipc/dispatch_xdr.rs
rust/gedefense-core/src/ipc/mac.rs
rust/gedefense-core/src/ipc/mod.rs
rust/gedefense-core/src/ipc/server.rs
rust/gedefense-core/src/kernel_core.rs
rust/gedefense-core/src/kernel_hooks.rs
rust/gedefense-core/src/kernel_hooks/attach.rs
rust/gedefense-core/src/kernel_hooks/drain.rs
rust/gedefense-core/src/kernel_hooks/layout.rs
rust/gedefense-core/src/kernel_hooks/tests.rs
rust/gedefense-core/src/link_handoff.rs
rust/gedefense-core/src/link_handoff/attach.rs
rust/gedefense-core/src/link_handoff/pin_name_tests.rs
rust/gedefense-core/src/link_handoff/scope.rs
rust/gedefense-core/src/link_handoff/tests.rs
rust/gedefense-core/src/lockdown.rs
rust/gedefense-core/src/lockdown_brokers.rs
rust/gedefense-core/src/lockdown_hardening.rs
rust/gedefense-core/src/lockdown_uevent.rs
rust/gedefense-core/src/lockdown_usb.rs
rust/gedefense-core/src/lockdown_usb/classify.rs
rust/gedefense-core/src/lockdown_usb/policy.rs
rust/gedefense-core/src/lockdown_usb/release.rs
rust/gedefense-core/src/lockdown_usb/tests.rs
rust/gedefense-core/src/lockdown_usb/uevent.rs
rust/gedefense-core/src/main.rs
rust/gedefense-core/src/main_tests.rs
rust/gedefense-core/src/main_tests/btf_tests.rs
rust/gedefense-core/src/main_tests/exec_tests.rs
rust/gedefense-core/src/main_tests/flow_tests.rs
rust/gedefense-core/src/main_tests/ipc_tests.rs
rust/gedefense-core/src/main_tests/lockdown_group.rs
rust/gedefense-core/src/malware.rs
rust/gedefense-core/src/malware/fanotify.rs
rust/gedefense-core/src/malware/hash_db.rs
rust/gedefense-core/src/malware/paths.rs
rust/gedefense-core/src/malware/scan.rs
rust/gedefense-core/src/malware/tests.rs
rust/gedefense-core/src/on_write.rs
rust/gedefense-core/src/on_write_policy.rs
rust/gedefense-core/src/on_write_tests.rs
rust/gedefense-core/src/persistence.rs
rust/gedefense-core/src/persistence/attach.rs
rust/gedefense-core/src/persistence/baseline.rs
rust/gedefense-core/src/persistence/btf.rs
rust/gedefense-core/src/persistence/drain.rs
rust/gedefense-core/src/persistence/paths.rs
rust/gedefense-core/src/persistence/pkgdb.rs
rust/gedefense-core/src/persistence/sessions.rs
rust/gedefense-core/src/persistence/tests.rs
rust/gedefense-core/src/persistence/tracefs.rs
rust/gedefense-core/src/persistence/watch.rs
rust/gedefense-core/src/poller.rs
rust/gedefense-core/src/process_control.rs
rust/gedefense-core/src/process_tree.rs
rust/gedefense-core/src/process_tree/mail_tests.rs
rust/gedefense-core/src/process_tree/maintenance.rs
rust/gedefense-core/src/process_tree/panel_maintenance.rs
rust/gedefense-core/src/process_tree/requests.rs
rust/gedefense-core/src/process_tree/signals.rs
rust/gedefense-core/src/process_tree/systemd_services.rs
rust/gedefense-core/src/process_tree/tree.rs
rust/gedefense-core/src/process_tree_maintenance_tests.rs
rust/gedefense-core/src/process_tree_systemd_tests.rs
rust/gedefense-core/src/process_tree_tests.rs
rust/gedefense-core/src/quarantine.rs
rust/gedefense-core/src/quarantine/crypto.rs
rust/gedefense-core/src/quarantine/path_guard.rs
rust/gedefense-core/src/quarantine/store.rs
rust/gedefense-core/src/quarantine/tests.rs
rust/gedefense-core/src/ransom.rs
rust/gedefense-core/src/ransom/core.rs
rust/gedefense-core/src/ransom/policy.rs
rust/gedefense-core/src/ransom/queue.rs
rust/gedefense-core/src/ransom/signals.rs
rust/gedefense-core/src/ransom/watcher.rs
rust/gedefense-core/src/ransom_tests.rs
rust/gedefense-core/src/sec_crit.rs
rust/gedefense-core/src/sec_crit/smoke_tests.rs
rust/gedefense-core/src/sec_crit/tests.rs
rust/gedefense-core/src/self_defense.rs
rust/gedefense-core/src/self_defense/canary.rs
rust/gedefense-core/src/self_defense/core.rs
rust/gedefense-core/src/self_defense/handles.rs
rust/gedefense-core/src/self_defense/heal.rs
rust/gedefense-core/src/self_defense/heal_tests.rs
rust/gedefense-core/src/self_defense/pin_name_tests.rs
rust/gedefense-core/src/self_defense/pins.rs
rust/gedefense-core/src/self_defense/queue.rs
rust/gedefense-core/src/self_defense/tests.rs
rust/gedefense-core/src/styx_flow.rs
rust/gedefense-core/src/styx_ingress.rs
rust/gedefense-core/src/sysctl_broker/
rust/gedefense-core/src/titan_exec.rs
rust/gedefense-core/src/titan_status.rs
rust/gedefense-core/src/worker_guard.rs
rust/gedefense-core/src/xdr_kernel.rs
```

**Dashboard-Integration:** Indirekt via Core-IPC → Go-State → API/Dashboard (Kinetic-Blocks, Antispyware, Titan, LockDown,
StyX, FIM/Quarantäne, Evidence).

**Abhängigkeiten:** `aya =0.14.0`, `libc`, `base64`, `hex`, `hmac`, `sha2`, `aes-gcm`, `gedefense-common`; Linux-Kernel/BTF;
systemd-Unit `gedefense-core.service`; IPC-Key/Storage-Key/Quarantäne-Verzeichnis.
**Wird verwendet von:** gesamter Control-Plane über `CoreClient`; systemd; Tests (`cargo test` im Rust-Workspace).

---

<a id="m-rust-common"></a>
### 3.35 Rust: `gedefense-common` (Shared ABI/Wire-Typen)

**Zweck:** Gemeinsame, `no_std`-taugliche Datenstrukturen/konstanten für Ringbuf-Events/Maps zwischen eBPF, Core und Go
inklusive Layout-/ABI-Stabilität und Fuzz-/Testvektoren.

**Fähigkeiten:** `lib.rs`, Wire-Structs für `bpf_guard`, `credential_guard`, `cross_view`, `dns_capture`, `exec_inode`,
`ipv6_guard`, `kernel_hooks`, `lockdown`, `persistence`, `ransom`, `sec_crit`, `styx_flow`, `titan_exec`, `worker_guard`,
`xdr_kernel`; Unterordner-Helfer/Tests; Fuzz-Binaries `bin/flow_event_fuzz`, `bin/xdp_packet_fuzz`.

**Zugehörige Dateien:**
```text
rust/gedefense-common/Cargo.toml
rust/gedefense-common/src/bin/flow_event_fuzz.rs
rust/gedefense-common/src/bin/xdp_packet_fuzz.rs
rust/gedefense-common/src/bpf_guard.rs
rust/gedefense-common/src/credential_guard.rs
rust/gedefense-common/src/cross_view.rs
rust/gedefense-common/src/cross_view/helpers.rs
rust/gedefense-common/src/cross_view/tests.rs
rust/gedefense-common/src/dns_capture.rs
rust/gedefense-common/src/dns_capture/helpers.rs
rust/gedefense-common/src/dns_capture/tests.rs
rust/gedefense-common/src/exec_inode.rs
rust/gedefense-common/src/ipv6_guard.rs
rust/gedefense-common/src/kernel_hooks.rs
rust/gedefense-common/src/kernel_hooks/helpers.rs
rust/gedefense-common/src/kernel_hooks/lifecycle.rs
rust/gedefense-common/src/kernel_hooks/tests.rs
rust/gedefense-common/src/lib.rs
rust/gedefense-common/src/lockdown.rs
rust/gedefense-common/src/persistence.rs
rust/gedefense-common/src/persistence/helpers.rs
rust/gedefense-common/src/persistence/paths.rs
rust/gedefense-common/src/persistence/tests.rs
rust/gedefense-common/src/ransom.rs
rust/gedefense-common/src/sec_crit.rs
rust/gedefense-common/src/styx_flow.rs
rust/gedefense-common/src/titan_exec.rs
rust/gedefense-common/src/titan_exec_tests.rs
rust/gedefense-common/src/worker_guard.rs
rust/gedefense-common/src/xdr_kernel.rs
```

**Dashboard-Integration:** Keine; Grundlage der Core-IPC-Parser.

**Abhängigkeiten:** keine externen Crates; `no_std`-kompatibel.
**Wird verwendet von:** `gedefense-ebpf` und `gedefense-core` sowie Go-Parser (Spiegel in `control/coreipc_*.go`,
Cross-Language-Tests). **Nicht** von `gedefense-cell-helper`: dessen `Cargo.toml` deps sind nur `libc`, `hex`, `hmac`,
`sha2`, `base64`; Workspace-Mitgliedschaft ist keine Abhängigkeit.

---

<a id="m-rust-cell"></a>
### 3.36 Rust: `gedefense-cell-helper` (Parser-Sandbox)

**Zweck:** Vom Control getrennt laufender Root-Helfer für Parser-Zellen: startet isolierte Prozesse (Namespaces/Cgroups/
Seccomp), begrenzt TTL/INPUT/EXPORT und liefert HMAC-SHA-512-authentifizierte VGT5-Antworten sowie SHA-256-gehashte,
als sealed memfd per `SCM_RIGHTS` übergebene Exporte (keine kryptografischen Signaturen).

**Fähigkeiten:** `main.rs` + `cli.rs`/`check.rs`/`ipc.rs`/`dispatch.rs` (CLI/IPC/Dispatch), `config.rs`, `protocol*.rs`
(inkl. Replay-Schutz), `sandbox/` (Start/Namespace/Seccomp/Limits), `lifecycle/` (Start/Stop/TTL/Burn), `seccomp.rs`,
`export.rs`, `types/`; `ipc_io.rs`; Systemd `gedefense-cell-helper.service`. Modul-Karte: `docs/architecture/RUST-WELLE6-MODULE-MAP.md`.

**Zugehörige Dateien:**
```text
rust/gedefense-cell-helper/Cargo.toml
rust/gedefense-cell-helper/src/check.rs
rust/gedefense-cell-helper/src/cli.rs
rust/gedefense-cell-helper/src/config.rs
rust/gedefense-cell-helper/src/dispatch.rs
rust/gedefense-cell-helper/src/export.rs
rust/gedefense-cell-helper/src/ipc.rs
rust/gedefense-cell-helper/src/ipc_io.rs
rust/gedefense-cell-helper/src/lifecycle.rs
rust/gedefense-cell-helper/src/lifecycle/start.rs
rust/gedefense-cell-helper/src/lifecycle/tests.rs
rust/gedefense-cell-helper/src/main.rs
rust/gedefense-cell-helper/src/protocol.rs
rust/gedefense-cell-helper/src/protocol/replay.rs
rust/gedefense-cell-helper/src/protocol_fd.rs
rust/gedefense-cell-helper/src/protocol_list.rs
rust/gedefense-cell-helper/src/protocol_tests.rs
rust/gedefense-cell-helper/src/sandbox/limits.rs
rust/gedefense-cell-helper/src/sandbox/mod.rs
rust/gedefense-cell-helper/src/sandbox/namespaces.rs
rust/gedefense-cell-helper/src/sandbox/seccomp.rs
rust/gedefense-cell-helper/src/sandbox/start.rs
rust/gedefense-cell-helper/src/sandbox/tests.rs
rust/gedefense-cell-helper/src/seccomp.rs
rust/gedefense-cell-helper/src/types.rs
rust/gedefense-cell-helper/src/types/tests.rs
```

**Dashboard-Integration:** Indirekt über `ParserCellManager`/`/api/v1/parser-cells*`; `parser-cells`-View.

**Abhängigkeiten:** `libc`, `hex`, `hmac`, `sha2`, `base64`; root-Capabilities; Profile `/etc/vgt/gedefense/parser-profiles.conf`.
**Wird verwendet von:** `control/parser_cells_*`, XDR/Airlock-Parserpfaden.

---

<a id="m-desktop"></a>
### 3.37 Desktop Tray (Qt/C++)

**Zweck:** Optionaler lokaler Desktop-Tray für Statusbenachrichtigungen/Quick-Links (kein Bestandteil der Server-Pflichtkette).

**Zugehörige Dateien:**
```text
desktop/tray/CMakeLists.txt
desktop/tray/README.md
desktop/tray/i18n/gedefense-tray_de.ts
desktop/tray/i18n/gedefense-tray_en.ts
desktop/tray/i18n/gedefense-tray_ru.ts
desktop/tray/i18n/gedefense-tray_zh.ts
desktop/tray/packaging/gedefense-tray-autostart.desktop
desktop/tray/packaging/gedefense-tray.desktop
desktop/tray/resources/gedefense-tray.qrc
desktop/tray/resources/shield-alert.svg
desktop/tray/resources/shield-secure.svg
desktop/tray/resources/shield-stopped.svg
desktop/tray/resources/shield-warning.svg
desktop/tray/src/app_paths.h
desktop/tray/src/main.cpp
desktop/tray/src/state_icons.cpp
desktop/tray/src/state_icons.h
desktop/tray/src/state_labels.cpp
desktop/tray/src/state_labels.h
desktop/tray/src/status_client.cpp
desktop/tray/src/status_client.h
desktop/tray/src/status_payload.cpp
desktop/tray/src/status_payload.h
desktop/tray/src/status_popup.cpp
desktop/tray/src/status_popup.h
desktop/tray/src/theme.h
desktop/tray/src/tray_controller.cpp
desktop/tray/src/tray_controller.h
desktop/tray/src/ui_text.h
desktop/tray/tests/CMakeLists.txt
desktop/tray/tests/tst_popup_render.cpp
desktop/tray/tests/tst_status_client.cpp
desktop/tray/tests/tst_status_payload.cpp
desktop/tray/tests/wire_samples.h
```

**Dashboard-Integration:** Keine Web-View; der Desktop-Status wird über den Unix-Socket `/run/gedefense/gedefense.sock`
bereitgestellt (`control/desktop_status.go:63`), der Tray nutzt lokale Status-Endpunkte (siehe `desktop/tray/README.md`).

**Abhängigkeiten:** Qt6/C++-Build, `CMakeLists.txt`; Packaging/Run-Skripte unter `desktop/tray/packaging`.
**Wird verwendet von:** Endnutzer-Desktops; unabhängig von `gedefense-access`.

---

<a id="m-integration"></a>
### 3.38 Integration, Packaging, Release & Skripte

**Zweck:** Installierbarkeit, systemd-Härtung, OS-/Webserver-Integrationen, Release-Erzeugung, Signierung, Validierungs-
und Security-SCA-Gates.

**Fähigkeiten:** systemd-Units (9), tmpfiles/sysusers, Provisioning-/CIS-Baseline-/AIDE-Skripte (`packaging/`), Installer-
Header/Source-/Full-Stack-/Desktop-Builds, Offline-Update-Bundle, Release-Signierung/-Validierung, i18n-Prüfung,
Toolchain-/Dist-Inkonsistenz-/Host-Validierung, SCA/Audit (`scripts/`), Nginx-/AstraeaOS-/Linux-Integration (`integration/`),
GitHub-Workflows (`.github/workflows/ci.yml`, `linux-host-qualification.yml`).

**Zugehörige Dateien:**
```text
integration/astraeaos/50-astraeaos-gedefense.rules
integration/astraeaos/90-astraeaos-gedefense.sudoers
integration/astraeaos/PKGBUILD
integration/astraeaos/README.md
integration/astraeaos/astraeaos-boot-attestation
integration/astraeaos/astraeaos-boot-attestation.service
integration/astraeaos/astraeaos-profile.toml
integration/astraeaos/astraeaos-runtime.conf
integration/astraeaos/astraeaos-security-boot-failure
integration/astraeaos/astraeaos-security-boot-failure.service
integration/astraeaos/astraeaos-security-login-gate
integration/astraeaos/astraeaos-security-login-gate.service
integration/astraeaos/build-local-packages.sh
integration/astraeaos/contract.json
integration/astraeaos/firefox-policies.json
integration/astraeaos/gedefense-access-astraeaos.conf
integration/astraeaos/gedefense-access-ready
integration/astraeaos/gedefense-app
integration/astraeaos/gedefense-astraeaos-provision
integration/astraeaos/gedefense-astraeaos-provision.service
integration/astraeaos/gedefense-control-astraeaos.conf
integration/astraeaos/gedefense-core-astraeaos.conf
integration/astraeaos/gedefense-core-launch
integration/astraeaos/gedefense-ensure-ready
integration/astraeaos/gedefense-set-password
integration/astraeaos/gedefense-shell.cpp
integration/astraeaos/gedefense.desktop
integration/astraeaos/org.astraeaos.gedefense.policy
integration/astraeaos/sddm-gedefense-login-gate.conf
integration/astraeaos/tests/static-security-tests.sh
integration/astraeaos/verify_sync.py
integration/linux/README.md
integration/linux/gedefense-app
integration/linux/gedefense-ensure-ready
integration/linux/gedefense.desktop
integration/linux/org.vgt.gedefense.policy
integration/nginx/README.md
integration/nginx/gedefense-l7.conf.example
packaging/arch/PKGBUILD
packaging/pacman/gedefense-provision.hook
packaging/scripts/gedefense-access-secret-copy
packaging/scripts/gedefense-aide-canary-exclusion
packaging/scripts/gedefense-cis-baseline
packaging/scripts/gedefense-provision
packaging/systemd/gedefense-access.service.in
packaging/systemd/gedefense-bpffs.service
packaging/systemd/gedefense-capture-helper.service
packaging/systemd/gedefense-cell-helper.service
packaging/systemd/gedefense-control.service
packaging/systemd/gedefense-core.service
packaging/systemd/gedefense-provision.service
packaging/systemd/gedefense-updater.path
packaging/systemd/gedefense-updater.service
packaging/sysusers/vgt-gedefense.conf
packaging/templates/chameleon-manifest.example
packaging/templates/parser-profiles.conf
packaging/tests/aide-canary-exclusion-test.sh
packaging/tests/install-chameleon-smoke.sh
packaging/tests/install-smoke.sh
packaging/tmpfiles/vgt-gedefense-l7.conf
packaging/tmpfiles/vgt-gedefense.conf
scripts/apply-chameleon-profile.sh
scripts/audit/01_shell_and_secret_hygiene.sh
scripts/audit/02_web_and_dashboard.sh
scripts/audit/03_ipc_and_transport.sh
scripts/audit/04_lsm_and_kernel_contracts.sh
scripts/audit/05_rust_core_and_wire.sh
scripts/audit/06_go_control_plane.sh
scripts/audit/07_evidence_and_governance.sh
scripts/audit/08_hardening_and_release.sh
scripts/audit/09_anti_spyware_rounds.sh
scripts/audit/10_release_artifacts.sh
scripts/build-desktop-oneclick.sh
scripts/build-full-stack.sh
scripts/build-offline-update-bundle.sh
scripts/build-source-oneclick.sh
scripts/desktop-oneclick-header.sh
scripts/oneclick-installer-header.sh
scripts/oneclick-source-bootstrap-header.sh
scripts/pack_release_zip.py
scripts/package-artifacts.sh
scripts/post-update-rebaseline.sh
scripts/regenerate-mirror-manifest.py
scripts/release-public-key-hex.sh
scripts/release-tool.py
scripts/render-installer-header.py
scripts/rollback-gedefense.sh
scripts/sca-gate.sh
scripts/security-audit.sh
scripts/security-sca.sh
scripts/stage-github-upload.py
scripts/sync-astraeaos-gedefense.py
scripts/tests/bpffs_pin_name_probe.c
scripts/tests/bpffs_pin_name_probe.sh
scripts/tests/check_installer_templates.sh
scripts/tests/geoip_integrity_vector.json
scripts/tests/go_manifest_crosscheck.sh
scripts/tests/key_rotation_rehearsal.sh
scripts/tests/run_release_tests.sh
scripts/tests/tag_signing_rehearsal.sh
scripts/tests/test_access_secret_copy.py
scripts/tests/test_geoip_update_contract.py
scripts/tests/test_offline_update_bundle.sh
scripts/tests/test_release_security.py
scripts/tests/test_release_tool.py
scripts/tests/test_sca_gate_status.sh
scripts/tests/test_verify_release_toolchains.sh
scripts/tests/verify_rendered_installer.py
scripts/update-geoip-db.py
scripts/validate-arch-packages.sh
scripts/validate-distro-integration.sh
scripts/validate-github-release.py
scripts/validate-i18n.mjs
scripts/validate-installed-linux-host.sh
scripts/validate-kinetic-release-candidate.sh
scripts/validate-linux-integration.py
scripts/validate-quarantine-dac.sh
scripts/validate-systemd.sh
scripts/validate.sh
scripts/verify-dist-consistency.sh
scripts/verify-release-toolchains.sh
scripts/vgt_release_security.py
.github/workflows/ci.yml
.github/workflows/linux-host-qualification.yml
Makefile
gedefense.toml
VERSION
TOOLCHAINS.lock
geoip.csv
geoip.csv.sha256
malware-hashes.sha256
```

**Dashboard-Integration:** Keine; liefert Pakete/Units und setzt Release-/Update-Gates um. `Makefile` definiert `all`,
`test`, `test-control`, `test-race`, `go`, `gateway`, `updater`, `rust-*`, `full`, `clean` etc.

**Abhängigkeiten:** Go/Rust/Node-Toolchains (gepinnt in `TOOLCHAINS.lock`), bash, python3, systemd, Kernel-Header,
Release-Keys; `gateway`, `control`, `rust` Builds.
**Wird verwendet von:** Betrieb/Deployment, CI, `AGENTS.md` §1–§2, `UPdater`-Bundle-Pipeline.

---

<a id="m-docs"></a>
### 3.39 Dokumentation, Benchmarks & Testdata

**Zweck:** Fachliche Vertiefung, Betriebs-/Sicherheitsnachweise, HardRed-Benchmarks, Fixtures.

**Inhalte:** 60 Markdown-Dateien in `docs/` (plus 27 Root-Dokumente) (ANTISPYWARE-, POINT1–5-, UPDATER-, L7-, PQC-, Audit-/Verification-Dokumente),
Root-Dokumente (README, SECURITY, THREAT-MODEL, CRYPTOGRAPHY, OPERATIONS, PRODUCTION-BETA-GATE, CHANGELOG, RELEASE-NOTES,
VALIDATION, BUILD-RUNBOOK, ONECLICK-INSTALL, MIGRATION-NOTES), Benchmarks (`vgt-hardred-6.2.1`, `vgt-hardred-6.4.3`),
`testdata/kinetic/corpus.json`, `desktop/tray/screenshots`.

**Zugehörige Dateien:**
```text
AGENTS.md
ARCHITECTURE.md
docs/audits/BETA-TEST-PLAN.md
docs/operations/BUILD-RUNBOOK.md
CHANGELOG.md
docs/operations/CI-POLICY.md
docs/security/CRYPTOGRAPHY.md
docs/compliance/DEPENDENCIES.md
docs/architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md
docs/operations/MIGRATION-NOTES.md
docs/operations/ONECLICK-INSTALL.md
docs/operations/OPERATIONS.md
docs/audits/PRODUCTION-BETA-GATE.md
README.de.md
README.md
README.ru.md
README.zh.md
docs/security/RELEASE-KEYS.md
docs/operations/RELEASE-NOTES.md
docs/operations/ROADMAP.md
docs/security/SECURITY-RELEASE-CHECKLIST.md
SECURITY.md
docs/compliance/TECHNISCHES-DATENBLATT.md
docs/compliance/THIRD-PARTY-LICENSES.md
docs/security/THREAT-MODEL.md
docs/audits/VALIDATION.md
docs/architecture/XDR-DESIGN.md
docs/ANTISPYWARE-MODULE-CAPABILITIES.md
docs/ANTISPYWARE.md
docs/API-REFERENCE.md
docs/ARCHITECTURE.md
docs/BLUEPRINT-5-POINTS-REPORT.md
docs/CONFIGURATION.md
docs/DEVELOPER-GUIDE.md
docs/GAIACOM-ONEWAY-ALERTING-CONCEPT.md
docs/INSTALLATION.md
docs/L7-INLINE-PRODUCER.md
docs/LINK-PIN-HANDOFF.md
docs/MAC-AND-KDF-MIGRATION.md
docs/MAC-MIGRATION-GO-RUST.md
docs/PERFORMANCE.md
docs/POINT1-PHASE1-REPORT.md
docs/POINT1-TITAN-EXEC-GATE.md
docs/POINT2-PARSER-CELLS.md
docs/POINT2-PHASE1-REPORT.md
docs/POINT3-EGRESS-BEACON.md
docs/POINT3-PHASE1-REPORT.md
docs/POINT4-PHASE1-REPORT.md
docs/POINT4-WITNESS.md
docs/POINT5-LOCKDOWN.md
docs/POINT5-PHASE1-REPORT.md
docs/PQC-MIGRATION-AP5D3.md
docs/PQC-MIGRATION.md
docs/REFACTORING-V6.3.0.md
docs/SECURITY-AUDIT-EXEC-ALLOWLIST.md
docs/SECURITY-MODEL.md
docs/TROUBLESHOOTING.md
docs/UPDATER-UI.md
docs/UPDATER-UPLOAD.md
docs/UPDATER-WINDOW.md
docs/UPDATER.md
docs/V6.1.0-AUDIT-REMEDIATION-20261119.md
docs/V6.1.0-AUDIT-REMEDIATION.md
docs/V6.1.0-BLUEPRINT.md
docs/V6.1.0-VERIFICATION.md
docs/V6.1.1-HOTFIX.md
docs/V6.1.2-HOTFIX.md
docs/V6.2.0-RELEASE.md
docs/V6.2.1-RELEASE.md
docs/V6.3.0-CHAMELEON.md
docs/V6.3.0-PLAN.md
docs/V6.3.0-RBAC.md
docs/V6.3.0-RELEASE.md
docs/V6.3.0-VERIFICATION.md
docs/V6.3.2-RELEASE.md
docs/V6.3.2-VERIFICATION.md
docs/V6.4.0-AUDIT-REMEDIATION.md
docs/V6.4.0-PINNING-HEALING-REVIEW.md
docs/V6.4.0-RELEASE.md
docs/V6.4.0-SECURITY-REVIEW.md
docs/V6.4.0-VERIFICATION.md
docs/V6.4.1-AUDIT-REMEDIATION.md
docs/V6.4.1-PLAN.md
docs/V6.4.1-RANSOM-SYSTEMD-IPV6-INCIDENT.md
docs/V6.4.1-RELEASE.md
docs/feed-signing.md
docs/metrics.md
benchmarks/vgt-hardred-6.2.1/
benchmarks/vgt-hardred-6.4.3/
```

**Dashboard-Integration:** Keine Laufzeitbindung; teils von API-Schema/Help-Texten referenziert.

**Abhängigkeiten:** keine Laufzeit; Benchmarks nutzen externes VGT-HardRed-Repo (nicht Teil dieses Repos).
**Wird verwendet von:** Entwickler/Agenten, Auditoren, Releases. **Achtung Versionsdrift:** mehrere Docs tragen ältere
Versionsüberschriften (z. B. `docs/INSTALLATION.md` 6.4.0, `docs/CONFIGURATION.md` 6.3.0); Code/CHANGELOG 6.4.5 hat Vorrang.

---

<a id="s4"></a>
## 4. Dashboard- & Frontend-Architektur

### 4.1 Shell und Lade-Mechanik

Das Dashboard ist eine **eingebettete Single-Page-Anwendung** ohne Build-Bundler: `control/web/index.html` (4.543 Zeilen)
enthält alle View-Sections (`data-page="…"`) und Sidebar-Buttons (`data-view="…"`), lädt Styles per `<link>` und
`app.js` als ES-Modul. `control/web/app.js` importiert die View-Module, initialisiert Auth-Dialog, Streaming, globale
Formulare (Release/Protection, Allowlist, Blöcke) und Aktionen. `control/web/js/state.js` ist der **eigentliche Snapshot-
Renderer** für `network`, `policy`, `release`, `system` und globale Tabellen; es hält Verbindung/Snapshot, abonniert
`GET /api/v1/stream` (`streamSnapshots` in `api.js`) und aktualisiert `updateSnapshot`/`connectStream`/`refresh`.
`control/web/js/navigation.js` enthält `viewMeta` (32 Views) und `activateView(name)`: setzt `location.hash = name`, schaltet
`[data-page]`-Sektionen um und ruft den passenden Loader (`load…View`/`load…`) auf. Es gibt keine separaten URL-Pfade pro
Seite — die Route ist `/#<view>` (z. B. `/#xdr`, `/#web-exposure`, `/#parser-cells`). **Kein `hashchange`-Listener:**
`/#<view>` wirkt beim Erstladen und per Klick; manuelles Ändern des Hashs schaltet die View nicht um
(`app.js:367,424`; `navigation.js:137` nur `replaceState`).

**Fabric-Settings-Tabs in 22 Views:** `control/web/fabric-settings.js` definiert `FABRIC_MODULES` und
`initFabricSettingsTabs` (gemountet für detection, kinetic, network, protection, xdr, threat-intel, hardening, integrity,
boot, policy, forensics, system, web-exposure, worker-guard, tls-sensor, lpe-guard, edge-proxy, styx, titan-exec,
parser-cells, lockdown, witness). Jeder Tab lädt lazy `GET /api/v1/settings/{module}` und schreibt per `PUT` mit
`expected_revision`; `l7` ist schemalos. Deshalb erscheinen Settings-Calls nicht in jeder View-Zeile unten, sondern hier.

**Zentrale Frontend-Module (CORE / SHARED):** `control/web/api.js` (zentraler `api()`-Wrapper, 99 exportierte API-Wrapper
= 98 `/api/v1`-Wrappers + 1 Gateway-Wrapper, `Bearer`, `X-VGT-Request-ID`, JSON-Fehler, SSE-Streaming, Step-Up-Proof),
`js/state.js` (SSE/Snapshot/Refresh/Renderer), `js/navigation.js` (View-Umschaltung, Auth-Dialog, Removal/Undo, Toast),
`render.js` (DOM-Helfer, Profil-Karten), `i18n.js` + `i18n/*.js` (4 Sprachen de/en/ru/zh-CN), `operations.js`
(Operations-Feedback), `charts.js` (Traffic-Chart), `fabric-settings.js`/`fabric-surface.js` (generische Settings-Tabs),
`v61/v6.js` (gemeinsame V6-Dialog-/Mutationshelfer, u. a. von `v61/*.js` und `updates-view.js` importiert),
`js/views_overview.js`, `js/views_xdr_spyware.js`, `js/views_logs_audit.js`, `js/views_titan_styx.js`,
`js/views_antispyware.js`.

### 4.1.1 VGT Glass Amethyst (V7) — Dark-Only-Designsystem & Design-Studio

**Designs:** `amethyst-sovereign` (Default, Obsidian/Iris `#A78BFA`/Champagner `#DFC498`), `amethyst-velvet`
(Nachtpflaume/Orchid/Platin), `obsidian-champagne` (Tiefcarbon/Champagner/Rauch-Amethyst) und `original`
(`Classic 6.4.5`, klassisches Blau `#4CC9FF`/`#E7BD57`). **Kein Light-White-Mode.** Alle 14 umgestellten Stylesheets
sowie `overview-map-renderer.js`, `geo-map.js`, `charts.js` beziehen ihre Akzentfarbe aus `var(--v7-accent)` /
`color-mix()`; `control/web/v7-themes.css` wird als letztes Stylesheet geladen. `control/web/v7-switcher.js` (Studio,
Galerie, Wasserzeichen, Classic-Fallback, i18n-Anbindung; reine DOM-APIs, kein `innerHTML`, keine Inline-Handler) und
`control/web/v7-i18n.js` (60 Keys × de/en/ru/zh-CN) liegen am Body-Ende. `index.html` trägt
`data-v7-theme="amethyst-sovereign"` und das Branding `GeDefense <span class="brand-v7-pill">V7</span>`; der frühere
`brand-sub`/`LINUX DEFENSE // V6.4 VASILI`-String ist aus HTML und allen vier i18n-Katalogen entfernt.

**First-Run & Studio:** Die Galerie (`#v7OnboardBackdrop`) zeigt 4 Design-Karten mit Live-Vorschau und „Was ist neu in
GeDefense V7?“ (6 Punkte) und öffnet einmalig nach dem ersten Admin-Login (nicht auf `/login`), erneut über den
Studio-Button `★ V7 Galerie` oder `?v7-welcome=1`. Merker: `localStorage['v7_ui_onboarding_seen']` (pro Browser/Profil;
kein Serverfeld in diesem Slice). Das Studio (`#v7SwRoot`) bietet 2 Live-Color-Picker (`#v7ColorA1/#v7ColorA2`), 6 Presets
und ein rein lokales Logo-Wasserzeichen (PNG/SVG/WebP ≤ 2 MB via `FileReader.readAsDataURL`, `data:`-Bild, keine
Upload-Route, kein Netzwerk; Position Ecke/Zentriert/Aus, Deckkraft 0–28 %). Classic entfernt `data-v7-theme`, erzwingt
`#4CC9FF`/`#E7BD57`, blendet das Wasserzeichen aus und deaktiviert die Accent-Picker. CSP bleibt `script-src 'self'` und
`img-src 'self' data:` (kein `unsafe-inline`/`unsafe-eval`); Micro-Grain und Wasserzeichen sind die einzigen `data:`-Bilder.
Tests: `control/web_v7_contract_test.go` (Assets/Embed/Allowlist, Branding, i18n-Parität, CSP-Sinks, Node-DOM-Shim).
Browser-E2E: `7.0-verification/welle3/v7-ui-e2e/` (73 Checks, inkl. 4 Designs × `/`, `/#titan`, `/#l7`, `/#kinetic`,
`/login`, Onboarding, Picker, Wasserzeichen, Classic; 0 Konsole/CSP/4xx/externe Requests). Details: ADR 0008.

### 4.2 Alle 32 Dashboard-Ansichten (Route `/#<view>`)

| View (Hash) | Haupt-Loader / JS | Zugehörige CSS | Wesentliche API-Aufrufe (aus JS-Wiring) | Modul |
|---|---|---|---|---|
| `overview` | `app.js`, `overview-map.js`, `overview-map-data.js`, `overview-map-renderer.js`, `overview-attack-intel.js`, `overview-connections.js`, `charts.js` | `css/*`, `overview-map.css`, `overview-connections.css`, `setup-wizard.css` (Erststart-Panel) | `/api/v1/status`, `/overview/{threat-map,connections,situation}` | Overview/State |
| `protection` | `protection.js` | `css/components.css`, `css/layout.css` | `/api/v1/status`, `/release/{readiness,transition,emergency-stop,emergency-stop/clear}` | Release/Policy, XDR/Kinetic/L7 |
| `compliance` | `compliance.js` | `compliance.css` | `/api/v1/compliance/{status,incidents,incident-report,export}` | Compliance |
| `l7` | `l7.js`, `l7-integration.js` | `css/components.css`, `v61/base.css` | `/api/v1/l7/{findings,integration,selftest}`, `/api/v1/status` | L7-WAF |
| `cms` | `cms.js` | `cms.css` | `/api/v1/cms`, `/cms/bridge/{rotate,revoke}` | CMS-Defense |
| `kinetic` | `kinetic.js`, `geo-map.js` | `css/components.css`, `vendor/jsvectormap/jsvectormap.css` | `/api/v1/kinetic/{live,reconcile}`, Blöcke/Allowlist (Snapshot) | Kinetic |
| `threat-intel` | `threat-intel.js` | `css/components.css` | `/api/v1/feeds/{status,sync,apply}` | Feeds/TUF |
| `xdr` | `xdr.js` | `css/components.css`, `css/tables.css` | `/api/v1/status`, `/xdr/{profiles,integrity,integrity/verify,recovery,sec-crit,sbc,review*,permits*,incidents/*/ack}`, `/chameleon/{status,reveal}` | XDR |
| `antispyware` | `js/views_antispyware.js` | `css/components.css`, `v61/base.css` | `/api/v1/antispyware/status` | XDR-Kernelsensoren (AP-0–AP-9) |
| `hardening` | `js/views_overview.js` (`loadHardening`, `loadTransactions`) | `css/components.css`, `css/tables.css` | `/hardening/posture`, `/kernel/exposure`, `/kernel/mitigation*`, `/transactions/*` | FIM/Integrity/Hardening |
| `integrity` | `js/views_logs_audit.js`, `js/views_xdr_spyware.js` (Malware-Scan), `app.js` | `css/components.css`, `css/tables.css` | `/api/v1/fim*`, `/evidence*`, `/package-integrity*`, `/malware/scan` | FIM/Evidence |
| `boot` | `js/views_logs_audit.js` | `css/components.css` | `/api/v1/boot-trust` | Boot-Trust |
| `settings` | `js/views_overview.js`, `fabric-settings.js`, `fabric-surface.js` | `css/components.css`, `css/modals.css` | `/settings`, `/settings/schema`, `/settings/{module}*`, `/settings/{search,history,rollback,drift,export,import/*}`, `/transactions/*` | Runtime-Settings |
| `forensics` | `js/views_xdr_spyware.js` (`loadQuarantine`,`loadCases`), `app.js` (Export-Button) | `css/components.css`, `css/tables.css` | `/api/v1/quarantine*`, `/quarantine/prune`, `/cases*`, `/forensics/export` | Deception/Forensik |
| `system` | `js/views_xdr_spyware.js` (`loadCells`), `js/state.js` (Snapshot) | `css/components.css` | `/api/v1/cells`, `/cells/preview`, `/system/restart` (Snapshot) | Gaia Cells/System |
| `titan` | `js/views_titan_styx.js` | `css/components.css`, `css/tables.css` | `/api/v1/titan/{status,events,policy,contain,quarantine}` | Titan Integrity |
| `web-exposure` | `v61/exposure.js` | `v61/base.css`, `v61/exposure.css` | `/api/v1/web-exposure/{status,scan,advisories}` | Module A |
| `worker-guard` | `v61/workers.js` | `v61/base.css`, `v61/workers.css` | `/api/v1/worker-guard/{status,events}` | Module B |
| `tls-sensor` | `v61/tls.js` | `v61/base.css`, `v61/tls.css` | `/api/v1/tls-sensor/{status,flows,handshakes}` | TLS-Sensor/Capture |
| `lpe-guard` | `v61/lpe.js` | `v61/base.css`, `v61/lpe.css` | `/api/v1/lpe-guard/{status,apply}` | Module D |
| `edge-proxy` | `v61/edge.js` | `v61/base.css`, `v61/edge.css` | `/api/v1/edge-proxy/{status,restart}` | Edge-Proxy |
| `styx` | `v61/v6-styx.js` | `v61/base.css`, `v61/v6.css` | `/api/v1/styx/{status,beacons}` | StyX |
| `titan-exec` | `v61/v6-titan.js` | `v61/base.css`, `v61/v6.css` | `/api/v1/titan/exec/status` | Titan Exec |
| `parser-cells` | `v61/v6-cells.js` | `v61/base.css`, `v61/v6.css` | `/api/v1/parser-cells*` | Parser Cells |
| `lockdown` | `v61/v6-lockdown.js` | `v61/base.css`, `v61/v6.css` | `/api/v1/lockdown/{status,arm,trigger,clear}` | Emergency Lockdown |
| `witness` | `v61/v6-witness.js` | `v61/base.css`, `v61/v6.css` | `/api/v1/witness/{status,checkpoint,push}` | Witness |
| `updates` | `updates/updates-view.js`, `updates-api.js`, `updates-render.js`, `v61/v6.js` | `css/updates.css`, `css/components.css` | `/api/v1/updates/{status,upload,reject}` (Window öffnen/schließen/finalize nur Updater-CLI/Control-API) | A/B-Updater |
| `setup-wizard` | `setup-wizard.js` | `setup-wizard.css` | 9 GETs: `/status`, `/web-exposure/status`, `/tls-sensor/status`, `/lpe-guard/status`, `/edge-proxy/status`, `/styx/status`, `/titan/exec/status`, `/witness/status`, `/lockdown/status`; `/settings/{module}` lazy per Tab | Bootstrap/Onboarding |
| `detection` | statische Sektion + Fabric-Tab `detection` (`fabric-settings.js`); kein `activateView`-Zweig | `css/components.css` | `/api/v1/settings/detection`; Badge `#detectionSurfaceBadge` und `data-nav`-Buttons ohne JS-Handler | Settings/XDR |
| `network` | `js/state.js` (Snapshot), `app.js`-Handler, Fabric-Tab `network` | `css/components.css` | `/api/v1/status`, `/blocks`, `/blocks/{id}`, `/blocks/undo`, `/feeds/sync`, `/settings/network` | Settings/Kinetic |
| `policy` | `js/state.js` (Snapshot), Fabric-Tab `policy_trust` | `css/components.css` | `/api/v1/status` (`policy`), `/settings/policy_trust`; `/api/v1/policy` ist nur ungenutzter `api.js`-Wrapper | Policy |
| `release` | `js/state.js` (Snapshot), `app.js`-Formulare | `css/components.css` | `/api/v1/status`, `/release/transition`, `/release/emergency-stop`, `/release/emergency-stop/clear`; Readiness über `protection.js`; kein `/api/v1/release` (toter Wrapper) | Release |

> **Hinweis:** Die Tabelle nennt die durch Loader/`api.js`-Wiring belegten Calls; die Shell lädt zusätzlich global
> `/api/v1/status` (Snapshot) und den SSE-Stream. 22 Views binden zusätzlich Fabric-Settings-Tabs ein (siehe §4.1).
> `detection` ist eine statische Sektion (Badge/Buttons ohne Handler), `network`/`policy`/`release` werden aus dem Snapshot
> plus `app.js`-Formularen gerendert — keine `activateView`-Loader, aber auch nicht ungeklärt. `test-mode` hat **keine**
> View (nur API; §3.30). Alle Views sind auth-geschützt (Bearer/Session über Gateway); Observer darf lesen, **Ausnahme:**
> `GET /api/v1/updates/status` ist `requireRole(RoleOperator, …)` (`server.go:238`); Mutationen nur Operator.

**Gemeinsamer Datenfluss (jede View):**
`Browser View (index.html-Sektion) → JS-Loader/api.js → fetch('/api/v1/...') mit Bearer + X-VGT-Request-ID → s.auth/RBAC/
Replay-Middleware (server_handlers_middleware.go) → Handler (server_handlers_*.go) → Service/Engine (State/Settings/Core-
IPC/Engines) → JSON/SSE → render.js/state.js → DOM.` Mutationen erzeugen zusätzlich Evidence-Intent; kritische Aktionen
verlangen Step-Up-Proof/Critical-Unlock.

---

<a id="s5"></a>
## 5. CSS- & UI-Architektur

**System:** handgeschriebenes CSS (kein Tailwind/CSS-in-JS/CSS-Modules); Klassenbasierte Glassmorphism-Oberfläche mit
Design-Tokens, RTL-fähig? nein (4 Sprachen), Dark `color-scheme:dark`, responsive Sidebar/Grid, `prefers-reduced-motion`
und Fokus-Stile in den Basis-Styles. Eingebettet über `<link>` in `control/web/index.html` (19 Stylesheets inkl. vendor
jsvectormap). Keine externen CDNs; `index.html` lädt nur `app.js` als Modul.

| CSS-Datei | Zeilen | Beeinflusst / gehört zu |
|---|---:|---|
| `control/web/css/tokens.css` | 103 | Design-Tokens (Farben/Abstände/Radii/Typografie) für gesamte Shell |
| `control/web/css/layout.css` | 543 | App-Shell, Sidebar, Header, Grid, View-Bereiche |
| `control/web/css/components.css` | 3.134 | gemeinsame Komponenten/Karten/Tabellen-/Form-Elemente fast aller Views |
| `control/web/css/modals.css` | 459 | Dialoge/Modals (Auth, Removal/Undo, Settings, Details) |
| `control/web/css/tables.css` | 77 | Tabellen-Grundlayout für Daten-Views |
| `control/web/css/updates.css` | 282 | `updates`-View (`updates/*.js`) |
| `control/web/cms.css` | 17 | `cms`-View (`cms.js`) |
| `control/web/compliance.css` | 157 | `compliance`-View (`compliance.js`) |
| `control/web/overview-map.css` | 1.172 | `overview`-Threat-Map (`overview-map*.js`) |
| `control/web/overview-connections.css` | 184 | `overview`-Verbindungsansicht (`overview-connections.js`) |
| `control/web/setup-wizard.css` | 280 | `setup-wizard`-View (`setup-wizard.js`) **und** Overview-Erststart-Panel (`#overviewFirstRunWizard`, `.wizard-first-run`) |
| `control/web/v61/base.css` | 300 | Modul A–E/V6-Settings-Tabs (`v61/*.js`) gemeinsam |
| `control/web/v61/{exposure,workers,tls,lpe,edge,v6}.css` | 41/33/58/33/79/116 | jeweilige `v61`-View (`exposure.js`, `workers.js`, `tls.js`, `lpe.js`, `edge.js`, `v6-*.js`) |
| `control/web/vendor/jsvectormap/jsvectormap.css` | vendor | Karten-Renderer `vendor/jsvectormap` (Overview `overview-map-renderer.js` **und** Kinetic `geo-map.js`/`kinetic.js`) |

**CSS↔Komponenten-Zuordnung:** `css/tokens.css`/`layout.css`/`components.css` sind global (Shell/alle Views);
`css/modals.css` gehört zu Dialogen in `index.html` + JS-Dialogsteuerung (`navigation.js`, `views_overview.js`);
`v61/base.css` + `v61/v6.css` sind die gemeinsame Basis aller V6-Modul-/Settings-Panels; die modulspezifischen
`v61/*.css` gehören jeweils zu ihrer gleichnamigen JS-Datei. JS-Module setzen dynamisch Klassen/ARIA/States; die Zuordnung
erfolgt über stabile `data-*`-IDs in `index.html` (z. B. `data-page="xdr"`, `data-view="xdr"`), nicht über CSS-in-JS.
**UI-Texte** kommen aus `i18n/de.js`, `en.js`, `ru.js`, `zh-CN.js` (je 2.588 Zeilen, Schlüssel-parität via
`scripts/validate-i18n.mjs`); `data-i18n`-Attribute in `index.html` werden von `i18n.js` aufgelöst.

---

<a id="s6"></a>
## 6. API-Architektur & Endpoint-Verzeichnis

**Konventionen:** Control-API auf `127.0.0.1:9844` (hinter Gateway `https://<host>:9843`). Jede unten gelistete Route ist mit
`s.auth(...)` umschlossen (Bearer-Token; `RoleObserver` nur GET/HEAD, Mutationen → `RoleOperator`; kritische Aktionen
zusätzlich Critical-Unlock/Step-Up). Mutationen brauchen eine eindeutige `X-VGT-Request-ID` (Replay-Schutz) und bei JSON-Body
`Content-Type: application/json`; die Middleware schreibt vor der Mutation ein `operator.mutation.intent`-Evidence-Event
(sofern Ledger vorhanden; `evidenceGateExempt`: `/api/v1/release/emergency-stop`, `/api/v1/l7/selftest`, `/api/v1/settings/integrity`, `/api/v1/lockdown/trigger`, `/api/v1/lockdown/clear`). Fehler kommen opak mit `error_id`
(`apiError`/`apiFault`), JSON-Fehlertexte nur aus `operatorMessages`. **164** authentifizierte Routen:

- Methoden: **83 GET**, **74 POST**, **4 DELETE**, **3 PUT**.
- Handler-Dateien mit den meisten Routen: `server_handlers_defense.go` (17), `server_handlers_xdr.go` (12),
  `server_handlers_permits.go` (12), `server_handlers_transactions.go` (8), `parser_cells_api.go` (8),
  `server_handlers_titan_styx.go` (7), `server_handlers_overview.go` (7), `server_handlers_integrity.go` (6),
  `server_handlers_kinetic.go` (6), `titan_api.go` (6), `witness_api.go` (6), `server_settings.go` (5).

### 6.1 Vollständige authentifizierte Routen (aus `HandleFunc(..., s.auth(...))`, generiert aus dem Code)

| Methode | Pfad | Handler / Wrapper | Handler-Datei (relativ zu `control/`) |
|---|---|---|---|
| `POST` | `/api/v1/airlock/inspect` | `s.airlockInspect` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/allowlist` | `s.addAllowlist` | `server_settings.go` |
| `POST` | `/api/v1/allowlist/remove` | `s.removeAllowlist` | `server_settings.go` |
| `POST` | `/api/v1/allowlist/temporary` | `s.addTemporaryAllowlist` | `server_temporary_allowlist.go` |
| `POST` | `/api/v1/allowlist/temporary/remove` | `s.removeTemporaryAllowlist` | `server_temporary_allowlist.go` |
| `POST` | `/api/v1/allowlist/undo` | `s.undoAllowlist` | `server_settings.go` |
| `GET` | `/api/v1/antispyware/status` | `s.antispywareStatus` | `server_handlers_antispyware.go` |
| `GET` | `/api/v1/auth/roles` | `s.requireRole(RoleObserver, s.authRoles)` | `rbac.go` |
| `POST` | `/api/v1/auth/step-up` | `s.requireRole(RoleOperator, s.authStepUp)` | `rbac.go` |
| `POST` | `/api/v1/blocks` | `s.addBlock` | `server_handlers_defense.go` |
| `POST` | `/api/v1/blocks/undo` | `s.undoBlock` | `server_handlers_settings.go` |
| `DELETE` | `/api/v1/blocks/{id}` | `s.deleteBlock` | `server_handlers_defense.go` |
| `GET` | `/api/v1/boot-trust` | `s.bootTrustStatus` | `server_handlers_titan_styx.go` |
| `GET` | `/api/v1/cases` | `s.caseStatus` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/cases/{id}/status` | `s.caseSetStatus` | `server_handlers_xdr.go` |
| `GET` | `/api/v1/cells` | `s.cellsStatus` | `server_handlers_transactions.go` |
| `GET` | `/api/v1/cells/confinement` | `s.cellsConfinementStatus` | `server_handlers_defense.go` |
| `POST` | `/api/v1/cells/preview` | `s.cellsPreview` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/chameleon/reveal` | `s.chameleonReveal` | `server_handlers_permits.go` |
| `GET` | `/api/v1/chameleon/status` | `s.chameleonStatus` | `server_handlers_permits.go` |
| `GET` | `/api/v1/chronos/status` | `s.chronosStatus` | `server_handlers_xdr.go` |
| `GET` | `/api/v1/cms` | `s.cmsStatus` | `cms_api.go` |
| `PUT` | `/api/v1/cms` | `s.cmsUpdate` | `cms_api.go` |
| `POST` | `/api/v1/cms/bridge/revoke` | `s.cmsRevokeLeases` | `cms_api.go` |
| `POST` | `/api/v1/cms/bridge/rotate` | `s.cmsRotateBridgeKey` | `cms_api.go` |
| `GET` | `/api/v1/compliance/export` | `s.complianceExport` | `server_handlers_compliance.go` |
| `POST` | `/api/v1/compliance/incident-report` | `s.complianceIncidentReport` | `server_handlers_compliance.go` |
| `GET` | `/api/v1/compliance/incidents` | `s.complianceIncidents` | `server_handlers_compliance.go` |
| `GET` | `/api/v1/compliance/status` | `s.complianceStatus` | `server_handlers_compliance.go` |
| `POST` | `/api/v1/deception/test-access` | `s.deceptionTestAccess` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/edge-proxy/restart` | `s.edgeProxyRestart` | `edge_proxy.go` |
| `GET` | `/api/v1/edge-proxy/status` | `s.edgeProxyStatus` | `edge_proxy.go` |
| `GET` | `/api/v1/evidence` | `s.evidenceStatus` | `server_handlers_xdr.go` |
| `GET` | `/api/v1/evidence/verify` | `s.evidenceVerify` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/feeds/apply` | `s.applyFeeds` | `server_handlers_defense_feeds.go` |
| `GET` | `/api/v1/feeds/status` | `s.getFeedStatus` | `server_handlers_defense_feeds.go` |
| `POST` | `/api/v1/feeds/sync` | `s.syncFeeds` | `server_handlers_defense_feeds.go` |
| `GET` | `/api/v1/fim` | `s.fimStatus` | `server_handlers_integrity.go` |
| `POST` | `/api/v1/fim/baseline` | `s.fimBaseline` | `server_handlers_integrity.go` |
| `POST` | `/api/v1/fim/scan` | `s.fimScan` | `server_handlers_integrity.go` |
| `GET` | `/api/v1/forensics/export` | `s.forensicsExport` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/gateway/auth-denials` | `s.gatewayAuthDenials` | `server_handlers_middleware.go` |
| `GET` | `/api/v1/hardening/posture` | `s.hardeningPosture` | `server_handlers_defense.go` |
| `GET` | `/api/v1/kernel/exposure` | `s.kernelExposureStatus` | `server_handlers_defense.go` |
| `GET` | `/api/v1/kernel/mitigation` | `s.kernelMitigationStatus` | `server_handlers_defense.go` |
| `POST` | `/api/v1/kernel/mitigation/apply` | `s.kernelMitigationApply` | `server_handlers_defense.go` |
| `GET` | `/api/v1/kernel/mitigation/plan` | `s.kernelMitigationPlan` | `server_handlers_defense.go` |
| `POST` | `/api/v1/kernel/mitigation/rollback` | `s.kernelMitigationRollback` | `server_handlers_defense.go` |
| `GET` | `/api/v1/kinetic/events` | `s.getKineticEvents` | `server_handlers_kinetic.go` |
| `GET` | `/api/v1/kinetic/live` | `s.getKineticLive` | `server_handlers_kinetic.go` |
| `GET` | `/api/v1/kinetic/map` | `s.getKineticMap` | `server_handlers_kinetic.go` |
| `POST` | `/api/v1/kinetic/reconcile` | `s.reconcileKinetic` | `server_handlers_kinetic.go` |
| `GET` | `/api/v1/kinetic/sources` | `s.getKineticSources` | `server_handlers_kinetic.go` |
| `GET` | `/api/v1/kinetic/status` | `s.getKineticStatus` | `server_handlers_kinetic.go` |
| `GET` | `/api/v1/l7/findings` | `s.l7Findings` | `server_handlers_defense.go` |
| `GET` | `/api/v1/l7/integration` | `s.l7Integration` | `l7_integration_api.go` |
| `POST` | `/api/v1/l7/integration` | `s.l7Integration` | `l7_integration_api.go` |
| `POST` | `/api/v1/l7/selftest` | `s.l7SelfTest` | `l7_integration_api.go` |
| `POST` | `/api/v1/lockdown/arm` | `s.lockdownArm` | `lockdown_api.go` |
| `POST` | `/api/v1/lockdown/clear` | `s.lockdownClear` | `lockdown_api.go` |
| `GET` | `/api/v1/lockdown/status` | `s.lockdownStatus` | `lockdown_api.go` |
| `POST` | `/api/v1/lockdown/trigger` | `s.lockdownTrigger` | `lockdown_api.go` |
| `POST` | `/api/v1/lpe-guard/apply` | `s.lpeGuardApply` | `lpe_guard.go` |
| `GET` | `/api/v1/lpe-guard/status` | `s.lpeGuardStatus` | `lpe_guard.go` |
| `POST` | `/api/v1/malware/scan` | `s.malwareScan` | `server_handlers_xdr.go` |
| `GET` | `/api/v1/overview/connections` | `s.overviewConnections` | `overview_connections.go` |
| `GET` | `/api/v1/overview/situation` | `s.overviewSituation` | `overview_situation.go` |
| `GET` | `/api/v1/overview/threat-map` | `s.overviewThreatMap` | `overview_map.go` |
| `GET` | `/api/v1/package-integrity` | `s.packageIntegrityStatus` | `server_handlers_integrity.go` |
| `POST` | `/api/v1/package-integrity/scan` | `s.packageIntegrityScan` | `server_handlers_integrity.go` |
| `GET` | `/api/v1/parser-cells` | `s.parserCellsList` | `parser_cells_api.go` |
| `POST` | `/api/v1/parser-cells/inputs` | `s.parserCellsInput` | `parser_cells_api.go` |
| `POST` | `/api/v1/parser-cells/open` | `s.parserCellsOpen` | `parser_cells_api.go` |
| `GET` | `/api/v1/parser-cells/status` | `s.parserCellsStatus` | `parser_cells_api.go` |
| `POST` | `/api/v1/parser-cells/{uuid}/burn` | `s.parserCellsBurn` | `parser_cells_api.go` |
| `GET` | `/api/v1/parser-cells/{uuid}/export` | `s.parserCellsExport` | `parser_cells_api.go` |
| `POST` | `/api/v1/parser-cells/{uuid}/freeze` | `s.parserCellsFreeze` | `parser_cells_api.go` |
| `POST` | `/api/v1/parser-cells/{uuid}/unfreeze` | `s.parserCellsUnfreeze` | `parser_cells_api.go` |
| `GET` | `/api/v1/platform/caps` | `s.platformCapabilities` | `server_handlers_overview.go` |
| `GET` | `/api/v1/policy` | `s.policyStatus` | `server_handlers_defense.go` |
| `GET` | `/api/v1/quarantine` | `s.quarantineStatus` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/quarantine/preview` | `s.quarantinePreview` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/quarantine/prune` | `s.quarantinePrune` | `server_handlers_permits.go` |
| `GET` | `/api/v1/release` | `s.releaseStatus` | `server_handlers_defense.go` |
| `POST` | `/api/v1/release/emergency-stop` | `s.releaseEmergencyStop` | `server_handlers_defense.go` |
| `POST` | `/api/v1/release/emergency-stop/clear` | `s.releaseEmergencyStopClear` | `server_handlers_defense.go` |
| `GET` | `/api/v1/release/readiness` | `s.releaseReadiness` | `server_handlers_defense.go` |
| `POST` | `/api/v1/release/transition` | `s.releaseTransition` | `server_handlers_defense.go` |
| `GET` | `/api/v1/responses` | `s.activeResponses` | `server_handlers_overview.go` |
| `GET` | `/api/v1/settings` | `s.settingsStatus` | `server_settings.go` |
| `PUT` | `/api/v1/settings` | `s.updateSettings` | `server_settings.go` |
| `GET` | `/api/v1/settings/drift` | `s.fabricSettingsDrift` | `fabric_surface_api.go` |
| `POST` | `/api/v1/settings/export` | `s.fabricSettingsExport` | `fabric_surface_api.go` |
| `GET` | `/api/v1/settings/history` | `s.fabricSettingsHistory` | `fabric_settings.go` |
| `POST` | `/api/v1/settings/import/apply` | `s.fabricSettingsImportApply` | `fabric_surface_api.go` |
| `POST` | `/api/v1/settings/import/preview` | `s.fabricSettingsImportPreview` | `fabric_surface_api.go` |
| `POST` | `/api/v1/settings/rollback` | `s.fabricSettingsRollback` | `fabric_settings.go` |
| `GET` | `/api/v1/settings/schema` | `s.fabricSettingsSchema` | `fabric_schema.go` |
| `GET` | `/api/v1/settings/search` | `s.fabricSettingsSearch` | `fabric_surface_api.go` |
| `GET` | `/api/v1/settings/{module}` | `s.fabricSettingsModule` | `fabric_settings.go` |
| `PUT` | `/api/v1/settings/{module}` | `s.fabricSettingsUpdate` | `fabric_settings.go` |
| `POST` | `/api/v1/settings/{module}/preview` | `s.fabricSettingsPreview` | `fabric_settings.go` |
| `GET` | `/api/v1/startup` | `s.startupStatus` | `server_handlers_integrity.go` |
| `GET` | `/api/v1/status` | `s.status` | `server_handlers_overview.go` |
| `GET` | `/api/v1/stream` | `s.stream` | `server_handlers_overview.go` |
| `GET` | `/api/v1/styx/beacons` | `s.styxBeacons` | `server_handlers_titan_styx.go` |
| `GET` | `/api/v1/styx/rules` | `s.styxRules` | `server_handlers_titan_styx.go` |
| `POST` | `/api/v1/styx/rules` | `s.addStyxRule` | `server_handlers_titan_styx.go` |
| `GET` | `/api/v1/styx/status` | `s.styxKernelStatus` | `server_handlers_titan_styx.go` |
| `POST` | `/api/v1/system/restart` | `s.systemRestart` | `system_restart.go` |
| `DELETE` | `/api/v1/test-mode` | `s.testModeDisable` | `server_test_mode.go` |
| `GET` | `/api/v1/test-mode` | `s.testModeStatus` | `server_test_mode.go` |
| `POST` | `/api/v1/test-mode` | `s.testModeEnable` | `server_test_mode.go` |
| `POST` | `/api/v1/titan/contain` | `s.titanContain` | `titan_api.go` |
| `GET` | `/api/v1/titan/events` | `s.titanEvents` | `titan_api.go` |
| `POST` | `/api/v1/titan/events/{id}/review` | `s.titanReview` | `titan_api.go` |
| `GET` | `/api/v1/titan/exec/events` | `s.titanExecEvents` | `server_handlers_titan_styx.go` |
| `GET` | `/api/v1/titan/exec/status` | `s.titanExecStatus` | `server_handlers_titan_styx.go` |
| `POST` | `/api/v1/titan/policy` | `s.titanSetPolicy` | `titan_api.go` |
| `GET` | `/api/v1/titan/quarantine` | `s.titanQuarantine` | `titan_api.go` |
| `GET` | `/api/v1/titan/status` | `s.titanStatus` | `titan_api.go` |
| `GET` | `/api/v1/tls-sensor/flows` | `s.tlsSensorFlows` | `tls_sensor_api.go` |
| `GET` | `/api/v1/tls-sensor/handshakes` | `s.tlsSensorHandshakes` | `tls_sensor_api.go` |
| `GET` | `/api/v1/tls-sensor/status` | `s.tlsSensorStatus` | `tls_sensor_api.go` |
| `GET` | `/api/v1/transactions` | `s.transactionStatus` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/transactions/preview` | `s.transactionPreview` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/transactions/{id}/apply` | `s.transactionApply` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/transactions/{id}/reverse` | `s.transactionReverse` | `server_handlers_transactions.go` |
| `POST` | `/api/v1/updates/finalize` | `s.updatesFinalize` | `update_finalize.go` |
| `POST` | `/api/v1/updates/reject` | `s.updatesReject` | `server_handlers_updates.go` |
| `GET` | `/api/v1/updates/status` | `s.requireRole(RoleOperator, s.updatesStatus)` | `server_handlers_updates.go` |
| `POST` | `/api/v1/updates/upload` | `s.updatesUpload` | `server_handlers_updates.go` |
| `POST` | `/api/v1/updates/window/close` | `s.updatesWindowClose` | `update_window.go` |
| `POST` | `/api/v1/updates/window/open` | `s.updatesWindowOpen` | `update_window.go` |
| `GET` | `/api/v1/web-exposure/advisories` | `s.webExposureAdvisories` | `web_exposure.go` |
| `POST` | `/api/v1/web-exposure/scan` | `s.webExposureScan` | `web_exposure.go` |
| `GET` | `/api/v1/web-exposure/status` | `s.webExposureStatus` | `web_exposure.go` |
| `POST` | `/api/v1/witness/challenge` | `s.witnessChallenge` | `witness_api.go` |
| `POST` | `/api/v1/witness/checkpoint` | `s.witnessCheckpoint` | `witness_api.go` |
| `GET` | `/api/v1/witness/export` | `s.witnessExport` | `witness_api.go` |
| `POST` | `/api/v1/witness/import` | `s.witnessImport` | `witness_api.go` |
| `POST` | `/api/v1/witness/push` | `s.witnessPush` | `witness_api.go` |
| `GET` | `/api/v1/witness/status` | `s.witnessStatus` | `witness_api.go` |
| `GET` | `/api/v1/worker-guard/events` | `s.workerGuardEvents` | `worker_guard_api.go` |
| `GET` | `/api/v1/worker-guard/status` | `s.workerGuardStatus` | `worker_guard_api.go` |
| `GET` | `/api/v1/xdr/attack-stories` | `s.attackStories` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/xdr/incidents/{id}/ack` | `s.ackIncident` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/xdr/incidents/{id}/confine` | `s.confineIncident` | `server_handlers_defense.go` |
| `GET` | `/api/v1/xdr/integrity` | `s.xdrIntegrityStatus` | `xdr_recovery_api.go` |
| `POST` | `/api/v1/xdr/integrity/verify` | `s.xdrIntegrityVerify` | `xdr_recovery_api.go` |
| `GET` | `/api/v1/xdr/permits` | `s.xdrPermitsList` | `server_handlers_permits.go` |
| `POST` | `/api/v1/xdr/permits` | `s.xdrPermitsUpsert` | `server_handlers_permits.go` |
| `DELETE` | `/api/v1/xdr/permits/{id}` | `s.xdrPermitsDelete` | `server_handlers_permits.go` |
| `GET` | `/api/v1/xdr/profiles` | `s.behaviorProfiles` | `server_handlers_xdr.go` |
| `POST` | `/api/v1/xdr/recovery` | `s.xdrRecovery` | `xdr_recovery_api.go` |
| `GET` | `/api/v1/xdr/review` | `s.xdrReviewQueue` | `server_handlers_permits.go` |
| `DELETE` | `/api/v1/xdr/review/{id}` | `s.xdrReviewDelete` | `server_handlers_permits.go` |
| `POST` | `/api/v1/xdr/review/{id}/ack` | `s.xdrReviewAck` | `server_handlers_permits.go` |
| `GET` | `/api/v1/xdr/sbc` | `s.xdrSBCFusion` | `server_handlers_permits.go` |
| `GET` | `/api/v1/xdr/sec-crit` | `s.xdrSecCrit` | `server_handlers_permits.go` |
| `POST` | `/api/v1/xdr/update-window/override` | `s.xdrUpdateWindowOverride` | `server_handlers_permits.go` |
| `GET` | `/bootz` | `s.bootHealth` | `server_handlers_overview.go` |
| `GET` | `/metrics` | `s.metrics` | `server_handlers_overview.go` |
| `GET` | `/panelz` | `s.panelStatus` | `server_handlers_overview.go` |

### 6.2 Gateway-Routen (`gateway/main.go:routes()`, Port 9843; nicht in der Tabelle oben)

| Methode | Pfad | Handler | Datei |
|---|---|---|---|
| GET | `/gateway/livez` | `g.livez` | `gateway/main.go` |
| GET | `/gateway/version` | `g.removed` | `gateway/main.go` |
| GET | `/gateway/session` | `g.sessionStatus` | `gateway/main.go` |
| POST | `/gateway/session/rotate` | `g.rotateSession` | `gateway/main.go` |
| POST | `/gateway/session/revoke-all` | `g.revokeAllSessions` | `gateway/main.go` |
| POST | `/gateway/step-up` | `g.stepUpRoute` | `gateway/main.go` |
| POST | `/gateway/updates/upload` | `g.updateUpload` | `gateway/main.go` |
| GET | `/gateway/updates/status` | `g.updateStatus` | `gateway/main.go` |
| POST | `/gateway/updates/reject` | `g.updateReject` | `gateway/main.go` |
| GET | `/gateway/logo.png`, `/gateway/sirdu.png` | `g.logo`, `g.mascot` | `gateway/main.go` |
| GET | `/login` | `g.loginPage` | `gateway/routes_proxy.go` |
| POST | `/login` | `g.login` | `gateway/routes_proxy.go` |
| POST | `/logout` | `g.logout` | `gateway/routes_proxy.go` |
| * | `/` (catch-all, auth-pflichtig außer Login) | `g.protectedProxy` | `gateway/routes_proxy.go` |

**Login-Asset-Ausnahme (V7, vor `validateSession`):** `protectedProxy` liefert exakt drei query-freie `/assets/`-Pfade
öffentlich aus — `v7-themes.css`, `v7-i18n.js`, `v7-switcher.js` — über einen allowlisteten Loopback-Backend-Fetch
(`gateway/login_assets.go`: feste Content-Types, 3 s Timeout, 512 KiB Cap, kein Client-Header-Forwarding, kein
Redirect-Follow, Fehler 404/502). Alle anderen `/assets/*` bleiben session-gated; die 15 Gateway-Routen sind unverändert.
Login-CSP: `default-src 'none'; style-src 'self' 'nonce-…'; script-src 'self'; img-src 'self' data:; form-action 'self';
base-uri 'none'; frame-ancestors 'none'` (kein `unsafe-inline`/`unsafe-eval`). Das Login-Template portiert nur den
Obsidian-Amethyst-Mantel (V7-Badge, Fakten, Amethyst-Submit); Go-Template-/Copy-/CSRF-/PQC-/Sprachlogik bleibt unverändert.

### 6.3 Weitere Control-Ports/Sockets (nicht `s.auth`-Routen; `/bootz`, `/panelz`, `/metrics` sind in §6.1 enthalten)

| Methode | Pfad | Handler | Datei |
|---|---|---|---|
| GET | `/`, `/assets/{name...}` | `s.index`, `s.asset` | `control/server_handlers_web.go` |
| GET | `/livez`, `/readyz`, `/healthz` | `s.liveness`, `s.readiness` | `control/server_handlers_overview.go` |
| POST | `/v1/inspect`, `/v1/tls/clienthello`; GET `/healthz` | `s.inspect`, `s.inspectTLSClientHello`, `s.health` (L7-Unix-Server) | `control/l7_server.go` |
| — | Unix: `/run/vgt-gedefense/core.sock`, `/run/gedefense-scan/scan.sock` | Rust-Core (**VGT4-IPC**, HMAC-SHA-512, kein HTTP) | `rust/gedefense-core/src/ipc/*` |
| — | Unix: `/run/vgt-gedefense-l7/edge.sock` | L7-Edge-Reverse-Proxy | `control/l7_edge.go` |
| — | Unix: `/run/vgt-gedefense-l7/inspect.sock` | L7-Inspect-Server (`L7.Socket`; POST `/v1/inspect`, `/v1/tls/clienthello`) | `control/l7_server.go`, `control/config.go:50` |
| — | Unix: `/run/vgt-gedefense-capture/capture.sock` | Capture-Helper (AF_PACKET/CN_PROC) | `control/capture_helper*.go` |
| — | Unix: `/run/vgt-gedefense/cell-helper.sock`; Verzeichnis `/run/vgt-gedefense/cells` ist der Cell-Root, **kein Socket** | Parser-Cell-Helper (**VGT5-IPC**, HMAC-SHA-512) | `rust/gedefense-cell-helper/src/{main,protocol}.rs` |
| — | Unix: `/run/gaia-cells/control.sock` (Fallbacks `/run/gaia-cells/gaia-cells.sock`, `/run/astraea/key-broker.sock`) | Gaia-Cells-Adapter (AstraeaOS; opt-in) | `control/cells.go`, `control/platform_caps.go:45-46` |
| — | Unix: `/run/gedefense/gedefense.sock` | Desktop-Status-Socket | `control/desktop_status.go:63` |

### 6.4 API-Aufrufer & nicht im Frontend sichtbare Endpunkte

- Das Frontend nutzt `control/web/api.js` als einzigen Fetch-Wrapper; die meisten Routen sind dort oder direkt in
  View-Modulen referenziert (§4.2). SSE: `GET /api/v1/stream` (im Frontend `streamSnapshots`).
- **Heuristischer Abgleich (JS-Textsuche, keine Aufrufanalyse):** 24 Routen erscheinen in keinem Web-JS-Aufrufer und sind
  damit Kandidaten für reine Operator-/Integrations-API oder fehlende UI-Bindung: `POST /api/v1/airlock/inspect`,
  `POST /api/v1/allowlist/temporary`, `POST /api/v1/allowlist/temporary/remove`, `GET /api/v1/chronos/status`,
  `POST /api/v1/deception/test-access`, `POST /api/v1/gateway/auth-denials`, `POST /api/v1/parser-cells/inputs`,
  `POST /api/v1/parser-cells/open`, `GET /api/v1/platform/caps`, `GET /api/v1/responses`, `GET /api/v1/startup`,
  `GET/POST /api/v1/styx/rules`, `GET/POST/DELETE /api/v1/test-mode`, `GET /api/v1/titan/exec/events`,
  `POST /api/v1/updates/finalize`, `POST /api/v1/updates/window/close`, `POST /api/v1/updates/window/open`,
  `POST /api/v1/witness/challenge`, `GET /api/v1/witness/export`, `POST /api/v1/witness/import`,
  `GET /api/v1/xdr/attack-stories`. Klassifikation **UNGEKLÄRT** (API-only vs. toter Aufruf) – nicht automatisch „tot“.
  Bestätigte Nicht-Web-Aufrufer: `POST /api/v1/gateway/auth-denials` (`gateway/routes_proxy.go:635`),
  `updates/finalize`, `updates/window/open`, `updates/window/close` (`control/cmd/gedefense-updater/window.go:200,208,219`);
  für `POST /api/v1/witness/challenge` wurde kein echter Client gefunden (nur Tests/Doku).
- **Zusätzliche Kandidaten über ungenutzte `api.js`-Wrapper:** 9 Routen haben nur einen in `api.js` definierten, aber von
  keinem View/Init aufgerufenen Wrapper: `/api/v1/policy`, `/cells/confinement`, `/kinetic/status`, `/kinetic/events`,
  `/kinetic/sources`, `/kinetic/map`, `/auth/roles`, `/release`, `/xdr/update-window/override`. Zusammen mit den 24
  Textscan-Treffern sind das mindestens **33 Kandidaten**; echte Methoden-/Aufrufanalyse steht aus.

### 6.5 Request-/Antwort-Beispiele (kanonisch)

- Mutation: `Authorization: Bearer <OPERATOR_TOKEN>`, `Content-Type: application/json`, `X-VGT-Request-ID: <uuid>`.
- Kritische Aktionen: `X-VGT-Step-Up-Proof` (Gateway-/Critical-Unlock-Mechanik; siehe `rbac.go`, `stepup.go`, `golden`-Tests).
- Test-Mode: `POST /api/v1/test-mode` Body `{enabled:true, allowed_cidrs:["192.168.56.101/32"],
  suppress_kinetic_bans:true, suppress_xdr_ip_bans:true, expires_at:"<RFC3339 ≤24h>", reason:"…"}`; Antwort = `TestModeStatusView`
  (`active,enabled,allowed_cidrs,expires_at,suppressed_bans_total,last_suppressed_*`). Siehe `AGENTS.md` §4.
- Status: `GET /api/v1/status` liefert `Snapshot` plus Top-Level `test_mode` (und optional `styx`).
- Langlebige Verbindung: `GET /api/v1/stream` (SSE von `State`, Auth/Ticket wie Handler).

---

<a id="s7"></a>
## 7. Systemweite Datenflüsse

### 7.1 Browser → Dashboard → API → State/Engines
```text
index.html + app.js + js/navigation.js (activateView/load*View)
  → api.js api() (Bearer, X-VGT-Request-ID) → GET/POST/PUT/DELETE /api/v1/...
  → server.go mux → server_handlers_middleware.go (Origin, Token, RBAC, Limit, Replay, Evidence-Intent)
  → server_handlers_*.go → Service/Engine (SettingsStore/State/XDREngine/Titan/…)
  → CoreClient (VGT4-IPC) → Rust-Core/eBPF (nur wo privilegiert nötig)
  → JSON/Snapshot/SSE → js/state.js + render.js → DOM
```

**Gateway→Control-Vertrauen:** `protectedProxy` setzt `X-VGT-Gateway`, `X-VGT-Role`, `X-VGT-Step-Up`,
`X-VGT-Claim-Ts`, `X-VGT-Claim-MAC`, `X-Gedefense-Gateway-Session`; die Control-Middleware prüft Claim-MAC, Zeit und
Nonce (`control/rbac_types.go:73-81`, `control/server_handlers_middleware.go:48-49`). Session-/CSRF-/Step-Up-Prüfung
liegen davor im Gateway.

### 7.2 Paket-Ingress → Kinetic-Block (mit Test-Mode-Verzweigung)
```text
NIC RX → eBPF XDP/TC (rust/gedefense-ebpf ingress_xdp.rs/ingress_flow.rs, Maps)
  → Rust-Core drain/event (xdr_kernel.rs, ingress_flow) → VGT4-Event (coreipc_network.go/xdr_kernel)
  → KineticEngine evaluates (kinetic_engine.go/eval.go/rules.go)
  → KineticResponseEngine.ExecuteDecision (kinetic_response.go)
     Gates 0–4 (inkl. 2.5): Emergency Stop → Allowlist → Macro-/16-Sector-Latch → AutoContain-Scope
                            → Subnet-Evidence → Live Release/Sensor/Policy
     Gate 5 Token-Bucket → Gate 6 Backoff-TTL → TEST-MODE-CHECK (testModeSuppressesIPBan) → Gate 7 Mode
       ├─ Test-Mode aktiv+Ziel in CIDR: KEIN state.AddBlockAt/coreAddContainment; Incident + Evidence
       │  (action=block_without_ban, test_mode=true, would_ttl_seconds) + Zähler; ErrSuppressedByTestMode
       └─ sonst: Gate 7/8 → state.AddBlockAt → coreAddContainment (CoreClient.ContainAdd → Rust-Core → XDP-Map)
  → KineticRuntime commits batch (persistPolicy → Evidence/Audit) / rollback on failure
```

### 7.3 L7-Inline-Pfad
```text
Client → Nginx TLS termination (l7.tls_enabled=false, wenn Nginx TLS beendet)
  → proxy_pass http://unix:/run/vgt-gedefense-l7/edge.sock:/ (Header X-Gedefense-Client-Ip/Original-Scheme)
  → l7_edge.go → l7_engine.go: Normalizer/Decoder → rate limit → detectors (Regel-Familien, Prefilter)
  → Airlock (raw body/upload) / response inspection
      ├─ block (mode=block, canBlock via ReleaseController): HTTP 403 + L7 finding (AlertOnly) → XDR/Evidence;
      │     ggf. Kinetic-L7-Strike (L7.HTTP.WAF_BLOCK, ≥5/5m → REPEATED_BLOCK)
      └─ allow → HTTP an Upstream 127.0.0.1:8080 (Origin Nginx/PHP-FPM)
```
TLS-ClientHello (ohne MITM): `tls_sensor`/Capture-Helper → `POST /v1/tls/clienthello` (l7_server) → `TLSSecurityEngine`.

### 7.4 XDR-Ereignis → Incident/Antwort
```text
eBPF/Proto-Event (LSM/Tracepoint/CrossView/BPF-Guard/…)
  → Rust-Core drain/parse → VGT4 Event → coreipc_*.go → XDREngine.evaluate (xdr_correlator.go)
  → Regeln/DAG/Behavior/Lineage/SBC/GIEF → XDRIncident (xdr_incidents.go; IncidentLogger/Evidence)
  → respond(): Degraded? → XDR-Modus → Evidence-Intent → ggf. quarantineRemote (XDR)
       ├─ Test-Mode (xdr-Scope+CIDR): KEIN coreAddContainment/AddBlock; Evidence would_contain_ip_suppressed;
       │  Incident bleibt; Sentinel ErrSuppressedByTestMode wird als erwartete Unterdrückung behandelt
       └─ sonst: Core-XDP-Containment + state.AddBlock("xdr") + persistPolicy; Rückrollung bei Fehler
  → ResponseEngine (freeze/kill/tree-kill TTL-gebunden) → Cases/ReviewQueue/Compliance/SSE
```

### 7.5 Evidence-Schreibpfad
```text
Engine/Handler → State.RecordEvidence(EvidenceRecord)
  → EvidenceLedger.Append (Encrypted Storage, Ed25519→ML-DSA-87, Hash-Kette/Sequence/Checkpoint)
  → In-Memory recent-Ring, Checkpoint/Head, ggf. Rotation/Archiv-Gzip + Retention-Policy
  → Verify/Export/HTTP /api/v1/evidence* oder Forensik-Export; Witness-Outbox optional
  (Test-Mode-Felder action/test_mode/would_ttl_seconds/rule_id sind omitempty und kanonisch hinten angehängt;
   alte Records bleiben byte-identisch in Hash/Signatur.)
```

### 7.6 Settings-Update → Applizieren
```text
Operator PUT /api/v1/settings/{module} (expected_revision + vollständiges Settings-Objekt) oder POST /api/v1/test-mode
  → decodeFabricMutation → decodeModuleSettings → validateRuntimeSettings (CIDR/TTL/…)
  → SettingsStore.UpdateIfRevision (MAC + History-MAC, atomarer Persist)
  → APIServer.applyRuntimeSettings(previous, updated, module)
     → state.SetSettings(updated) → auditTestModeTransition (bei TestMode-Änderung)
     → Kinetic.UpdateConfig/Allowlist, XDR.ApplyRuntimeSettings, L7-Apply, Feeds, Witness, Integrity, Release.Evaluate …
  → 200 + Revision oder 409/400; Fehler → Rollback auf previous (applyRuntimeSettings-Compensation)
```

### 7.7 Release-Phasen & Updater
```text
POST /api/v1/release/transition (target, confirmation PROMOTE:<PHASE>, reason)
  → ReleaseController.Transition (Gates: Policy verified, core connected, XDR healthy, Soak, Allowlist, …)
  → Phase observe→canary→enforce; PolicyStore.SignBytes + Persist; Kernel-Policy-Verify → kernel_policy_state="verified-enforce"
A/B-Update: Browser/CLI → gateway /gateway/updates/upload → Control staging/preverify (signiertes Bundle, ≥ Toolchain-Floor)
  → Root-gedefense-updater.path/service: verify again → schreibe inaktiven Slot → atomarer Symlink-Swap → Health-Gate
  → 45–60 s Probe → bei Erfolg commit/finalize; sonst Auto-Rollback auf aktiven Slot (FIM/Rebaseline-Koordination)
```

### 7.8 Test-Mode-Lebenszyklus
```text
POST /api/v1/test-mode → validateTestModeSettings(allowExpired=false) → SettingsStore.Update → applyRuntimeSettings
  → auditTestModeTransition → Evidence/Event MODE.TEST_MODE_ENABLED
  → während TTL: jeder Kinetic/XDR-Ban-Kandidat → testModeSuppressesIPBan → suppressed + Zähler + Evidence
  → Zeitablauf: now ≥ expires_at → Funktion liefert false (automatisch aus) → reconcileTestModeExpiry → einmalig
     Evidence/Event MODE.TEST_MODE_EXPIRED; Status zeigt Active=false/gap weg
  → DELETE /api/v1/test-mode → Settings (TestMode=nil) → apply → Evidence MODE.TEST_MODE_DISABLED
```

### 7.9 Persistenz-Orte (Default-Auszug, `control/config.go` + `control/main_wire.go`)

| Daten | Standardpfad | Beleg |
|---|---|---|
| Policy/Blöcke | `/var/lib/vgt/gedefense/policy.json` (+ `policy.ed25519`, `.pub`) | `config.go:41-42`; `policy.go:732` |
| XDR-Incidents | `/var/lib/vgt/gedefense/incidents.jsonl` (+ `xdr-log.key`) | `config.go:71-72`; `xdr_incidents.go:26-43` |
| XDR-Baseline | `/etc/vgt/gedefense/xdr-baseline.json` | `config.go:73` |
| Behavior-Profile | `/var/lib/vgt/gedefense/behavior-profiles.json` | `config.go:78` |
| Runtime-Settings | `/var/lib/vgt/gedefense/runtime-settings.json` + `runtime-settings.key` | `config.go:81` |
| Evidence-Ledger | `/var/lib/vgt/gedefense/evidence.jsonl` (+ `.head`, `.verified`, `evidence.ed25519`) | `main_wire.go:97`, `evidence_rotation.go:309-313` |
| FIM-Baseline | `/var/lib/vgt/gedefense/fim-baseline.enc` | `main_wire.go:148` |
| Cases / CMS-Bridge | `/var/lib/vgt/gedefense/cases.enc`; `cms-settings.json`, `wp-bridge.key` | `main_wire.go:91` |
| Feed-Manifest/-Snapshots | `/var/lib/vgt/gedefense/threat-feed-manifest.json`; `feed-snapshots/` | `config.go:115,124` |
| Emergency Stop | `/var/lib/vgt/gedefense/EMERGENCY_STOP` | `config.go:101` |
| Quarantäne-Objekte | `/var/lib/vgt/gedefense/quarantine/objects` (Core-Argument `--quarantine-dir`) | `packaging/systemd/gedefense-core.service` |
| Parser-Ein-/Ausgaben | `/var/lib/vgt/gedefense/parser-inputs`, `parser-imports`, `parser-exports` | `config.go:92-93`; `gedefense-cell-helper.service` |

Events existieren nur im In-Memory-Ring/SSE (`state_persist.go:302-321`); Einstellungen/History, Evidence, FIM, Cases
und Incidents sind die dauerhaften Stores. Es gibt **keine SQL-Datenbank** im Go-Code (§11).

### 7.10 Capture-Helper → TLS-Sensor / WorkerGuard

```text
gedefense-capture-helper (User gedefense-capture, CAP_NET_RAW+CAP_NET_ADMIN, AF_PACKET/CN_PROC)
  → Unix-Socket /run/vgt-gedefense-capture/capture.sock
      ├─ tls_sensor.go:138 openPacketSource → TLSSensorEngine (TLS-ClientHello/SNI-Flows, l7_tls-Parser)
      └─ worker_guard_sources.go:194 runProcExitSource → WorkerGuard (Prozess-Exit-Events, CN_PROC)
Control ist Client; der Capture-Helper hat InaccessiblePaths auf /etc/vgt/gedefense, /var/lib/vgt/gedefense und
/run/vgt-gedefense und IPAddressDeny=any (packaging/systemd/gedefense-capture-helper.service).
```

---

<a id="s8"></a>
## 8. Shared / Core Dependencies

**Go-Control (CORE/SHARED):**
- `control/state.go` (`State`, `AddBlock*`, `RecordEvidence`) und `control/state_metrics.go` (`Snapshot`) – von fast jedem Modul verwendet.
- `control/runtime_settings.go` + `*_store.go` (`SettingsStore.Get/Update/UpdateIfRevision/Rollback`) – von allen Settings-Nutzern.
- `control/coreipc.go` (`CoreClient` + Auth/Transport) und `coreipc_*.go`-Parser – von allen privilegierten Modulen.
- `control/server.go` (`NewAPIServer`/Router/Handler-Registrierung), `server_handlers_middleware.go` (`s.auth`),
  `rbac*.go` – von allen Routen.
- `control/evidence_ledger.go` (`RecordEvidence`/Append/Verify) – von Engines/Handlern; `control/release_gate.go`
  (`ReleaseController.Transition/Evaluate`) – von Policy-/Antwortpfaden.
- `control/policy.go` (`PolicyStore`), `control/config*.go` (`Config`), `control/main_wire.go` (Konstruktion/Wiring).
- `control/test_mode.go` (`testModeSuppressesIPBan`, `recordTestModeAudit`, `TestModeStatusView`) – von Kinetic/XDR/Server.
- `control/pqc_*.go`/`control/pqc/**` – von Settings, Evidence, Policy, Forensik, Feeds, Updater, Release.

**Gateway:** `gateway/routes_proxy.go` (Proxy/Session), `gateway/sessions.go`, `gateway/rbac.go`, `gateway/stepup.go`,
`gateway/auth_kdf.go` – von `gateway/main.go` und allen Gateway-Handlern.

**Frontend (CORE/SHARED):** `control/web/api.js` (alle Views), `js/state.js` (SSE/Snapshot), `js/navigation.js`
(View-Lifecycle/Modals), `render.js` (DOM-Helfer), `i18n.js` + `i18n/*.js`, `css/tokens.css`/`layout.css`/`components.css`/
`modals.css`/`tables.css`, `v61/base.css`.

**Rust-Shared:** `rust/gedefense-common/src/*` (Wire-Typen/ABI) von eBPF und Core (nicht vom Cell-Helper); `rust/gedefense-core/src/ipc/*`
(Dispatch/MAC) von allen Core-Modulen; `rust/gedefense-core/src/btf_offsets/*` (BTF-Parser/Offsets) von `titan_exec`,
`exec_inode`, `persistence`, `cross_view`; `rust/gedefense-core/src/self_defense/*`/`link_handoff/*` von allen
Map-abhängigen Modulen; `control/pqc/**` von Go.

**Abhängigkeitsrichtung (grob):** `web` → HTTP-API → Engines/State → CoreClient → Rust-Core → eBPF/kernel; `gateway` → HTTP-API;
`scripts/packaging` → binaries; `docs/benchmarks` keine Laufzeitabhängigkeit.

---

<a id="s9"></a>
## 9. Architektur-Relationen (Mermaid)

### 9.1 Gesamtsystem
```mermaid
graph TD
    Browser["Browser / Dashboard JS"] -->|HTTPS :9843| GW["gedefense-access (Go)"]
    GW -->|loopback HTTP :9844, Bearer| CP["gedefense-control (Go, package main)"]
    CP -->|VGT4 HMAC-IPC /run/vgt-gedefense/core.sock| CORE["gedefense-core (Rust, root)"]
    CORE -->|load/attach| EBPF["gedefense-ebpf (XDP/TC/LSM/TP/Kprobe)"]
    CP -->|L7 Unix edge/inspect| L7["L7-Engine / Edge-Proxy"]
    CP -->|IPC| CH["capture-helper (AF_PACKET/CN_PROC)"]
    CP -->|IPC| CELL["gedefense-cell-helper (Parser Cells)"]
    CP -->|files| STORE["Settings / Evidence / Policy / State"]
    UPD["gedefense-updater (root)"] -->|A/B bundle verify/swap| SLOTS["/opt/vgt/gedefense/releases"]
    CP -->|staging request| UPD
    GW -->|upload proxy| CP
    CP -->|Core/HTTP APIs| XDR["XDR / Kinetic / Titan / StyX / FIM / Hardening"]
```

### 9.2 Dashboard/API-Schichten
```mermaid
graph LR
    IDX["index.html (view sections)"] --> NAV["js/navigation.js activateView"]
    NAV --> LOAD["View-Loader JS"]
    LOAD --> API["api.js api()"]
    API --> MID["s.auth + RBAC + replay + evidence-intent"]
    MID --> H["server_handlers_*.go"]
    H --> S["State / Stores / Engines"]
    S --> CORE["CoreClient"]
    API -->|SSE| STATE["js/state.js snapshot"]
    STATE --> REN["render.js / DOM update"]
```

### 9.3 Modulabhängigkeiten (V7.0.0 Schichten-DAG — 39 Pakete, 140 Kanten, 0 Verletzungen)
```mermaid
graph TD
    subgraph L1["Layer 1 (stdlib / zero cyclic deps)"]
        CON["internal/contracts"]
        CFG["internal/config"]
        SEC["internal/secguard"]
        RK["internal/releasekey"]
        PQC["pqc / pqc/slhdsa"]
    end
    subgraph L2a["Layer 2a"]
        UPD["internal/updater"]
        IPC["internal/coreipc"]
        TM["internal/testmode"]
        EV["internal/evidence"]
    end
    subgraph L2b["Layer 2b"]
        SET["internal/settings"]
        POL["internal/policy"]
    end
    subgraph L2c["Layer 2c"]
        ST["internal/state"]
    end
    subgraph L3["Layer 3 (21/21 Domänen, 0 Peer-Importe)"]
        DOM["integrity · kinetic · styx · titan/{integrity,exec} · l7 · xdr/{sensors,core} · feeds · deception · witness · gaiacells · parsercells · lockdown · compliance · capture · edgeproxy · flowguard · lpeguard · webposture · workerguard"]
    end
    subgraph L4["Layer 4"]
        API["internal/httpapi (14 Module)"]
        ROOT["control (Composition Root + 35 Compat-Fassaden)"]
    end
    L1 --> L2a --> L2b --> L2c --> L3 --> API --> ROOT
```

### 9.4 Backend/API/Datenbank-/Speicher-Datenfluss
```mermaid
flowchart LR
    Q["API Request / Handler"] --> V{"s.auth / RBAC / Replay"}
    V -->|OK| S["Service/Engine"]
    S --> DC["State (in-memory)"]
    S --> SP["Persistenz (State/Settings/Policy/Evidence)"]
    SP --> E["EvidenceLedger (Hash-Kette + Signatur)"]
    S --> IPC["CoreClient VGT4"]
    IPC --> RC["Rust-Core"]
    RC --> BPF["eBPF-Maps / Kernel"]
    BPF --> EV["Events/Ringbuf"]
    EV --> RC --> IPC --> DC
    SP --> R["JSON/SSE Response"]
    R --> Q
```

### 9.5 Krone der Test-Mode-Verzweigung
```mermaid
flowchart TD
    D["Kinetic/XDR Ban-Kandidat"] --> G["Gates 0–4 inkl. 2.5: Emergency Stop, Allowlist, Macro-/16-Latch, AutoContain, Subnet-Evidence, Live-Truth"]
    G -->|bestanden| G5["Gate 5 Token-Bucket"]
    G5 --> G6["Gate 6 Backoff-TTL"]
    G6 --> T{"testModeSuppressesIPBan(settings,target,source,now)"}
    T -->|true| S["KEIN AddBlock/KEIN coreAddContainment; Incident + Evidence + Counter"]
    T -->|false| N["normaler Ban + Incident + Evidence + Core-Sync"]
    S --> ERR["ErrSuppressedByTestMode (erwartete Unterdrückung)"]
```

---

<a id="s10"></a>
## 10. Technische Datei- & Symbol-Referenz

| Datei (relativ root) | Kerntypen/Funktionen | Rolle und Konsumenten |
|---|---|---|
| `control/main.go` | `main`, `detectInterface`, `persistPolicy`, `const version="6.4.5"` | Entry; CLI-Flags; installiert Capture-Helper-Modus; von systemd gestartet |
| `control/main_wire.go` | `wireControlPlane` (konstruiert u. a. `NewAPIServer`, `NewSettingsStore`, `NewKineticResponseEngine`, …) | konstruiert alle Engines aus Config/State/CoreClient |
| `control/main_runtime.go` | Laufzeit-Loops, Start/Stop | startet Hintergrund-Scheduler |
| `control/config.go`, `config_parser*.go`, `config_validate.go` | `Config`, `defaultConfig`, TOML-Parser/Validate | von `main`/allen Konstruktoren verwendet |
| `control/server.go` | `NewAPIServer`, `routes()`/`mux.HandleFunc` | 164 Routen; von `main_wire` erzeugt |
| `control/server_handlers_middleware.go` | `s.auth` (RBAC: `enforceManagementRole`, `enforceCriticalAction` in `control/rbac.go`) | Auth/RBAC/Replay/Evidence-Gate für alle Routen |
| `control/state.go` | `State`, `NewState`, `SetSettings`, `SetModes`, Block-/Event-Operations | zentraler Zustand; von allen Engines |
| `control/state_metrics.go` | `Snapshot`, `deriveProtectionStatus`, Telemetrie-/Protection-Projektion | Snapshot für `/api/v1/status`, SSE, Gaps/Summary |
| `control/state_metrics.go` | `deriveProtectionStatus`, `UpdateKineticTelemetry`, `Snapshot` | Protection-Gaps/Summary inkl. Test-Mode |
| `control/runtime_settings.go` + `runtime_settings_store.go` | `SettingsStore`, `Update`, `UpdateIfRevision`, `Rollback`, `mac/macHistory` | MAC-authentifizierte Settings/History |
| `control/runtime_settings_apply.go` | `validateRuntimeSettings`, `defaultRuntimeSettings`, `validateTestModeSettings` (via `test_mode.go`) | Validierung/Normalisierung vor Persist |
| `control/runtime_settings_types.go` | `RuntimeSettings`, `TestModeSettings`, `L7FabricSettings`, `StyxFabricSettings`, … | Wire-/Persistenzmodell; Pointer mit `omitempty` für neue Namespaces |
| `control/kinetic_response.go` | `ExecuteDecision`, `CommitApplied`, `RecordApplyRollback` | Gates+Test-Mode+Core-Sync; von `kinetic_runtime.go` gerufen |
| `control/kinetic_runtime.go` | Decision-Pipeline, `expectedSuppression` (inkl. ErrSuppressedByTestMode), Batch-Commit | Batch-Evidence/-Telemetry |
| `control/xdr_correlator.go` | `evaluate`, `respond`, `quarantineRemote` | XDR-Kern; Test-Mode im Quarantäne-Pfad |
| `control/xdr_types.go` | `XDRIncident`, `XDRStatus` | Incident-Modell mit `Action`, `Outcome`, `AttackStory` |
| `control/l7_engine.go` | `NewL7Engine`, `Inspect`, `InspectRaw`, Detektorpipeline | native L7-WAF; von `edge_proxy`/`l7_server` |
| `control/l7_server.go` | `inspect`, `inspectTLSClientHello`, `health` | Unix-IPC `/v1/inspect` etc. |
| `control/l7_edge.go` | `handle` (Reverse-Proxy) | Edge-Socket |
| `control/evidence_ledger.go` | `EvidenceRecord`, `EvidenceLedger.Append/Verify`, `RecordEvidence` | signierte Evidenz |
| `control/evidence_ledger_crypto.go` | `evidenceCanonical`, `evidenceHash`, `validateEvidenceText` | Hash-/Signatur-Kanonik inkl. Test-Mode-Felder |
| `control/release_gate.go` | `ReleaseController.Transition`, `Evaluate` | Observe/Canary/Enforce-Gates, Auto-Degrade |
| `control/release_soak.go` | `Readiness` | Soak-/Readiness-Berechnung |
| `control/test_mode.go` | `testModeSuppressesIPBan`, `validateTestModeSettings`, `State.testModeStatus`, `auditTestModeTransition`, `KineticResponseEngine.recordTestModeSuppression` | Test-Mode-Kern (Arbeitsstand) |
| `control/server_test_mode.go` | `testModeStatus`, `testModeEnable`, `testModeDisable`, `statusWithTestMode` | GET/POST/DELETE `/api/v1/test-mode`, `/api/v1/status`-Wrapper |
| `control/pqc_*.go`, `control/pqc/**` | ML-DSA-87-/SLH-DSA-/KMAC-Typen, Hybridsignaturen | Krypto-Basis aller Trust-Pfade |
| `control/feeds*.go`, `tuf_*.go` | `FeedManager`, TUF-Gate/Guard/Manifest | Feed-Sync/Status |
| `control/styx_*.go` | `StyxEngine`, Policy-Plan/Syncer, Beacon/PCR | StyX-Fabric |
| `control/titan*.go` | Titan-Engine, Titan-Exec-Plan/Syncer/Events | Integrity + Exec-Gate |
| `control/parser_cells*.go` | Manager/Supervision/Client/API | Parser Cells |
| `control/witness*.go` | Witness-Engine/Checkpoint/Outbox | Out-of-Band-Witness |
| `control/lockdown*.go` | Lockdown-Engine/API/Phasen | Emergency Lockdown |
| `control/compliance_*.go` | Kataloge, `Evaluator`, Report | Compliance-Mapping |
| `control/update_*.go`, `control/internal/updater/*`, `control/cmd/gedefense-updater/*` | Update-Window/Staging, Bundle/Slot/Apply | A/B-Updater |
| `control/capture_helper*.go` | Capture-Helper-Subcommand | AF_PACKET/CN_PROC |
| `control/web/api.js` | `api()`, `getStatus`, 99 API-Wrapper, `streamSnapshots` | Zentrale Frontend-Kommunikation; von allen Views genutzt |
| `control/web/js/navigation.js` | `viewMeta`, `activateView`, Loader-Dispatch | 32 Views inkl. Setup-Wizard |
| `control/web/app.js` | Modul-Init, Auth-Dialog, globale Handler/Formulare, Overview-Start | Entry; bindet alle View-Module und Mutationen |
| `control/web/js/state.js` | `connectStream`, `refresh`, `snapshot`, `updateSnapshot` | SSE-Zustand und Snapshot-Renderer (network/policy/release/system/globale Tabellen) |
| `control/web/fabric-settings.js` | `FABRIC_MODULES`, `initFabricSettingsTabs` | Fabric-Tabs in 22 Views; lazy `/api/v1/settings/{module}` |
| `control/web/v61/v6.js` | gemeinsame V6-Dialog-/Mutationshelfer | von `v61/*.js` und `updates-view.js` importiert |
| `gateway/main.go` | `routes()`, `newProxy()`, Serverstart | Gateway-Routen |
| `gateway/routes_proxy.go` | `login`, `logout`, `protectedProxy`, `loginPage` | Auth/Proxy/Login-Seite |
| `gateway/sessions.go`, `rbac.go`, `stepup.go` | `sessionStatus`, Session-/Rollen-/Step-Up-Mechanik | Gateway-Sicherheit |
| `rust/gedefense-ebpf/src/main.rs` + Module | `#[xdp]`, `#[lsm]`, `#[tracepoint]`, `#[kprobe]`, Maps | Kernel-Datenpfad |
| `rust/gedefense-core/src/main.rs` | Daemon-Entry, Modul-Wiring, CLI-Guard | privilegierter Core |
| `rust/gedefense-core/src/ipc/server.rs` | IPC-Server/Auth/Dispatch | VGT4-Kanal |
| `rust/gedefense-core/src/ebpf_loader.rs` | Laden/Attach/Pinnen der eBPF-Objekte | Kernel-Bindung |
| `rust/gedefense-common/src/lib.rs` + Module | Wire-Structs/ABI | Shared Rust |
| `rust/gedefense-cell-helper/src/main.rs` | Cell-Helfer-Entry | Parser-Sandbox |
| `scripts/oneclick-installer-header.sh` | Installer-Flow, Interface-Erkennung | Installation |
| `scripts/release-tool.py`, `scripts/vgt_release_security.py`, `scripts/validate-*.sh` | Release-/Security-Gates | CI/Release |

*Hinweis:* Funktionsnamen oben sind belegte Symbole aus dem Quellcode; wo nur eine Datei-/Modulrolle genannt ist, wurde
bewusst kein nicht verifizierter Funktionsname erfunden. Weitere Symbole stehen in den Modul-Abschnitten §3.

---

<a id="s11"></a>
## 11. Architektur-Auffälligkeiten & offene Punkte (Stand V7.0.0)

**Aktueller Zustand (nach Wellen 0–5B & 6–7):**
1. **Versionsschnitt `7.0.0` (Quellstand):** Alle 10 kanonischen Build-/Versionsdateien (`VERSION`, `control/main.go`, `gedefense-updater`, `gateway/main.go`, `rust/Cargo.toml`/`Cargo.lock`, `PKGBUILD`, `contract.json`, `oneclick-*.sh`) stehen einheitlich auf **`7.0.0`**. Historische Dokumente (`docs/INSTALLATION.md`, `docs/CONFIGURATION.md`, `docs/SECURITY-MODEL.md`) und das Legacy-Theme-Label `Classic 6.4.5` in `control/web/` behalten ihre historischen Namen. Signierte `7.0.0`-Release-Artefakte und ein Live-VM-Rollout stehen noch aus (`NOT_TESTED`).
2. **Modularisierte Control-Plane statt Riesen-`package main`:** Aus den ehemals 385–457 flachen Root-Dateien sind **39 compiler-geprüfte Pakete** geworden (**`460` Prod + `193` Test in `control/internal/`**, `195` echte Prod + `35` Compat-Fassaden im Root; größte SCC **`192 → 94`**, −51,0 %). `TestArchitectureBoundaries` erzwingt die Schichten ohne Allowlist (0 Verletzungen).
3. **Bewusst vertagte Reste (`cmd/gedefense-control` & 35 Compat-Fassaden):** `Makefile`, `scripts/checksec-gate.sh` und `scripts/oneclick-source-bootstrap-header.sh` bauen weiter `./control`, weil `server.go` (Mux), `server_handlers_middleware.go` (Audit-Literale), `server_handlers_web.go` (`//go:embed web`), `server_handlers_lifecycle.go`, `server_settings.go`, `server_temporary_allowlist.go`, `clientSnapshot`/`stream` und `xdr_*.go` als Kompositionswurzel in `package main` verbleiben. **21/35** Compat-Fassaden sind durch gepinnte `*_compat_test.go` abgesichert; **14/35** sind reine Zero-Logic-Adapter/Aliases (ADR 0011).
4. **Vorbestehendes `gofmt`:** `control/server_handlers_web.go` hat eine vorbestehende Formatierungsabweichung (in Welle 5B bewusst nicht angefasst).
5. **Keine klassische SQL-Datenbank:** Persistenz erfolgt dateibasiert (JSON/JSONL, AEAD-Envelopes, Ledger v2, FIM, Incidents, Settings, Policy) unter `/var/lib/vgt/gedefense` und `/etc/vgt/gedefense`; „Datenbankzugriffe“ bezeichnen Store-/Datei-/Core-Map-Zugriffe.
6. **Belegte Fixes aus Welle 0 & Welle 7 (nicht mehr offen):** `previewFabricImport` (`control/web/api.js`) ist seit W0.4 behoben; GF-004 (`self_ip_guard.go`, `wpcron_selfcall.go`, `selfheal_startup.go`), GF-006 (CI-Supply-Chain), GF-007 (`airlock_html_event.go`), GF-009 (PIE + Full RELRO + stripped + `checksec-gate.sh`) und FIM L-004 sind umgesetzt und verifiziert.
7. **24 Routen ohne sichtbaren Frontend-Aufrufer + 9 ungenutzte `api.js`-Wrapper** (`ROUTE-INVENTORY-WAVE0.md`, §6.4): teilweise Operator-/Gateway-/Updater-Endpunkte, `test-mode` bewusst API-only; `witness/challenge` bleibt als `UNGEKLÄRT` dokumentiert.
8. **Zwei Test-Mode-JSON-Sichten:** `TestModeSettings` in `RuntimeSettings` (Detail) und Top-Level `test_mode` in `/api/v1/status` (View).
9. **HTTP-Vertrauensheader des Gateways:** Control prüft weiterhin die signierten Claim-Header (`X-VGT-Gateway`, `X-VGT-Role`, `X-VGT-Step-Up`, `X-VGT-Claim-Ts`, `X-VGT-Claim-MAC`, `X-Gedefense-Gateway-Session`).
10. **Plattform-/Build-Gates:** Linux-only Build-Tags (`*_linux.go`/`*_other.go`); zuverlässige Tests laufen in WSL2/Linux ext4 mit Go `1.27.5` (`GOTOOLCHAIN=local`). `TestDesktopSocketRejectsHostileRequests` zeigte einmalig einen Last-Flake unter `-race` (`-race -count=10` PASS).

---

<a id="s12"></a>
## 12. Doc-/Runbook-Landkarte

| Thema | Datei(en) |
|---|---|
| Architekturüberblick/spezielle Punkte | `ARCHITECTURE.md` (diese Karte), `docs/ARCHITECTURE.md` (Kurzfassung), `README.de.md` |
| Installation/Betrieb | `docs/operations/ONECLICK-INSTALL.md`, `docs/INSTALLATION.md`, `docs/operations/OPERATIONS.md`, `docs/operations/BUILD-RUNBOOK.md`, `docs/audits/VALIDATION.md`, `AGENTS.md` |
| Sicherheit/Threat Model/Krypto | `SECURITY.md`, `docs/security/THREAT-MODEL.md`, `docs/security/CRYPTOGRAPHY.md`, `docs/SECURITY-MODEL.md`, `docs/PQC-MIGRATION*.md`, `docs/security/RELEASE-KEYS.md` |
| Anti-Spyware/Points 1–5 | `docs/ANTISPYWARE.md`, `docs/ANTISPYWARE-MODULE-CAPABILITIES.md`, `docs/POINT1-TITAN-EXEC-GATE.md`, `POINT1-PHASE1-REPORT.md`, `POINT2-PARSER-CELLS.md`, `POINT2-PHASE1-REPORT.md`, `POINT3-EGRESS-BEACON.md`, `POINT3-PHASE1-REPORT.md`, `POINT4-WITNESS.md`, `POINT4-PHASE1-REPORT.md`, `POINT5-LOCKDOWN.md`, `POINT5-PHASE1-REPORT.md`, `BLUEPRINT-5-POINTS-REPORT.md` |
| L7/CMS/Edge | `docs/L7-INLINE-PRODUCER.md`, `docs/API-REFERENCE.md`, `docs/CONFIGURATION.md` |
| Updater/Release | `docs/UPDATER.md`, `UPDATER-WINDOW.md`, `UPDATER-UI.md`, `UPDATER-UPLOAD.md`, `CHANGELOG.md`, `docs/operations/RELEASE-NOTES.md`, `docs/security/SECURITY-RELEASE-CHECKLIST.md`, `docs/audits/PRODUCTION-BETA-GATE.md` |
| Audits/Verifikation | `docs/V6.4.0-AUDIT-REMEDIATION.md`, `V6.4.0-SECURITY-REVIEW.md`, `V6.4.0-PINNING-HEALING-REVIEW.md`, `V6.4.1-AUDIT-REMEDIATION.md`, `V6.4.1-RELEASE.md`, `V6.3.0-*.md`, ältere V6.1/V6.2-Dokumente |
| Integrations-/Betriebsdetails | `docs/LINK-PIN-HANDOFF.md`, `docs/feed-signing.md`, `docs/metrics.md`, `docs/PERFORMANCE.md`, `docs/TROUBLESHOOTING.md`, `docs/DEVELOPER-GUIDE.md`, `docs/API-REFERENCE.md`, `docs/architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md` |
| Tests/CI | `.github/workflows/ci.yml`, `.github/workflows/linux-host-qualification.yml`, `Makefile`, `scripts/tests/*`, `control/**/*_test.go`, `rust/**/*_tests.rs` |
| Benchmarks | `benchmarks/vgt-hardred-6.2.1/`, `benchmarks/vgt-hardred-6.4.3/` (nur diese beiden Verzeichnisse vorhanden), `testdata/kinetic/corpus.json` |
| Verwandte Produkte | GeDefense WordPress (`gedefensewp`, eigenes Repo): ZEUS/CSP/WAF, HADES/Login-Cloaking, Admin-Hardening – Abgrenzung siehe `AGENTS.md` §5 |

> **Konsistenzregel für künftige Änderungen:** Bei neuen Dateien/Routen/Views zuerst diese Karte in der passenden
> Modulsektion ergänzen (Dateiliste + Abhängigkeit), danach `ARCHITECTURE.md`-Index und ggf. `ARCHITECTURE.md` in
> `docs/`/README-Verweise prüfen. Keine Architektur aus Dateinamen raten; ungeklärte Beziehungen als `UNGEKLÄRT` markieren.
