# GeDefense Linux — Dokumentationsportal

**Stand:** 2026-12-24 · Basis 6.4.5 · Branch `refactor/v7-modularization` (Welle 0–2C, Welle 6–7; Welle 8 nicht begonnen).
**Kanonische Wahrheit:** aktueller Quellcode + [`ARCHITECTURE.md`](../ARCHITECTURE.md) + Live-`/api/v1/status` schlagen ältere Dokumente. Version bleibt bis Welle 8 `6.4.5`.

## Standard-Einstiege (Root, 8 Dokumente)

| Dokument | Zweck |
| --- | --- |
| [`README.de.md`](../README.de.md) / [`README.md`](../README.md) / [`README.ru.md`](../README.ru.md) / [`README.zh.md`](../README.zh.md) | Produktüberblick, Status, Grenzen, Schnellstart in vier Sprachen |
| [`AGENTS.md`](../AGENTS.md) | Verbindliche Aktivierungs-/Betriebscheckliste, Test-Mode, Update-/Rollback-Regeln, Zero-Secret-Politik |
| [`ARCHITECTURE.md`](../ARCHITECTURE.md) | Kanonische, codebasierte Architektonik (Module, Vertrauensgrenzen, Datenflüsse, offene Punkte) |
| [`CHANGELOG.md`](../CHANGELOG.md) | Versionshistorie (6.4.5 / 6.4.4 …); 7.0.0 erst in Welle 8 |
| [`SECURITY.md`](../SECURITY.md) | Meldeweg, Bedrohungsmodell-Verweis, sichere Konfiguration |

Ergänzend im Root: [`TOOLCHAINS.lock`](../TOOLCHAINS.lock) — gepinnte Toolchains (Go 1.27.5, Rust 1.97.1/nightly-2026-07-16, Node 22.16.0); kein Markdown-Einstieg.

**Der Repository-Root enthält nur die 8 Standard-Einstiege** (`README*.md`, `AGENTS.md`, `ARCHITECTURE.md`, `CHANGELOG.md`, `SECURITY.md`). Alle weiteren Docs liegen unter `docs/` und sind über die Kategorien `docs/{architecture,operations,security,features,audits,compliance}/` erschlossen; hinzu kommen Themen-, Feature- und Historien-Dokus direkt im `docs/`-Wurzelbaum (u. a. `CONFIGURATION.md`, `DEVELOPER-GUIDE.md`, `V6.x-*`) sowie in `docs/kinetic/`. `docs/README.md` ist das Einstiegsportal.

## Ordnerstruktur

```text
docs/
├── README.md                 # dieses Portal
├── architecture/             # Architektur-Portal; ADRs unter architecture/ADRs/README.md
├── operations/               # Portal für Betrieb, Build, Migration, CI-Policy, Releases, Roadmap
├── security/                 # Portal für Threat Model, Kryptografie, Release-Checkliste, Release-Keys
├── features/                 # Portal für Point 1–5, Anti-Spyware, L7-Inline, Worker Guard, Konfiguration
├── audits/                   # Portal für Validierung, Beta-Gates, Beta-Testplan
├── compliance/               # Portal für Technisches Datenblatt, Dependencies, Third-Party-Lizenzen
├── kinetic/                  # Kinetic-Detaildokus
├── assets/                   # Diagramme und Bilder
└── *.md                      # Themen-, Feature- und Historien-Dokus im docs/-Wurzelbaum
```

| Kategorie | Portal | Inhalt |
| --- | --- | --- |
| Architektur & Entscheidungen | [`architecture/README.md`](architecture/README.md) | Route-Inventar, Rust-Modulmap, XDR-Design, AstraeaOS-Integration |
| Architektur-Entscheidungen (ADRs) | [`architecture/ADRs/README.md`](architecture/ADRs/README.md) | Index der ADRs 0001–0009 |
| Betrieb & Releases | [`operations/README.md`](operations/README.md) | Operations Runbook, OneClick-Installation, Build-Runbook, Migration, CI-Policy, Release-Notes, Roadmap |
| Sicherheit | [`security/README.md`](security/README.md) | Threat Model, Kryptografie, Security-Release-Checkliste, Release-Keys; [`SECURITY-MODEL.md`](SECURITY-MODEL.md) |
| Features | [`features/README.md`](features/README.md) | Point 1–5, Anti-Spyware, L7-Inline-Producer, Worker Guard, Konfiguration |
| Audits & Validierung | [`audits/README.md`](audits/README.md) | Validierung, Production-Beta-Gates, Beta-Testplan |
| Compliance | [`compliance/README.md`](compliance/README.md) | Technisches Datenblatt, Dependencies, Third-Party-Lizenzen |

## Architektur & Entscheidungen

- [`ARCHITECTURE.md`](../ARCHITECTURE.md) — kanonische Langfassung; `docs/ARCHITECTURE.md` verweist nur darauf.
- [`architecture/README.md`](architecture/README.md) — Kategorie-Portal mit allen Architektur- und ADR-Dokumenten.
- [`architecture/ROUTE-INVENTORY-WAVE0.md`](architecture/ROUTE-INVENTORY-WAVE0.md) — 33-Routen-Inventar und Klassifikation.
- [`architecture/RUST-WELLE6-MODULE-MAP.md`](architecture/RUST-WELLE6-MODULE-MAP.md) — Alt→Neu-Mapping der Rust-Submodule, ABI-/Verifier-Evidenz, Audit-Sync.
- [`architecture/XDR-DESIGN.md`](architecture/XDR-DESIGN.md) — Design des adaptiven XDR.
- [`architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md`](architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md) — Integrationsarchitektur GeDefense × AstraeaOS.
- [`architecture/ADRs/README.md`](architecture/ADRs/README.md) — Architektur-Entscheidungen (0001–0009).
- [`control/internal/README.md`](../control/internal/README.md) — Paket-/Vertrauensgrenzen-Landkarte der `internal/`-Pakete.

## Betrieb, Sicherheit und Features

| Bereich | Einstiege |
| --- | --- |
| Betrieb / Inbetriebnahme | [`INSTALLATION.md`](INSTALLATION.md), [`operations/OPERATIONS.md`](operations/OPERATIONS.md), [`operations/ONECLICK-INSTALL.md`](operations/ONECLICK-INSTALL.md), [`operations/BUILD-RUNBOOK.md`](operations/BUILD-RUNBOOK.md), [`operations/MIGRATION-NOTES.md`](operations/MIGRATION-NOTES.md), [`operations/CI-POLICY.md`](operations/CI-POLICY.md) |
| Sicherheit | [`SECURITY-MODEL.md`](SECURITY-MODEL.md), [`security/THREAT-MODEL.md`](security/THREAT-MODEL.md), [`security/CRYPTOGRAPHY.md`](security/CRYPTOGRAPHY.md), [`security/SECURITY-RELEASE-CHECKLIST.md`](security/SECURITY-RELEASE-CHECKLIST.md), [`security/RELEASE-KEYS.md`](security/RELEASE-KEYS.md) |
| Konfiguration / Spezifika | [`CONFIGURATION.md`](CONFIGURATION.md), [`DEVELOPER-GUIDE.md`](DEVELOPER-GUIDE.md), [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md), [`API-REFERENCE.md`](API-REFERENCE.md), [`WORKER-GUARD-SHARED-CGROUPS.md`](WORKER-GUARD-SHARED-CGROUPS.md), [`L7-INLINE-PRODUCER.md`](L7-INLINE-PRODUCER.md), [`ANTISPYWARE.md`](ANTISPYWARE.md) |
| Point-1…5-Features | [`POINT1-TITAN-EXEC-GATE.md`](POINT1-TITAN-EXEC-GATE.md), [`POINT2-PARSER-CELLS.md`](POINT2-PARSER-CELLS.md), [`POINT3-EGRESS-BEACON.md`](POINT3-EGRESS-BEACON.md), [`POINT4-WITNESS.md`](POINT4-WITNESS.md), [`POINT5-LOCKDOWN.md`](POINT5-LOCKDOWN.md) |
| Compliance / Nachweise | [`compliance/TECHNISCHES-DATENBLATT.md`](compliance/TECHNISCHES-DATENBLATT.md), [`audits/VALIDATION.md`](audits/VALIDATION.md), [`audits/PRODUCTION-BETA-GATE.md`](audits/PRODUCTION-BETA-GATE.md), [`architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md`](architecture/GEDEFENSE-ASTRAEAOS-INTEGRATION.md) |
| Release / Historie | [`operations/RELEASE-NOTES.md`](operations/RELEASE-NOTES.md), [`CHANGELOG.md`](../CHANGELOG.md), [`operations/ROADMAP.md`](operations/ROADMAP.md) |

## Verifikation / Gates

Jede Welle: `go vet ./...`, `go test -race ./...`, `TestAPIContractGolden` (164 Routen), `TestArchitectureBoundaries`, `scripts/security-audit.sh`; ab Welle 6 zusätzlich Rust-`clippy`/`test`/eBPF-Build, ab Welle 7 `checksec`. Doku-Gate: `python3 scripts/check-doc-links.py` (Makefile: `make doc-links`, eingebunden in `make test` und CI) prüft relative Markdown-Links und die Root-Doku-Regel (genau die 8 Standard-Einstiege). Die Prüfberichte liegen außerhalb des öffentlichen Repos unter `Linux/7.0-verification/`.
