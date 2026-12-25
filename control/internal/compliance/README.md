# `control/internal/compliance` — Compliance-Katalog und reine Faktenbewertung

**Layer:** L3 (Domain Engine), Welle 3A. **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** ausschließlich Go-Standardbibliothek (`fmt`, `strings`, `time`). Keine Modul-Importe, keine L3-Querimporte, keine externen Abhängigkeiten.

## Zweck

Das Paket enthält die statische, deterministische Compliance-Domäne aus dem Root:

- **Kataloge:** NIS2 Art. 21(2) / § 30 BSIG (`nis2_bsig`, 10 Controls), ISO/IEC 27001:2022 Annex A (`iso27001`, 17 Controls) und BSI IT-Grundschutz DACH-Kompaktmapping (`bsi_grundschutz`, 4 Controls) — zusammen 31 Controls. Jeder Control nennt Referenz, Anforderung und die Dashboard-Views mit der Live-Evidenz.
- **Typen:** `Level`/`ControlRef`/`Control`/`FrameworkResult`/`Totals`/`StatusResponse`, `Dossier`/`DossierEnvelope`/`IncidentNotice`/`ReportingDeadline`/`TimelineEntry`/`Obligation`, Host- und Projektionstypen, Schemas, Scope-Banner und Response-Bounds.
- **Reine Bewertung:** `EvaluateFramework(spec, facts)` bewertet ein Framework gegen einen vom Aufrufer gelieferten `Facts`-Wert; `TechnicalLevel` bildet die ehrliche Statuslogik ab; `BoundedText` säubert und begrenzt Begründungen; `FrameworkCatalog`, `NIS2BSIGFramework`, `ISO27001Framework`, `BSIGrundschutzFramework` liefern die statischen Definitionen.

## Grenzen und Vertrauensmodell

- **Keine Zertifizierung:** Die Ausgabe ist ein technisches Mapping, kein Zertifikat und kein Auditbericht. Der `ScopeBanner` hält fest, dass ISMS-Zertifizierung (ISO/IEC 27001:2022), organisatorische Pflichten nach § 30/§ 38 BSIG und physische/vertragliche Maßnahmen beim Betreiber liegen. `ORG_REQUIRED`-Einträge werden nie als technisch erfüllt gezählt.
- **Reine Katalog-/Faktenbewertung:** Das Paket liest keinen Host-Zustand, keine Dateien, kein Netzwerk und keine Uhrzeit. Es signiert nichts, schreibt keine Evidence und exportiert nichts. `EvaluateFramework` ist deterministisch und mutiert die übergebenen `Facts` nicht.
- **Fail-closed:** Unbekannte oder leere `Level`-Werte sowie ein fehlender Evaluator ergeben `unavailable`; Begründungen werden auf 400 Byte begrenzt und von Steuerzeichen/Zeilenumbrüchen befreit. Der technische Score zählt `verified=100`, `partial=50`, `degraded/unavailable=0` (Ganzzahldivision); `org_required` bleibt außen vor.
- **Root-Grenze:** Der Composition Root (`control/`) sammelt die Live-Fakten (`compliance_eval.go: collectComplianceFacts`), aggregiert die Statusantwort (`evaluateComplianceStatus`), signiert Dossier und Incident-Notice mit dem Evidence-/Audit-Schlüssel (`compliance_report.go`), schreibt Evidence und bedient die HTTP-Routen (`server_handlers_compliance.go`). Dieses Paket kennt weder `*APIServer` noch Evidence, Signatur, Incident- oder Case-Typen.
- **Stabile JSON-Verträge:** JSON-Tags und Feldreihenfolge der DTOs sind unverändert aus dem Root übernommen; die Root-Kompatibilitätsschicht (`control/compliance_compat.go`) delegiert an dieses Paket, statt Logik zu duplizieren. `Dossier`-Payloads bleiben signierbar und offline verifizierbar.

## Öffentliche API (Auszug)

| Symbol | Rolle |
| --- | --- |
| `FrameworkCatalog() []FrameworkSpec` | drei Kataloge in stabiler Reihenfolge: `nis2_bsig`, `iso27001`, `bsi_grundschutz` |
| `NIS2BSIGFramework()`, `ISO27001Framework()`, `BSIGrundschutzFramework()` | einzelne statische Kataloge |
| `EvaluateFramework(FrameworkSpec, Facts) FrameworkResult` | reine Bewertung, Zählung, Score, Begrenzung |
| `TechnicalLevel(condition, partial bool) Level` | Statusableitung (`verified`/`partial`/`degraded`) |
| `BoundedText(value string, max int) string` | Steuerzeichen entfernen, Whitespace normalisieren, Byte-Cap |
| `Level.Valid() bool` | Vokabular `verified`, `degraded`, `partial`, `org_required`, `unavailable` |
| `StatusSchema`, `DossierSchema`, `IncidentReportSchema`, `ScopeBanner`, `MaxExportBytes`, `MaxResponseBytes` | Wire-/Export-Konstanten |

## Root-Adapter und Tests

- Root-Adapter: `control/compliance_eval.go` (`collectComplianceFacts` bleibt Root; `evaluateComplianceStatus` ruft `compliance.FrameworkCatalog` + `compliance.EvaluateFramework`), `control/compliance_report.go` (Dossier/Incident-Notice/Signatur), `control/compliance_compat.go` (historische `package main`-Namen), `control/server_handlers_compliance.go` (HTTP, unverändert).
- Bestehende Root-Tests bleiben unverändert: `control/compliance_test.go`, `control/compliance_export_dedupe_audit_test.go`, `control/compliance_ui_contract_test.go`; der Kompatibilitäts-Seam wird zusätzlich durch `control/compliance_compat_test.go` geprüft (JSON-Identität, Katalog-/Wrapper-Delegation).
- Interne Tests: `catalog_test.go` (Kataloge, deterministische IDs, Metadaten, alle 31 Controls), `eval_test.go` (Status-/Gap-/Partial-/`ORG_REQUIRED`-Logik, Score, Fail-closed, Determinismus, `BoundedText`, `TechnicalLevel`), `types_test.go` (Level-Vokabular, Schemas/Banner/Bounds, JSON-Tag-Vertrag, Dossier-/Envelope-/Notice-Roundtrips).

```bash
cd control
go test -count=1 ./internal/compliance
go test -race -count=1 ./internal/compliance
go test -count=1 -run Compliance .
go vet ./...
```

## Import- und Sicherheitsregeln

- L3 darf nur L1/L2 importieren; dieses Paket importiert **nur Stdlib** (0 Modul-Edges).
- Keine Secrets, echten Host-IPs, Tokens oder personenbezogenen Daten in Katalogtexten, Tests oder Doku (nur RFC-5737-Platzhalter).
- Keine Rechtsberatung und keine automatische Meldung: Die Incident-Notice ist eine technische Vorlage; Absender, Meldeweg und inhaltliche Richtigkeit prüft und verantwortet der Betreiber.
