# Architektur & Entscheidungen

**Zweck:** Einstieg in die Architektur-Dokumente und Architektur-Entscheidungen. Dieser Index ersetzt nicht die kanonische Architektur-Langfassung.

| Dokument | Inhalt |
| --- | --- |
| [`ROUTE-INVENTORY-WAVE0.md`](ROUTE-INVENTORY-WAVE0.md) | Welle-0-Inventar der 33 ungeklärten Routen und `api.js`-Wrapper mit Primärklasse, Evidenz und Entfernen-Kandidaten. |
| [`RUST-WELLE6-MODULE-MAP.md`](RUST-WELLE6-MODULE-MAP.md) | Alt→Neu-Mapping der Rust-/eBPF- und cell-helper-Submodule, ABI-/Verifier-Evidenz und Audit-Sync. |
| [`XDR-DESIGN.md`](XDR-DESIGN.md) | Design des adaptiven XDR: Sensoren, Korrelation, Reaktion und Grenzen. |
| [`GEDEFENSE-ASTRAEAOS-INTEGRATION.md`](GEDEFENSE-ASTRAEAOS-INTEGRATION.md) | Integrationsarchitektur GeDefense × AstraeaOS: Repo-Topologie, Authority-Vertrag und Abgrenzung. |
| [`GUARDIAN-SPEC.md`](GUARDIAN-SPEC.md) | Protokoll- & Architekturspezifikation (`v1`) für GeDefense Guardian (Read-Only, PQC-Only mTLS, kein zentraler Server). |
| [`ADRs/README.md`](ADRs/README.md) | Index der neun Architektur-Entscheidungen 0001–0009 mit Einzeilern. |

**Kanonisch:** [`ARCHITECTURE.md`](../../ARCHITECTURE.md) (Root) ist die codebasierte Gesamtarchitektur; [`docs/ARCHITECTURE.md`](../ARCHITECTURE.md) verweist nur darauf.
**Paketgrenzen:** [`control/internal/README.md`](../../control/internal/README.md) — Landkarte der `internal/`-Pakete, Layer und Vertrauensgrenzen.
**Portal:** [`docs/README.md`](../README.md)
