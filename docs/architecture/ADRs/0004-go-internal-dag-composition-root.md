# ADR 0004 — Go-`internal/`-DAG, Layer-2-Subordnung und Composition Root

- **Status:** akzeptiert; Welle 0–2C umgesetzt, Welle 3–5 geplant
- **Kontext:** `control/` war ein flaches `package main` mit 385 Produktionsdateien und einer 247-Datei-SCC; logische Schichten waren nicht compiler-erzwungen. Ein mechanischer 6-Paket-Shuffle hätte zyklische Importe erzeugt.
- **Entscheidung:**
  - **Schichten:** L1 `contracts`, `config`, `secguard`, `releasekey`, `pqc`; L2a `coreipc`, `evidence`, `testmode`, `updater`; L2b `settings`, `policy`; L2c `state`; L3 Rand-/Kern-Engines; L4 `httpapi`/`cmd/gedefense-control`. L3 darf nur L1/L2 und keine L3-Peers importieren; L2-Sublayer sind streng geordnet (2a→2b→2c, jeweils nur niedrigere).
  - **Reihenfolge:** Welle 2 in **2A (testmode/coreipc/evidence) → 2B (settings/policy) → 2C (state-Projektionskern)**, Welle 2C block-expiry über `ExpiryDeps`-Callbacks. `State`/`Snapshot`-Hub bleibt vorerst Root (2C-Rest); ein Vollumzug braucht Engine-DTOs/Contracts.
  - **Übergang:** Root-Fassaden/Type-Aliases halten nicht migrierte `main`-Dateien grün; keine Duplizierung von Sicherheitslogik; Root-Hooks/Contracts invertieren Rückwärtskanten (z. B. `DomainValidators`, `RuntimeHooks`, `DocumentCrypto`, `ExpiryDeps`).
  - **Enforcement:** `control/arch_boundaries_test.go` + Self-Tests + realer Scan; 0 Allowlist, unbekannte Pakete fail-closed; Root-Exemption endet mit Welle 5.
  - **Validierung:** 164-Routen-API-Vertrag, Race-Suite, Arch-Guard, Security-Audit nach jeder Welle. Welle-3-Start erst nach Entscheidung zur `State`/`Snapshot`-Hub-Entkopplung.
- **Konsequenzen:** Compiler-erzwungene Grenzen, kleinere SCCs (2A+2B: 252→191), hohe Test-/Audit-Sicherheit; Preis sind Übergangsfassaden und ein bewusst dokumentierter Rest-Hub. Kein Big-Bang.
- **Belege:** `control/arch_boundaries*.go`, `control/internal/README.md`, Welle-2A/2B/2C-Berichte (extern), `control/internal/contracts/`.
