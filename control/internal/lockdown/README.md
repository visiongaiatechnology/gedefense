# `control/internal/lockdown` — Emergency Lockdown Engine (Welle 3D-5 / S4f)

**Layer:** L3 (Domain Engine). **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** Go-Standardbibliothek plus L1/L2: `internal/config` (`CellActionFreeze`), `internal/coreipc` (`Client`, Wire-DTOs, Parser, Token), `internal/evidence` (`Record`), `internal/policy` (`TransactionView`), `internal/secguard` (`StorageCipher`, Pfad-Jail/atomares Schreiben), `internal/settings` (Lockdown-DTOs, Settings-Store), `internal/state` (`Event`, `XDRIncident`, `AttackStoryNode`, `GaiaCell`, Ports). Kein Root, kein L3-Peer, kein externes Modul.

## Zweck

Der authentifizierte, fail-closed Lockdown-Latch (`/var/lib/vgt/gedefense/lockdown-engine.state`) mit
Persistenz, Trigger-Matrix, Guards (Dedupe/Cooldown/RequireSources), Duress- und Boot-Trust-Pfad,
Evidence-first-Phasenordnung (Core → Prozesse → Cells → ParserCells → Phase-2-Fakten), Clear mit
Epoch-Vergleich und reversiblen Cell-Freezes/Prozess-Resume. JSON, Status, Fehlertexte, Locks und
Phasenreihenfolge sind identisch zum Root-Original.

| Datei | Inhalt |
| --- | --- |
| `ports.go` | `StatePort` (`state.EventSink`+`EvidenceRecorder`+`EvidencePresence`), `EvidencePresence`, `TransactionReverser` (nur `Reverse`), `ParserCellsSource`, `CellConfiner`, `Ports` |
| `aliases.go` | Typ-/Konstanten-Aliase, `bootTrustStatus*`, Settings-/CoreIPC-/Secguard-Wrapper, exportierte `ErrLockdown*`/`TriggerCandidate`/`Fingerprint` |
| `lockdown.go` | `LockdownEngine`/`LockdownEngineConfig`, `NewLockdownEngine`, Latch-Dokument, Validierung, Fail-Closed, Persistenz |
| `lockdown_engine.go` | `Arm`, `Trigger`, `Clear`, Core-Flags, Zell-Reverse (`"REVERSE "+id`), Prozess-Resume |
| `lockdown_phases.go` | `runPhases`, Core-/Prozess-/Zell-/ParserCell-Phasen, Summary |
| `lockdown_status.go` | Statusprojektion, dynamische `EvidenceLedgerPresent`-Prüfung, Events/Evidence, Core-Projektion |
| `lockdown_triggers.go` | Incident-/Boot-Trust-/Duress-/Witness-Trigger, Guards, Fingerprint |
| `lockdown_maintenance.go` | `Run`-Ticker, Core-/Health-/Event-Poll, Auto-Arm |
| `*_test.go` | 9 verschobene Engine-Tests mit Fake-Core/StatePort; Root-Integration (2) bleibt in `control/lockdown_integration_test.go` |

## Ports / Vertrauensgrenze

- `StatePort` ist all-or-nothing wie das alte `state != nil`; `EvidencePresence` ist dynamisch
  (`(*State).EvidenceLedgerPresent()`, `state_persist.go`) und wird nie aus `RecordEvidence`-nil oder
  dem `EvidenceGate` abgeleitet. Nil-Felder erhalten die historischen unavailable/no-op-Zweige.
- `Cells` (`state.CellsSource`), `Transactions` (`*TransactionEngine`) und `ParserCells` (`*ParserCellManager`)
  werden in `main_runtime.go` vor `NewLockdownEngine` verdrahtet; `CellConfiner` bleibt Top-Level-Feld
  (`cellGuardConfiner`). Core, Storage und Settings sind direkte L1/L2-Typen.
- `lockdown_compat.go` ist eine pure Root-Fassade (0 Root-Outbound); `lockdown_api.go` bleibt Root.

## Tests / Audit

`go test -count=1 ./internal/lockdown` (9 Tests) plus Root-Integration/API/Compat; Audit-06 liest
`internal/lockdown/*.go` über den `read()`-Fallback, Audit-07 den Witness→Lockdown-Hook. Alle Prod-Dateien ≤500 Z.
