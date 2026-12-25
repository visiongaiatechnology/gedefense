# `control/internal/gaiacells` — Gaia Cells & CellGuard (Welle 3D-3 / S4d)

**Layer:** L3 (Domain Engine). **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** Go-Standardbibliothek plus L1/L2: `internal/config` (`CellsConfig`, `CellAction*`), `internal/secguard` (`RejectSymlink`), `internal/coreipc` (`CoreMAC`, `RandomNonce`), `internal/policy` (`TransactionView`), `internal/state` (`GaiaCell`, `GaiaCellsStatus`, `Event`, `CellsSource`, `IncidentWindowSource`, `EventSink`). Kein Root (`package main`), kein L3-Peer, kein `internal/contracts`, kein externes Modul.

## Zweck

Die vier Root-Dateien `cells.go` (531 Z.), `cells_local.go`, `cells_transaction.go` und `cell_guard.go` sind 1:1 hierher gehoben; `cells.go` ist auf `adapter.go`/`wire.go`/`validate.go` geteilt (alle Prod-Dateien ≤500 Z.). Enthalten sind der authentifizierte VGTGC1-Adapter (Key-Load, Status-Cache 5 s, Per-Cell-Netzwerk-Lease, typisierte Aktionen), die lokale cgroup-v2-Registry (Freeze/Unfreeze, FIND-031-Inode-Identität), der Isolation-Transaction-Applier (`isolation.gaia-cell`), Validierung, Peer-Credential-Prüfung und der automatische/manuelle CellGuard. Protokoll, JSON-Tags, Fehlertexte, Event-Kinds, Lock-Reihenfolge und Parser-Burn-vor-Freeze sind unverändert.

| Datei | Inhalt |
| --- | --- |
| `ports.go` | Paketdoku; `TransactionPort` (`Preview`+`Apply`), `ParserCellsBurner` (`BurnForIncident`), `GuardPorts` (5 Ports) |
| `adapter.go` | VGTGC1-Konstanten, `Adapter`/`NewAdapter`, Key-Load, `Status`/`List`/`Action`, Netzwerk-Lease, Status-Clone, `boundedCellsReason`/`localSocketPresent`; lokale DTO-Aliase `GaiaCell`/`GaiaCellsStatus` |
| `wire.go` | `cellWireRequest`/`Response`, `commandLocked` (Framing, MAC, Nonce, strict JSON), `verifyGaiaCellsPeer` (`SO_PEERCRED`), `constantTimeBytesEqual` |
| `validate.go` | `validateGaiaCell`, exportiertes `ValidateCell`, `validCellProfile`, `validCellUUID` |
| `local.go` | `localCellRegistry`, `localCellIdentity`, `localCellCgroupID` (kernfs-Inode, FIND-031), bounded Reads, Freeze-Schreiben |
| `transaction.go` | `TransactionType`/`TransactionSchema`, `IsolationRequest`, `TransactionApplier`/`NewTransactionApplier`, Preview/Apply/Verify/Reverse, strict Decoder |
| `guard.go` | `ConfinementStatus`, `ConfineResult`, `Guard`, `NewGuard(cfg, ports)`, `Status`/`Run`/`scan`/`Confine`/`ConfineIncident`/`Close`, Parser-Burn-Dispatch, Cooldown |

## Ports / Trust Boundary

- **`GuardPorts`**: `Cells state.CellsSource` (Status+List), `Incidents state.IncidentWindowSource` (`*State.Incidents()`), `Transactions TransactionPort`, `ParserCells ParserCellsBurner`, `Events state.EventSink`. Jedes Feld ist einzeln nil-fähig; nil bedeutet „nicht verfügbar/no-op“ wie der historische `state == nil`-Zweig. Nie ein typisiertes Nil übergeben.
- **`TransactionPort`** erfüllt der Root-Wrapper `*TransactionEngine` (nicht das eingebettete `*policy.TransactionEngine`): dessen `Apply` ist der bestätigungsgeschützte Vertrag (`"APPLY "+preview.ID`). Der Guard ruft `Preview(TransactionType, "Isolate cell <uuid> (<action>)", boundReason(reason), IsolationRequest)` und danach `Apply(preview.ID, "APPLY "+preview.ID)`.
- **`ParserCellsBurner`** erfüllt `*ParserCellManager`; `BurnForIncident` läuft vor dem Legacy-`Confine`. `handled=true` (auch mit Fehler) verhindert Freeze/Revoke.
- **Locks:** `Status` hält `g.mu` und ruft danach `cells.Status(false)`; `Confine`/`scan` lesen Adapter, Incident-Fenster und Engine außerhalb `g.mu`; `g.mu` schützt nur `last`/`recent`/Zähler; Events werden nach Unlock über `EventSink.AddEvent` emittiert.
- **`state.Incidents()`** liefert das Incident-Fenster newest-first als Kopie (gemeinsamer Helper mit `Snapshot`), ohne den restlichen Snapshot zu bauen.

## Was im Root bleibt

`xdr_correlator.go` (Cell-LSM `desiredCellLSMPolicies`/`syncCellLSMPolicies` + `validateGaiaCell`-Wrapper), `lockdown.go`/`lockdown_phases.go` (CellConfiner-Adapter), `server.go`/`server_handlers_*` (Routen/Handler), `state.go` (`cells state.CellsSource`), `state_metrics.go` (`Incidents()`), `main_wire.go` (Guard-Bau **nach** `parserCells`), `main_runtime.go` (`CellConfiner: cellGuardConfiner{guard: cellGuard}`). **Root-Fassade:** `control/cells_compat.go` (Typ-/Konst-/Funktions-Aliasse + `cellGuardConfiner`; keine State-/XDRIncident-Referenz, 0 Root-Outbound-Kanten). **Test-only:** `control/cells_compat_test.go` (Port-/Alias-/JSON-/Ordering-Pins). Die Root-Tests `xdr_cell_lsm_test.go`, `state_ports_compat_test.go`, `config_compat_test.go`, `lockdown*`, `forensics_fabric*` bleiben unverändert.

## Tests

`adapter_test.go` (3 verschobene Tests aus `cells_test.go`: authentifizierter Lifecycle, reversible identitätsgebundene Transaktion, ungültige Identität/verfügbare Runtime; plus Guard-Confine durch echte `policy.TransactionEngine`), `local_test.go` (5 Tests aus `cells_local_test.go`: Registry-Fallback, Ehrlichkeit bei disabled/unsupported, List-Fallback, FIND-031-Identität/Timestamp, lokale Transaktion), `guard_test.go` (4 Tests aus `cell_guard_test.go`: Refusals, Cooldown, Aktionsnormalisierung, deaktivierter Scan), `guard_ports_test.go` (6 neue Tests: Parser-Burn vor Confine, Burn-Fehler ohne Legacy-Fallback, Confine-Port-Vertrag inkl. `"APPLY "+id`, ConfineIncident-Score 250, Nil-Ports, Refusal-Cooldown), `helpers_test.go` (Fakes + lokaler `newTestTransactionEngine` via `internal/secguard`/`internal/policy`, ohne Root-Import).
