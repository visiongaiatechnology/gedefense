# `control/internal/deception` — Canary Deception Engine (Welle 3D)

**Layer:** L3 (Domain Engine), Welle 3D-1. **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** Go-Standardbibliothek plus L1/L2: `internal/state` (`Event`, `EventSink`, `XDRIncident`, `AttackStoryNode`, `RandomID`), `internal/policy` (`ResponseRecord`, `ResponseActionType`, `ActionFreezeExecution`, `ActionContainIP`), `internal/settings` (Canary-DTOs/Interfaces, `DeceptionFabricSettings`), `internal/coreipc` (`Client`, Canary-Wire-Typen, `ValidCanaryTargetPath`), `internal/secguard` (Pfad-Jail, atomares Schreiben). Kein Root (`package main`), kein L3-Peer, kein `internal/contracts`, kein externes Modul.

## Zweck

`control/deception.go` (714 Z.) und `control/canary_sensor.go` (369 Z.) sind 1:1 hierher gehoben: Canary-Registry, deterministisches Decoy-Material (HMAC-SHA-256, Domänen `VGT-CANARY-CONTENT-V2|`/`VGT-CANARY-TOKEN-V2|`), Policy-Reconciliation, symlink-sicherer lokaler Deploy-Fallback, Access-Handling (Attack-Story-Node, Incident, reversible Response), Kernel-Sensor (Poll/Dedupe/Status/Fehler-Events), Core-Transport und Wiring. Policy-Reihenfolge, Anti-Poisoning, Nil-/Lock-Semantik, JSON-Tags und Fehlertexte sind unverändert.

| Datei | Inhalt |
| --- | --- |
| `types.go` | Paketdoku, `Exception`/`ValidationException`/`SecurityException` + Konstruktoren, `AccessEvent` (JSON-Tags), `deceptionPolicy`, MAC-Domänen, lokale `EdgeCanaryTriggered`-Konstante |
| `ports.go` | Konsumentenseitige Ports: `ResponsePort`, `CorrelatorPort`, `Correlation`, `IncidentSink` |
| `engine.go` | `Engine`, `NewEngine`, `policySnapshot`, Deployer/Remover-Hooks, `ListCanaries`, `UnregisterCanary`, `SignCanaryPayload`, `RegisterCanary`, `IsCanaryPath` |
| `material.go` | `canaryMaterial`, `CanaryContent` (historisch `canaryContent`) |
| `policy.go` | `ApplyPolicy`: Reconcile/Re-Enroll/Entfernen, Mode-Prüfung, Outside-Root-Skip, Policy-Snapshot |
| `deploy.go` | `JailedPath`, `DeployCanaryFile`, `deployCanaryBeneath`, Methode `(*Engine).DeployCanaryFile` |
| `access.go` | `isSystemOrScannerAccessor`, `HandleCanaryAccess` (Severity/Score/Reason, Correlator mit Fallback, Incident, Sink vor Response, Freeze/IP) |
| `sensor.go` | `CanaryEventSource`, `Sensor`, `NewSensor`, `Start`/`run`/`Poll`, `SetClock`, `LastStatus`, `dispatch`, `duplicate`, `refreshStatus`, `noteError`, `/proc`-Identität |
| `transport.go` | `CanaryRootPath`, Sentinels, `CoreCanaryDeployer`, `CoreCanaryRemover`, `pathUnderCanaryRoot`, `AttachCanaryBroker`, `StartCanarySensor` |

## Ports / Trust Boundary

- **`ResponsePort`** (1 Methode) erfüllt der Root-`*ResponseEngine`-Wrapper direkt (Self-IP-Guard + `selfIPAudit` bleiben dort); die eingebettete `policy.ResponseEngine` darf **nicht** übergeben werden. `nil` = kein Response-Aufruf.
- **`CorrelatorPort`** erfüllt der Root-Adapter `deceptionCorrelatorAdapter` in `control/xdr_dag.go` (über `*IncidentCorrelator`); `IncidentCorrelator`/`AttackStoryGraph` bleiben Root. Fehler/nil/leere Knoten → Fallback `[storyNode]` mit `storyNode.ComputeNodeDigest()`.
- **`IncidentSink`** ist der bestehende `func(state.XDRIncident) error`-Callback; die Root-Closure ruft `appendIncident` synchron **vor** jeder Response. Sink-Fehler werden ignoriert, der Sink sieht eine Value-Copy.
- **`state.EventSink`** (`internal/state/ports.go`) erfüllt `*State` direkt; nil-Interface = keine Events. Root mappt `e.state == nil` auf nil (kein typisiertes Nil).
- **Kein EvidencePort, kein Status-Port, kein Settings-Port:** Evidence bleibt indirekt (EventSink/ResponseEngine/Root-Sink); Settings/secguard/coreipc sind L1/L2 und werden direkt genutzt.
- **Locks:** `Engine.mu` schützt nur Registry/Policy/Hooks, nie Sink/Response/Correlator; `Sensor.mu` schützt `seen`/`lastError`/`lastStatus`, nie `HandleCanaryAccess`, `AddEvent`, `log` oder `/proc`-Reads. Zwei getrennte `policySnapshot()`-Aufrufe (vor Incident, vor Response) sind beabsichtigt.
- **Edge-Konstante:** S2 lässt die Graph-Edge-Konstanten Root; `EdgeCanaryTriggered` ist hier lokal gespiegelt und per `control/deception_compat_test.go` gegen den Root-Wert gelockt.

## Was im Root bleibt

`xdr.go` (Key-Derive, nil-Interface-Mapping, `Engine`-Konstruktion, `AttachCanaryBroker`, Wrapper), `xdr_lineage.go` (`StartCanarySensor` mit EventSink-Mapping), `xdr_dag.go` (Correlator-Adapter; `IncidentCorrelator`/`AttackStoryGraph`/Edge-Konstanten), `xdr_correlator.go`, `hardening_fabric.go` (Policy-Choke-Point), `server_handlers_xdr.go`/`server.go` (Route), `fabric_settings_projection.go`, `xdr_incidents.go` (`appendIncident`), `response_compat.go`, `state.go`/`state_persist.go`.
**Root-Fassade:** `control/deception_compat.go` (Wrapper `DeceptionEngine` für den `canaryContent`-Test-Seam, Typ-/Konst-/Sentinel-Aliasse, `DeployCanaryFile`-Delegation; **keine** SCC-Typen). **Test-only:** `control/deception_compat_test.go` (alte `NewDeceptionEngine`-Factory, `CanarySensor`-Fassade mit `now`/`lastStatus`/`poll`, Port-Assertions, Edge-/Alias-/JSON-Vertrag). Die Root-Tests `deception_test.go`, `hardening_fabric_test.go`, `path_jail_test.go`, `security_hardening_test.go`, `findings_regression_test.go`, `coreipc_compat_contract_test.go` bleiben byte-identisch.

## Tests

`engine_test.go` (Key/Kopie/Defaults/Register/Sign/List/Unregister/Nil-Receiver), `deploy_test.go` (Inhalte/Idempotenz/Symlink/Ancestor, `JailedPath`, `ApplyPolicy`-Reconcile/Re-Enroll/Outside-Root/Mode/localer Fallback), `access_test.go` (critical/high, Metadaten, Correlator-Erfolg/Fallback, Response freeze/IP/nil, observe/contain/contain_and_block, disabled/unregistered, Sink-Reihenfolge/Value-Copy), `sensor_test.go` (Poll/Dedupe/Drops/Watcher/Events, nil-Sink/-Source, Clock/`LastStatus`/Start-Cancel, `/proc`-Identität), `transport_test.go` (Pfadwurzel, nil/unavailable/outside-root, Attach, Start nil-Guards).
