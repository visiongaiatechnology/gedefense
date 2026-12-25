# `control/internal/witness` — Out-of-Band-Witness-Engine (Welle 3D-2 / S4c)

**Layer:** L3 (Domain Engine). **Stand:** 2026-12-24, Branch `refactor/v7-modularization`.
**Importe:** Go-Standardbibliothek plus L1/L2: `internal/state` (`Event`, `XDRIncident`, `Witness*Status`, `EventSink`, `IncidentSink`, `EvidenceRecorder`, `CheckpointSource`, `SensorStateSource`, `RandomID`), `internal/evidence` (`Record`, `CheckpointView`), `internal/settings` (Witness-DTOs/Validator/Defaults), `internal/secguard` (`StorageCipher`, `AtomicWriteFile`). Kein Root (`package main`), kein L3-Peer, kein `internal/config` in Produktion.

## Zweck

Die acht Witness-Kerndateien aus `control/witness*.go` (ohne `witness_priority.go`; 3.647 Z. Basis) sind 1:1 hierher gehoben: Checkpoint-Wire-Vertrag, Ed25519-Signatur/Verify, gehärteter HTTPS-Client (Mode A), verschlüsselter Outbox/Ack-Baseline, Equivocation-Erkennung, Export/Import (Mode B) und FIND-007-Export-Cooldown. Locks und Reihenfolge sind unverändert: `opsMu→mu`; `StatusView` gibt `mu` vor Outbox/Transport frei; `recordEventOnce`/`flagEquivocation`/`recordAck` rufen State/I/O außerhalb `e.mu`; Outbox-I/O nur unter `o.mu`; `ExportDocument` hält keinen Lock über `CheckpointNow`; `WITNESS.EQUIVOCATION` schreibt direkt über `StatePort.AddIncident` und triggert nicht den Priority-Pfad.

| Datei | Inhalt |
| --- | --- |
| `ports.go` | `StatePort` (Composite aus `state.EventSink`/`IncidentSink`/`EvidenceRecorder`), `Transport`, `WitnessLockdownTrigger`, schmale `BootTrustReport`/`BootTrustEvidence`-Sicht |
| `aliases.go` | L1/L2-Typaliase, Settings-/Secguard-Wrapper, `atomicWriteFile`, `randomID`, exportierte Konstanten/Sentinels, `SBCFamilyEvidence`-Spiegel, `ExportDocument`/`ClientConfig`/`HTTPClient`-Aliase |
| `engine.go` | `WitnessEngineConfig`, `WitnessEngine`, `NewWitnessEngine`, `activateLocked`, `ApplyRuntimeSettings`, `Run`/`cycle`, `CheckpointNow`, `Challenge`, `bootPosture`, `sensorState`, `markOutboxFull` |
| `challenge.go` | `witnessChallengeCache`: single-use, TTL, bounded (`issue`/`claim`/`pending`/`prune`) |
| `status.go` | `StatusView`, `UnavailableStatus`, `BoundText`, `NodeID`, `setLastError`, `recordEvent`, `recordEventOnce` |
| `engine_cycle.go` | `PushNow`, `checkpointLocked`, `pushPendingLocked`, `pushEntry`, `notePushFailure`, `recordAck` |
| `equivocation.go` | `witnessHead`, `observeHead`, `witnessHeadAdvances`, `compareWitnessHeads`, `flagEquivocation`, Fingerprint |
| `ack.go` | Ack-Baseline-Dokument (AEAD, `witness-ack`): `witnessAckState`, `loadWitnessAckState`, `saveWitnessAckState` |
| `checkpoint.go` | Wire-Typ/Payload, `Encode/Decode/Sign/Verify/ValidateWitnessCheckpoint`, Kanonik/Digest, Validatoren, `NewWitnessCheckpointID` |
| `digest.go` | `witnessPostureItem`, `BootPostureDigest`, `PolicyDigest` |
| `client.go` | `ClientError`, `witnessClientConfig`, `witnessHTTPClient`, SPKI-Pin-RoundTripper, private Dateiloader, TLS/mTLS/SSRF-Dialer, `NewHTTPClient` |
| `client_http.go` | `endpointURL`, `doJSON` (Retry/Backoff/Bounds), `Challenge`, `Push`, `LastWitnessSeq`, `ChallengePending` |
| `export.go` | Export-Dokument/Compact (`vgtw1:`), `Build/Encode/Decode/VerifyWitnessExport`, Receipt-Vertrag (`WitnessReceipt`, Decode/Verify), `ReceiptCanonicalPayload`/`ReceiptDigest` |
| `import.go` | `checkpointSealsHead`, `ImportReceipt` (Pinned-Key, Bindung, Monotonie, Rollback-Alarm), `rejectImport` |
| `export_readonly.go` | `ExportDocument` mit 60-s-Cooldown (FIND-007), head-keyed Cache, `lastExport`-Bindung |
| `outbox.go` | AEAD-Outbox (`witness-outbox`): `newWitnessOutbox`, Enqueue/Ack/Attempt/Prune, fail-closed |

## Ports / Trust Boundary

- **`StatePort`** = `state.EventSink` + `state.IncidentSink` + `state.EvidenceRecorder`; erfüllt von `*State`; ein einziges `state != nil` (kein typisiertes Nil) erhält die ursprüngliche `flagEquivocation`-Verzweigung.
- **`state.CheckpointSource`** (`Checkpoint()` + `WitnessCheckpointSigner()`) erfüllt `*EvidenceLedger` über Promotion; **`state.SensorStateSource`** erfüllt `*State` (nil → `"disabled"`). **`Transport`** erfüllt `*witnessHTTPClient`/Test-Fakes; **`WitnessLockdownTrigger`** erfüllt `*LockdownEngine`.
- **`BootTrust`**: schmale lokale Sicht `{Status, Items[]{ID,State,Digest}}`; die Root-Closure `witnessBootTrustReport` in `main_runtime.go` mappt den breiten Report (Summary/Source/Evidence bleiben draußen); `TestWitnessBootPostureParity` belegt die Parität.
- **Kein Settings-/Evidence-Port:** `internal/settings`, `internal/evidence`, `internal/secguard` und die `state`-DTOs werden direkt genutzt.
## Was im Root bleibt
`control/witness_api.go` (nur 8 Handler + Helfer/Konstanten; ~185 Z.), `server.go` (Feldtyp/Routen), `main_runtime.go` (Konstruktor, BootTrust-Mapping, `SensorState: state`), `witness_priority.go` (XDR-Priority, Option A: Trigger-Set, `SBCFamilyEvidence`, `rbacBoundedText`, Pusher bleiben Root), `witness_compat_test.go` (test-only Aliasse/Wrapper, Port-Assertions, Boot-Parität, SBC-Konstante), `witness_priority_test.go` und `witness_settings_test.go` (unverändert), `security_fuzz_test.go` (unverändert via Test-Compat). Es gibt **keine** Produktions-Compat-Datei im Root (SCC-Schutz).
## Tests
`engine_test.go` (8), `checkpoint_test.go` (5), `client_test.go` (11), `outbox_test.go` (4), `export_import_test.go` (3), `port_contract_test.go` (neu: StatePort-nil/Alarm/UnavailableStatus/BoundText/Konstanten), `export_cooldown_test.go` (neu: FIND-007 60-s-Cooldown, Head-Wechsel, Rotation); `fakes_test.go` (Ed25519-Fake-`CheckpointSource`, Fake-`StatePort`, Settings-/Storage-Fixture, TestMain-Hooks). Root: 5 HTTP-Tests (`witness_api_test.go`) + 7 Priority + 5 Settings. **48 bestehende Witness-Tests erhalten + 4 neue** (Port-Contract, Boot-Posture-Parität, SBC-Konstante, FIND-007-Cooldown).
