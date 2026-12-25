# `control/internal/state` — Layer 2c state projection core (Welle 2C + S1 + S2 + S3a + S3b + S3c + S3d)

Welle 2C extraction of the pure state projection core from `package main`
(behaviour-preserving). The package is classified as **Layer 2c** by
`control/arch_boundaries_test.go`.

## Purpose

Neutral state DTOs and pure projections/logic that do **not** need the root
state hub:

- status wire DTOs (`Event`, `Telemetry`, `ProtectionDomain`,
  `ProtectionStatus`, `DetectionRulesCount`, `StreamDiagnostics`);
- leaf status DTOs of the release, witness and startup status views
  (`status_views.go`, Wave 3 / State-Hub S1);
- XDR status and incident contracts (`xdr_status.go`, `xdr_incident.go`) and the
  pure attack-story node digest (`xdr_digest.go`, Wave 3 / State-Hub S2);
- FIM and Titan status contracts (`fim.go`, `titan.go`, Wave 3 / State-Hub S3b);
- Kinetic/Coverage status contracts (`kinetic_coverage.go`, Wave 3 / State-Hub S3c);
- Web/L7 status and web-surface contracts plus the custom `L7Status` marshaler
  (`l7_status.go`, `l7_attach.go`, Wave 3 / State-Hub S3d);
- protection-status derivation (`ProjectionInput` → `ProtectionStatus`);
- Titan exec-gate core-mode token/suffix projection (`TitanExecMode`);
- block TTL helpers (monotonic-vs-wall expiry, F-26 / G-STATE-06);
- evidence identifier source (`RandomID`);
- the temporary network-block expiry transaction (`ExpiryDeps` callbacks).

## Trust boundary / imports

- **Layer 2c:** stdlib + Layer 1 (`contracts`, `config`, `secguard`, `pqc`,
  `releasekey`) + Layer 2a (`evidence`) + Layer 2b (`settings`, `policy`).
  Actual non-stdlib imports: `internal/config` (L1, for the `TitanMode` alias;
  S3b), `internal/contracts` (L1), `internal/evidence` (L2a),
  `internal/settings` (L2b, for the `TitanExecMode*` vocabulary) and
  `internal/policy` (L2b, for the `FindingExplainability` alias only; S2).
- **Never** imports Layer 3 engines, Layer 4/API, `package main`, the module
  root or another Layer-2c package. No third-party modules.
- `TestArchitectureBoundaries` fails closed on any upward or peer import; the
  package is already declared in `archPackages` (`internal/state`,
  `archRoleLayer2c`).

## What stays in the root hub (documented 2C residual)

The root composition keeps `State`, `Snapshot` and the persistence/engine
pointer hub. This is deliberate: `Snapshot` carries the remaining root-owned
engine DTOs (`L7Status` — the S3d alias, `EvidenceStatus`, parser cells,
lockdown, witness, startup, …) plus engine
pointers (`EvidenceLedger`, `FIMEngine`, `TitanEngine`, `TransactionEngine`,
`CaseEngine`, `GaiaCellsAdapter`, `ParserCellManager`), and `State` owns the
mutex and persistence maps. Moving those would pull Welle 3/4 types ahead of
their wave, so the `State`/`Snapshot`/persistence remainder is left for a later
wave and documented here.

`BlockEntry` stays the root alias to the Layer-1 `contracts.PolicyBlock`
(`control/policy_compat.go`); the TTL helpers in this package take plain time
values and never depend on `State`.

## Wave 3 / State-Hub S1 — nine leaf status DTOs

S1 moves nine pure leaf status DTOs verbatim from the root composition into
`status_views.go` (field names, types, JSON tags, field order and comment
context unchanged: 1:1). None of them has methods, unexported fields or a type
dependency beyond `time.Time`/`*time.Time`; the file only imports `time`.

| Type | Former root declaration | Fields |
| --- | --- | ---: |
| `ReleaseStatus` | `control/release.go` | 18 |
| `ReleaseReadiness` | `control/release_soak.go` | 8 |
| `ReleaseReadinessSet` | `control/release_soak.go` | 2 |
| `WitnessCheckpointStatus` | `control/witness_api.go` | 5 |
| `WitnessAckStatus` | `control/witness_api.go` | 3 |
| `WitnessOutboxStatus` | `control/witness_api.go` | 4 |
| `WitnessStatus` | `control/witness_api.go` | 16 |
| `StartupModuleStatus` | `control/startup_supervisor.go` | 5 |
| `StartupStatus` | `control/startup_supervisor.go` | 9 |

**Alias pattern.** `control/state_compat.go` keeps all nine historical
package-main names as Go type aliases inside the existing `type (...)` block —
no new root file, so the root graph nodes stay stable. An alias is the same
defined type: `reflect.TypeOf` identity, byte-identical JSON and bidirectional
assignability without conversion. The declarations were removed from
`release.go`, `release_soak.go`, `witness_api.go` and `startup_supervisor.go`;
those files keep all other code and imports.

**What stays root (unchanged).** `State`, `Snapshot`, `State.Snapshot()`,
`APIServer.clientSnapshot()`, the `status` wrapper, `cloneReleaseStatus`,
`ReleaseController.Readiness`, `CurrentStartupStatus`, `StartupReport`,
`WitnessEngine`, `witnessUnavailableStatus`, `WitnessEngine.StatusView`, all
HTTP handlers and all root tests. S1 adds no interfaces/ports and no engine
extraction; it changes neither `State.mu`/lock order nor state, snapshot,
persistence or the 164 routes / status keys.

**Effect (measured).** Pure type/alias move; root graph nodes unchanged (327),
package-level production edges unchanged (53: root 21 / non-root 32), Layer 2c
gains one production file and no new imports; JSON/API stays byte-identical.
The file-level SCC measurement on the 3C basis (`depmatrix-after-3c.tsv`:
327 files / 1822 edges / 128 SCCs / largest 190 / 207 non-trivial) gives
**largest SCC 190→188, non-trivial 207→205, file edges 1822→1820, SCC count
128→130** — a delta of **−2**, not the proposal's forecast of 0. Cause: the
moved type references now resolve to the aliases in `state_compat.go` instead
of the former declaring files. Six tracked root-file edges disappear
(`main.go`→`release.go`; `server_handlers_overview.go`→`release_soak.go`;
`startup_supervisor.go`→`release_soak.go`; `state.go`→`release_soak.go` /
`startup_supervisor.go` / `witness_api.go`) and four edges to
`state_compat.go` are new or expanded, so `release_soak.go` and
`release_gate.go` leave the largest SCC and no new node enters it. The runtime
call graph and behaviour are unchanged. This is **not** an engine unblock —
release, witness and startup engines still live in the root composition;
`WitnessStatus` is now available in Layer 2c for the later witness extraction.

## Wave 3 / State-Hub S2 - XDR status/incident contracts + node digest

S2 moves the closed XDR contract cluster verbatim from the root composition
into three new files: the four operator-projection DTOs (`XDRStatus`,
`BehaviorSummary`, `RansomSensorStatus`, `CredentialGuardStatus`;
`xdr_status.go`, imports only `time`), the six incident DTOs (`XDRIncident`,
`AttackStoryNode`, `GIEFEnvelope`, `GIEFCapability`, `SBCContext`,
`PermitDecision`; `xdr_incident.go`, imports `time` and `internal/policy`) and
the single pure method `(*AttackStoryNode).ComputeNodeDigest` (`xdr_digest.go`;
stdlib `crypto/sha256`, `encoding/hex`, `fmt`, `sort`). Field names, types, JSON
tags, field order, `omitempty` and the existing comments are unchanged: 124
fields in total, 46 of them `omitempty`; no unexported fields, no embedded
fields and no custom marshaler.

| Type | Fields | `omitempty` | Notes |
| --- | ---: | ---: | --- |
| `XDRStatus` | 19 | 2 | nests `BehaviorSummary`, `RansomSensorStatus`, `CredentialGuardStatus` |
| `BehaviorSummary` | 8 | 2 | `LastSaved *time.Time` |
| `RansomSensorStatus` | 12 | 2 | `SampledAt *time.Time` |
| `CredentialGuardStatus` | 13 | 2 | `SampledAt *time.Time` |
| `XDRIncident` | 37 | 26 | nests `[]AttackStoryNode`, `*GIEFEnvelope`, `*FindingExplainability`, `*PermitDecision` |
| `AttackStoryNode` | 14 | 2 | `ComputeNodeDigest() string`, pointer receiver |
| `GIEFEnvelope` | 9 | 5 | nests `GIEFCapability`, `*SBCContext` |
| `GIEFCapability` | 4 | 1 | |
| `SBCContext` | 4 | 1 | |
| `PermitDecision` | 4 | 3 | `trust_level` is mandatory |

**FindingExplainability stays policy-owned.** `xdr_incident.go` declares
`type FindingExplainability = policy.FindingExplainability` (option A): the
struct remains in Layer-2b `internal/policy`; the state alias lets the incident
contract use `*FindingExplainability` without duplicating the type. The
historical root alias in `control/explainability.go` is unchanged and is
**not** redeclared in `state_compat.go`.

**Digest contract.** `ComputeNodeDigest` is pure and unchanged:
`VGT-XDR-NODE-V1|` followed by the canonical fields in order,
`Timestamp.UnixNano()`, sorted `|key=value` metadata and lowercase SHA-256 hex;
`Digest` itself is not hashed. All 28 callers in 21 root production files stay
unchanged and reach the method through the alias method set. Known vectors
(full, sparse, zero), canonical layout and field sensitivity are pinned in
`xdr_digest_test.go`.

**Alias pattern.** `control/state_compat.go` adds the ten historical
package-main names as Go type aliases inside the existing `type (...)` block
after the S1 block - no new root file and no new root import. The declarations
were removed from `xdr_types.go`, `xdr_dag.go` (also `ComputeNodeDigest`),
`gief_types.go`, `sbc_types.go`, `permit_broker.go`, `xdr_ransom.go` and
`xdr_credguard.go`; all other code and existing imports in those files stay.
`explainability.go`, the GIEF/SBC/Permit constants and tables, all engines,
handlers and all 54 existing test files are untouched. An alias is the same
defined type: `reflect.TypeOf` identity, byte-identical JSON, the same method
set and bidirectional assignability without conversion.

**What stays root (unchanged).** `AttackStoryGraph`, `NewAttackStoryGraph`,
`AddNode`, `rollbackLastNode`, `verifyAcyclic`, `EvidenceRoot`, `CloneNodes`,
`IncidentCorrelator`, `IngestEvent`, `DeriveCorrelationKey`, `SerializeGraph`
and the edge constants; `XDREngine`, `GIEFEngine`, `SBCFusionEngine`,
`PermitBroker`, `CaseEngine`, `IncidentLogger` and their helper tables;
`attachFindingExplainability` and the explainability helpers; `State`,
`Snapshot`, `State.Snapshot()`, `SetXDRStatus`/`SetXDRRansomSensor`/
`SetXDRCredentialGuard`/`UpdateXDRRuntime`, `RansomSensorReport`,
`CredentialGuardReport`, `BehaviorModel.Summary`, the handlers and all JSON
tags. S2 adds no interfaces/ports, no lock or persistence changes and no
engine extraction.

**Effect.** Pure type/alias/method move; JSON/API stays byte-identical. Layer 2c
gains three production files (10 production files after S2) and one module edge
`internal/state -> internal/policy` (53 -> 54 module edges, 26 packages, L3=9,
0 architecture violations; `TestArchitectureBoundaries` scans the edges rather
than hardcoding them). No root file was added; the 164 routes, 5 public /
3 L7 / 15 gateway routes and the 30+17 status keys are unchanged. The file-level
SCC effect is measured by the lead on a clean tree after commit; S2 does not
claim a measured SCC number here. This is **not** an engine unblock - XDR, GIEF,
SBC, Permit, case/logging, explainability and state/snapshot code all remain in
the root composition.

## Wave 3 / State-Hub S3a - case and Gaia Cells status contracts

S3a moves the closed case and Gaia Cells DTO clusters verbatim from the root
composition into two new files: the three case DTOs (`CaseObservation`,
`SecurityCase`, `CaseStatus`; `cases.go`, imports only `time`) and the two
Gaia Cells DTOs (`GaiaCell`, `GaiaCellsStatus`; `gaia_cells.go`, imports only
`time`, including the existing `Mode`/`PlatformSupported` comments). Field
names, types, JSON tags, field order, `omitempty` and the existing comments are
unchanged: 5 types, 49 fields, 8 `omitempty`; no methods, no custom marshaler,
no unexported or embedded fields.

| Type | Fields | `omitempty` | Notes |
| --- | ---: | ---: | --- |
| `CaseObservation` | 4 | 1 | `At time.Time`; `target` optional |
| `SecurityCase` | 15 | 1 | nests `[]CaseObservation`; `resolution` optional; all slices mandatory (`null` vs. `[]`) |
| `CaseStatus` | 7 | 2 | nests `[]SecurityCase`; `repaired`/`error` optional |
| `GaiaCell` | 12 | 0 | `ObservedAt time.Time`; every field mandatory |
| `GaiaCellsStatus` | 11 | 4 | nests `[]GaiaCell`; `mode`/`fallback`/`reason`/`error` optional |

**Alias anchor A (deliberately not `state_compat.go`).** The five historical
package-main names remain Go type aliases in the files that used to define the
structs: `control/cases.go` declares `CaseObservation`, `SecurityCase` and
`CaseStatus` as `statecore.*` aliases; `control/cells.go` declares `GaiaCell`
and `GaiaCellsStatus` the same way. Those aliases (plus the `statecore` import)
are the only additions in both root files; `state_compat.go` is untouched. The
alias anchor is the defining file itself, so no root reference is rerouted to
the existing `state_compat.go` SCC hub. `caseStore`, `CaseEngine`, case repair
and ingestion, `GaiaCellsAdapter`, `LocalCellRegistry`, `validateGaiaCell`,
`cloneGaiaCellsStatus`, `sameCellIdentity`, `CellGuard` and all
state/snapshot/lock code stay root-owned; `caseStore` keeps persisting the same
`SecurityCase` wire contract.

**Effect.** Pure type/alias move; JSON/API and `caseStore` persistence stay
byte-identical. Layer 2c gains two stdlib-only production files (12 production
files after S3a) and no module edge; 26 packages, L3=9 and 0 architecture
violations are unchanged. No root file was added; the 164 routes, 5 public /
3 L7 / 15 gateway routes and the 30+17 status keys are unchanged. The file-level
SCC effect is measured by the lead on a clean tree after commit; S3a does not
claim a measured SCC number here. This is **not** an engine unblock - the case
engine and the Gaia Cells adapter/registry still live in the root composition.

## Wave 3 / State-Hub S3b - FIM and Titan status contracts

S3b moves the closed FIM and Titan status DTO clusters verbatim from the root
composition into two new files: the three FIM DTOs (`FIMFinding`,
`FIMScanSummary`, `FIMStatus`; `fim.go`, imports only `time`) and the five
Titan DTOs (`TitanSensorStatus`, `TitanTrustCounts`,
`TitanCorrelationCounts`, `TitanStatus` from `control/titan.go`;
`TitanExecStatus` from `control/xdr_types.go`; `titan.go`, imports `time` and
`internal/config`). Field names, types, JSON tags, field order, `omitempty` and
the existing comments are unchanged: 8 types, 58 fields, 5 `omitempty`; no
methods, no custom marshaler, no unexported or embedded fields.

| Type | Fields | `omitempty` | Notes |
| --- | ---: | ---: | --- |
| `FIMFinding` | 5 | 3 | `path`/`status` mandatory; `size`/`mode`/`message` optional |
| `FIMScanSummary` | 9 | 0 | nests `[]FIMFinding`; both timestamps and all counters mandatory |
| `FIMStatus` | 7 | 2 | `LastScan *FIMScanSummary` and `error` optional; `roots` mandatory (`null` vs. `[]`) |
| `TitanSensorStatus` | 3 | 0 | `LastObservationUTC *time.Time` is mandatory and serialises `null` when unset |
| `TitanTrustCounts` | 4 | 0 | wire keys are the upper-case `AUTHORIZED`/`TOLERATED`/`UNEXPECTED`/`COMPROMISED` |
| `TitanCorrelationCounts` | 3 | 0 | wire keys are the upper-case `OBSERVED`/`TEMPORAL`/`NONE` |
| `TitanStatus` | 11 | 0 | nests trust, correlation and sensor; `Mode` is `config.TitanMode` |
| `TitanExecStatus` | 16 | 0 | every field is mandatory; `titan_exec` remains `*TitanExecStatus` in `Snapshot` |

**`TitanMode` stays config-owned.** `TitanStatus.Mode` was not flattened to
`string`: `titan.go` declares `type TitanMode = config.TitanMode` (an alias, not
a new defined type), so the state, root (`control/config_compat.go`) and
`internal/config` spellings are the identical type and the pre-move field type
is preserved. The `TitanModeObserve`/`TitanModeContain`/`TitanModeStrict`
constants and `validTitanMode` stay where they were. `TitanExecStatus.Mode`
remains a plain string (it is the exec-gate policy mode, not the Titan policy
mode).

**Alias anchor A (deliberately not `state_compat.go`).** The eight historical
package-main names remain Go type aliases in the files that used to define the
structs: `control/fim.go` declares `FIMFinding`, `FIMScanSummary` and
`FIMStatus` as `statecore.*` aliases; `control/titan.go` declares
`TitanSensorStatus`, `TitanTrustCounts`, `TitanCorrelationCounts` and
`TitanStatus` the same way; `control/xdr_types.go` declares `TitanExecStatus`.
Those aliases (plus the `statecore` import) are the only additions in the three
root files; `state_compat.go` is untouched. The alias anchor is the defining
file itself, so no root reference is rerouted to the existing `state_compat.go`
SCC hub. `FIMEngine`, `FIMRecord`/`FIMBaseline`, the health constants and
`fimIntegrityVerified`, scan/rebaseline/clone helpers, `TitanEvent`, the trust
and correlation enums, the policy compiler, `TitanEngine`, the exec-gate
syncer/views and all state/snapshot/lock code stay root-owned.

**Effect.** Pure type/alias move; JSON/API stays byte-identical. Layer 2c gains
two production files (14 production files after S3b) and one module edge
`internal/state -> internal/config` (54 -> 55 module edges; 26 packages, L3=9,
0 architecture violations). No root file was added; the 164 routes, 5 public /
3 L7 / 15 gateway routes and the 30+17 status keys are unchanged. The file-level
SCC effect is measured by the lead on a clean tree after commit; S3b does not
claim a measured SCC number here. This is **not** an engine unblock - FIM and
Titan engines, their persistence and the exec-gate syncer still live in the
root composition.

## Wave 3 / State-Hub S3c - Kinetic/Coverage status contracts

S3c moves the closed Kinetic/Coverage DTO cluster verbatim from the root
composition into one new file, `kinetic_coverage.go` (imports only `time`): the
three string enums `DefenseLayer`, `EnforcementMode`, `SensorCoverageStatus`
and the four structs `SensorCoverage`, `SystemCoverage`, `DefenseLayerState`,
`KineticTelemetry`. Field names, types, JSON tags, field order, `omitempty` and
the existing comments are unchanged: 7 types, 45 fields, 7 `omitempty`; no
methods, no custom marshaler, no unexported or embedded fields.

| Type | Fields | `omitempty` | Notes |
| --- | ---: | ---: | --- |
| `DefenseLayer` | — | — | string enum (`ingress_network`, `host_xdr`, `egress`, `application_l7`, `threat_intel`, `fim`, `boot_trust`, `policy_trust`) |
| `EnforcementMode` | — | — | string enum (`observe`, `contain`, `block`) |
| `SensorCoverageStatus` | — | — | string enum (`online`, `degraded`, `offline`, `disabled`, `not_applicable`) |
| `SensorCoverage` | 8 | 4 | `LastOK *time.Time`, `last_error`/`self_test`/`coverage_reason` optional |
| `SystemCoverage` | 4 | 0 | `Sensors map[string]SensorCoverage`; `sensors` is mandatory (`null` vs. `{}`) |
| `DefenseLayerState` | 7 | 1 | `mode_reason` optional; enum fields stay typed (`DefenseLayer`, `EnforcementMode`, `SensorCoverageStatus`) |
| `KineticTelemetry` | 26 | 2 | `Layers map[DefenseLayer]DefenseLayerState` (`layers`), `Coverage SystemCoverage` (`coverage`); `ingress_mode`/`last_strike_at` optional; `Layers`/`Sensors` mandatory (`null` vs. `{}`) |

**Enums, maps and pointers stay typed.** The three string enums are defined
types in `internal/state` (not plain strings), so `SensorCoverage.Layer`,
`DefenseLayerState.Layer`/`EnforcementMode`/`Coverage`, `SystemCoverage.OverallStatus`
and `KineticTelemetry.Layers` keep their field types. `Layers` is keyed by
`DefenseLayer` (JSON object key = enum string, lookup by typed key after
decode); `SystemCoverage.Sensors` stays `map[string]SensorCoverage`.
`LastOK`/`LastStrikeAt` are `*time.Time` with `omitempty`: `nil` omits the key,
a set pointer serialises RFC3339; non-nil zero times are still emitted.

**Alias anchor A (deliberately not `state_compat.go`).** All seven historical
package-main names remain Go type aliases in `control/kinetic_types.go` itself
(`type X = statecore.X`), the file that used to define them. Those aliases plus
the `statecore` import are the only additions there; `state_compat.go` is
untouched. `EvaluateCoverage`, `DefaultKineticTelemetry`, `KineticEvent`
(+`ComputeFingerprint`), `BoundedEventQueue` (+`NewBoundedEventQueue`/`Push`/
`Snapshot`/`Capacity`) and all `Layer*`/`Enforcement*`/`Coverage*` constants
stay root-owned and compile against the aliases; their root outputs are pinned
against pre-move goldens. `State`, `Snapshot`, locks, routes and read paths are
unchanged.

**Effect.** Pure type/alias move; JSON/API stays byte-identical. Layer 2c gains
one stdlib-only production file (15 production files after S3c) and no module
edge; 26 packages, L3=9 and 55 module edges are unchanged (0 architecture
violations). No root file was added; the 164 routes, 5 public / 3 L7 / 15
gateway routes and the 30+17 status keys are unchanged. The file-level SCC
effect is measured by the lead on a clean tree after commit; S3c does not claim
a measured SCC number here. This is **not** an engine unblock - the Kinetic
engine, block expiry, response rules and the L7 integration still live in the
root composition.

## Wave 3 / State-Hub S3d - Web/L7 status contract and custom marshaler

S3d moves the closed Web/L7 DTO cluster verbatim from the root composition into
two new files: `l7_status.go` (`L7Status`, `WebSurface`, `WebServer`; imports only
`time`) and `l7_attach.go` (the four attachment reason constants, the six pure
derivation helpers, `ApplyAttachmentSemantics` and the value-receiver custom
`MarshalJSON`; imports `encoding/json` and `fmt`). Field names, types, JSON tags,
field order, `omitempty` and the existing comments are unchanged: 3 types, 64
fields, 19 `omitempty`.

| Type | Fields | `omitempty` | Notes |
| --- | ---: | ---: | --- |
| `L7Status` | 54 | 18 | custom `MarshalJSON` (value receiver) + `ApplyAttachmentSemantics` (pointer receiver) |
| `WebSurface` | 8 | 1 | `Servers []WebServer`, `WebPorts`/`AllPorts []int`, `reason` optional; nil vs. `[]` preserved |
| `WebServer` | 2 | 0 | `name`, `count`; plain data, no methods |

**Custom JSON is byte-identical.** `L7Status.MarshalJSON` still serialises through
`type plain L7Status` and keeps every derivation: `requests_total`,
`blocked_total` and `findings_total` fold inline (and response) traffic into the
socket-producer totals without double counting; `rate_limited_total` has no
inline component and is passed through; `inline_producer_attached`,
`producer_attached`, `traffic_path_attached`, `traffic_path_verified` and
`inline_attachment_reason` are derived from the observed counters at
serialisation time, never from stale input flags. `ApplyAttachmentSemantics`
writes the same verdict into the struct for the inline publisher. The ten
zero/full/attachment/aggregation goldens (`l7status_zero` ...
`l7status_inline_disabled_stale`) and the WebSurface/WebServer goldens were
captured before the move from S3c HEAD `7483ecb`
(`../7.0-verification/welle3/s3d-baseline/goldens.txt`) and match byte for byte.
`L7Status` is not comparable (it contains the slice-bearing `WebSurface` value).

**Exported helpers and constants (only unexported root names were renamed).**
`L7InlineTrafficVerified`, `L7InlineAttachmentReason`, `L7SocketRequests`,
`L7SocketBlocked`, `L7SocketFindings`, `L7AttachmentFlags` and
`L7InlineAttachmentDisabled`/`Unhealthy`/`Awaiting`/`Verified` are the former
`l7InlineTrafficVerified`/`l7InlineAttachmentReason`/`l7SocketRequests`/
`l7SocketBlocked`/`l7SocketFindings`/`l7AttachmentFlags`/`l7InlineAttachment*`
symbols; strings, formulas and return values are unchanged.
`applyAttachmentSemantics` became the exported method `ApplyAttachmentSemantics`
(nil receiver is a no-op). The method set is `MarshalJSON` on the value and both
methods on `*L7Status`.

**Alias anchor A (deliberately not `state_compat.go`).** `control/l7_types.go`
keeps `type L7Status = statecore.L7Status` in the file that used to define it;
`L7Header`, `L7InspectionRequest`, `L7InspectionResponse`, `L7Finding`,
`L7TLSClientHelloRequest`, `L7TLSClientHelloResponse`, `l7Candidate` and
`l7NormalizedRequest` stay root-defined. `control/l7_discovery_linux.go` keeps
`type WebSurface = statecore.WebSurface` and `type WebServer = statecore.WebServer`
in the Linux anchor file; `discoverWebSurface`, `describeWebSurface`,
`webServerProcesses`, `listeningPorts`, `sortedPorts` and the discovery tables
stay root-owned. Because `l7_discovery_linux.go` is `//go:build linux`, both
aliases are mirrored in `control/l7_discovery_other.go` (`//go:build !linux`) so
the non-Linux build of the root composition keeps compiling. The full
`GOOS=darwin` build stops in pre-existing Linux-only syscall files
(`internal/coreipc`, `internal/parsercells`); the mirror itself was type-checked
in an isolated `!linux` build (darwin/windows/freebsd) of the exact file plus
the moved state files and `l7_types.go`. `state_compat.go` is untouched.

**Allowed minimum edits (one production line, two test lines, one test import).**
The move needed `control/l7_edge.go:702` `status.applyAttachmentSemantics()` ->
`status.ApplyAttachmentSemantics()`; `control/l7_inline_producer_test.go:324`
`l7AttachmentFlags(test.status)` -> `statecore.L7AttachmentFlags(test.status)`
and `:330` `clone.applyAttachmentSemantics()` ->
`clone.ApplyAttachmentSemantics()`, plus the `statecore` import in that test
file. Assertions are unchanged; no other existing root test or production line
was edited.

**Effect.** Pure type/alias/helper move; JSON/API stays byte-identical. Layer 2c
gains two stdlib-only production files (17 production files after S3d) and no
module edge; 26 packages, L3=9, 55 module edges and 0 architecture violations
are unchanged. No root file was added; the 164 routes (5 public / 3 L7 / 15
gateway) and the 30+17 status keys are unchanged. The file-level SCC effect is
measured by the lead on a clean tree after commit; S3d does not claim a measured
SCC number here. This is **not** an engine unblock - the L7 engine, inline edge,
discovery and every publisher still live in the root composition.

## Contents

| File | Symbols |
|---|---|
| `types.go` | `Event`, `Telemetry`, `ProtectionDomain`, `ProtectionStatus`, `DetectionRulesCount`, `StreamDiagnostics` — JSON tags and field order identical to the former `control/state.go` |
| `status_views.go` | `ReleaseStatus`, `ReleaseReadiness`, `ReleaseReadinessSet`, `WitnessCheckpointStatus`, `WitnessAckStatus`, `WitnessOutboxStatus`, `WitnessStatus`, `StartupModuleStatus`, `StartupStatus` — S1 leaf status DTOs 1:1 from the former root declarations |
| `xdr_status.go` | `XDRStatus`, `BehaviorSummary`, `RansomSensorStatus`, `CredentialGuardStatus` - S2 XDR status DTOs 1:1 from the former root declarations; only `time` |
| `xdr_incident.go` | `XDRIncident`, `AttackStoryNode`, `GIEFEnvelope`, `GIEFCapability`, `SBCContext`, `PermitDecision`; `FindingExplainability = policy.FindingExplainability` - S2 incident DTOs 1:1; imports `time` and `internal/policy` |
| `xdr_digest.go` | `(*AttackStoryNode).ComputeNodeDigest` - pure canonical SHA-256 node digest (S2) |
| `cases.go` | `CaseObservation`, `SecurityCase`, `CaseStatus` - S3a case DTOs 1:1 from the former root declarations; only `time` |
| `gaia_cells.go` | `GaiaCell`, `GaiaCellsStatus` - S3a Gaia Cells DTOs 1:1 from the former root declarations; only `time` |
| `fim.go` | `FIMFinding`, `FIMScanSummary`, `FIMStatus` - S3b FIM status DTOs 1:1 from the former root declarations; only `time` |
| `titan.go` | `TitanSensorStatus`, `TitanTrustCounts`, `TitanCorrelationCounts`, `TitanStatus`, `TitanExecStatus`; `TitanMode = config.TitanMode` - S3b Titan status DTOs 1:1 from the former root declarations; imports `time` and `internal/config` |
| `kinetic_coverage.go` | `DefenseLayer`, `EnforcementMode`, `SensorCoverageStatus`, `SensorCoverage`, `SystemCoverage`, `DefenseLayerState`, `KineticTelemetry` - S3c Kinetic/Coverage DTOs 1:1 from the former root declarations; only `time` |
| `l7_status.go` | `L7Status`, `WebSurface`, `WebServer` - S3d Web/L7 DTOs 1:1 from the former root declarations; only `time` |
| `l7_attach.go` | `L7InlineAttachment*` constants, `L7InlineTrafficVerified`, `L7InlineAttachmentReason`, `L7SocketRequests`, `L7SocketBlocked`, `L7SocketFindings`, `L7AttachmentFlags`, `(*L7Status).ApplyAttachmentSemantics`, `(L7Status).MarshalJSON` - S3d attachment semantics/custom marshaler 1:1 from the former root declarations; `encoding/json`, `fmt` |
| `protection.go` | `ProjectionInput`, `DeriveProtectionStatus` — six domains in fixed order (kernel, xdr, core, kinetic, l7, evidence), all gaps/levels/summary branches; `ReleaseXDRMode` wins over `XDRMode`; phase, kinetic and XDR modes trimmed, enforcement/kernel-policy/L7/core-mode passed through verbatim, like the original |
| `core_mode.go` | `TitanExecMode`, `TitanExecCoreModeToken`, `CoreModeWithTitanExec`; exported ABI constants `CoreModeOfflineValue`, `CoreModeTitanExecPrefix`, `CoreModeTitanExecInactive`, `CoreModeTitanExecUnknown`; sync-state wire values are mirrored unexported from the root syncer vocabulary |
| `block_ttl.go` | `BlockExpired`, `BlockExpiryDeadline` — pure time logic: monotonic reading when present, wall clock for restored entries |
| `id.go` | `RandomID` — 8 bytes from `crypto/rand`, 16 lowercase hex chars; fatal on entropy failure; the entropy-boundary contract (64-bit correlation handle, never a secret/capability, ≥128-bit for unguessable handles) is stated where the value is produced |
| `block_expiry.go` | `ExpiryDeps`, `ReconcileExpiredNetworkBlocks` (task-15) |

### Block expiry

Block expiry: `block_expiry.go` owns the complete `reconcileExpiredNetworkBlocks`
transaction (Expired -> kernel delete -> persistPolicy -> rollback/fail-safe ->
events/evidence/telemetry) via narrow `ExpiryDeps` callbacks; the root wrapper
`control/block_expiry.go` keeps the historical signature and wires `State`,
kernel containment, `persistPolicy`, `ReleaseController.FailSafe` and
`randomID`. Tests: `block_expiry_test.go` (fakes; commit/deferral/validation)
and `block_expiry_rollback_test.go` (rollback/fail-safe/evidence/mixed).

## Root adapters (Welle 2C facades)

- `control/state_compat.go` — type aliases for the Wave-2C DTOs, the nine S1
  leaf-status DTOs and the ten S2 XDR contracts (one struct, no copy, identical
  JSON), `randomID` →
  `state.RandomID`, `blockExpired` →
  `state.BlockExpired`, and the historical `State.blockExpiryDeadline` method
  (reads root `blockDeadlines`, delegates the pure selection to
  `state.BlockExpiryDeadline`).
- `control/cases.go`, `control/cells.go` — S3a aliases live in the defining
  files (alias anchor A), not in `state_compat.go`: `CaseObservation`,
  `SecurityCase`, `CaseStatus`, `GaiaCell`, `GaiaCellsStatus` are aliases of
  `internal/state` (one struct, no copy, identical JSON).
- `control/fim.go`, `control/titan.go`, `control/xdr_types.go` — S3b aliases
  live in the defining files (alias anchor A), not in `state_compat.go`:
  `FIMFinding`, `FIMScanSummary`, `FIMStatus`, `TitanSensorStatus`,
  `TitanTrustCounts`, `TitanCorrelationCounts`, `TitanStatus` and
  `TitanExecStatus` are aliases of `internal/state` (one struct, no copy,
  identical JSON). `TitanMode` stays the root alias in `config_compat.go`
  (`config.TitanMode`); `internal/state/titan.go` mirrors it as a type alias.
- `control/kinetic_types.go` — S3c aliases live in the defining file (alias
  anchor A), not in `state_compat.go`: `DefenseLayer`, `EnforcementMode`,
  `SensorCoverageStatus`, `SensorCoverage`, `SystemCoverage`,
  `DefenseLayerState` and `KineticTelemetry` are aliases of `internal/state`
  (one defined type, no copy, identical JSON). `EvaluateCoverage`,
  `DefaultKineticTelemetry`, `KineticEvent`, `BoundedEventQueue` and all
  `Layer*`/`Enforcement*`/`Coverage*` constants remain root-owned.
- `control/l7_types.go`, `control/l7_discovery_linux.go`,
  `control/l7_discovery_other.go` — S3d aliases live in the defining files
  (alias anchor A), not in `state_compat.go`: `L7Status` in `l7_types.go`;
  `WebSurface` and `WebServer` in `l7_discovery_linux.go` and mirrored in
  `l7_discovery_other.go` for `!linux`. The custom `MarshalJSON`, the pointer
  `ApplyAttachmentSemantics` method and the exported `L7...` helpers/constants
  are reached through the alias. `L7Header`, `L7InspectionRequest`,
  `L7InspectionResponse`, `L7Finding`, `L7TLS*`, `l7Candidate`,
  `l7NormalizedRequest` and the discovery functions remain root-owned.
- `control/state_compat_projection.go` — `deriveProtectionStatus(Snapshot,
  releaseXDRMode)` builds `ProjectionInput`, evaluating the two root predicates
  `isXDROperationallyDegraded` and `testModeProtectionSuffix`, then delegates.
- `control/status_core_mode.go` — `titanExecCoreModeToken`,
  `coreModeWithTitanExec` and `applyDynamicCoreMode` keep the historical
  signatures; the wrappers map `*TitanExecStatus` → `TitanExecMode` (a nil
  pointer means "no wiring" and is handled before delegation). `Snapshot`
  remains root, so only the core domain of the snapshot is rewritten.
- `control/block_expiry.go` — expiry transaction adapter (task-15).

The transitional facades are removed in Welle 5.

## Tests

- `go test -count=1 ./internal/state` — DTO JSON golden tags/round-trip, every
  protection domain/gap/level/summary/test-mode branch and XDR precedence,
  core-mode token/suffix ABI branches, monotonic/wall TTL boundaries,
  `RandomID` width/hex/uniqueness (1024 draws), expiry transaction fakes.
- S1 (`status_views_json_test.go`, 458 lines): `TestStatusViewsJSONContract`
  runs 21 exact-JSON goldens for all nine DTOs (zero + full values, captured
  from HEAD `c730be5`, whose type blocks are textually identical to `6bf0c2f`)
  and `TestWitnessStatusOptionalNesting` covers nil vs. set
  `checkpoint`/`last_ack`/`equivocation_at`/`outbox`, `degraded_reason` /
  `last_error` omission and round-trips.
- S1 (`status_views_shapes_test.go`, 462 lines):
  `TestReleaseReadinessAndStatusPointers` covers `LastTransition`, `FailSafeAt`
  and `NominalSince`/`ReadyAt` pointers, `Blockers` nil vs. empty and the
  ready/soak values; `TestStartupStatusFreshAndStaleShapes` covers nil/empty/
  loaded `Modules`, `Healed`/`Blocking`/`Stale`, `Fingerprint` omitempty and
  fresh/stale round-trips.
- S1 root facade (`control/state_status_views_compat_test.go`):
  `TestStateStatusViewsRootAliases` checks `reflect.TypeOf` identity and
  `internal/state` package path for all nine root names, nested field types,
  byte-identical JSON for zero and full values and bidirectional assignability.
- S2 internal (`xdr_status_test.go`, `xdr_incident_test.go`,
  `xdr_digest_test.go`): six top-level tests. The JSON goldens (zero, full and
  optional-field variants) were captured from the pre-move baseline before the
  declarations left the root and pin exact keys, field order, `omitempty`,
  nil-vs-empty slices, pointer time serialisation, nil-vs-empty metadata, the
  three digest vectors, canonical layout, field sensitivity and the
  `FindingExplainability` alias identity (`policy.FindingExplainability`).
- S2 root facade (`control/state_xdr_compat_test.go`):
  `TestStateXDRRootAliases` checks `reflect.TypeOf` identity and
  `internal/state` package path for all ten root names, nested field types,
  byte-identical JSON for zero and full values (root vs. independently built
  internal values, every nested type included), cross-spelling round-trips,
  the `ComputeNodeDigest` pointer method set and the known digest vector;
  `TestStateXDRExplainabilityAliasIdentity` pins the unchanged root/state/policy
  alias, the `XDRIncident.Explainability` field type and the JSON block.
- S2 adds nine top-level tests in total (seven internal, two root). All 54
  existing root test files and their assertions are unchanged.
- S3a internal (`cases_test.go`, `gaia_cells_test.go`): six top-level tests.
  The JSON goldens (zero, full and optional-cleared values) were captured from
  the pre-move baseline (S2 HEAD `06c5a56`) before the declarations left the
  root and pin exact keys, field order, `omitempty`, nil-vs-empty slices,
  round-trips and the method-free/fully exported shape.
  `TestCaseClusterJSONContract` / `TestGaiaCellsClusterJSONContract` cover
  zero/full/cleared values; `TestCaseClusterFieldOrderAndOptionalFields` /
  `TestGaiaCellsClusterFieldOrderAndOptionalFields` pin declaration order and
  optional-field omission; `TestCaseDTOsHaveNoMethodsOrHiddenFields` /
  `TestGaiaCellsDTOsHaveNoMethodsOrHiddenFields` pin 4/15/7 and 12/11 fields.
- S3a root facade (`control/state_s3a_compat_test.go`):
  `TestStateS3ARootAliases` checks `reflect.TypeOf` identity, the
  `internal/state` package path, field counts, the method-free shape and the
  nested slice field types (`SecurityCase.Observations`, `CaseStatus.Cases`,
  `GaiaCellsStatus.Cells`, `caseStore.Cases`); `TestStateS3AJSONParity` pins
  root-vs-internal byte equality and cross-spelling round-trips for zero, full
  and optional-cleared values; `TestStateS3ACaseStoreJSONRoundTrip` pins the
  persisted `caseStore` layout and its round-trip through both spellings.
- S3a adds nine top-level tests in total (six internal, three root). All
  existing root test files and their assertions are unchanged.
- S3b internal (`fim_test.go`, `titan_test.go`): seven top-level tests. The
  JSON goldens (zero, full, optional-cleared and verified/minimal values) were
  captured from the pre-move baseline (S3a HEAD `eb5082c`) before the
  declarations left the root and pin exact keys, field order, `omitempty`,
  `LastScan`/`LastObservationUTC` pointer and nil-vs-empty semantics,
  upper-case trust/correlation keys, all 16 mandatory `TitanExecStatus` fields,
  `TitanMode` identity/round-trip and the method-free/fully exported shape.
  `TestFIMStatusClusterJSONContract` / `TestTitanStatusClusterJSONContract`
  cover the goldens; `TestFIMStatusClusterFieldOrderAndOptionalFields` /
  `TestTitanStatusClusterFieldOrderAndMandatoryFields` pin declaration order,
  pointer/mandatory fields and optional omission; `TestTitanModeIdentityAndRoundTrip`
  pins the config-owned enum; `TestFIMStatusDTOsHaveNoMethodsOrHiddenFields` /
  `TestTitanStatusDTOsHaveNoMethodsOrHiddenFields` pin 5/9/7 and 3/4/3/11/16
  fields.
- S3b root facade (`control/state_s3b_compat_test.go`):
  `TestStateS3BRootAliases` checks `reflect.TypeOf` identity, the
  `internal/state` package path, field counts, the method-free shape and the
  nested field types (`FIMScanSummary.Findings`, `FIMStatus.LastScan`,
  `TitanSensorStatus.LastObservationUTC`, `TitanStatus.Mode`/`Trust`/
  `Correlation`/`Sensor`, `Snapshot.FIM`/`Titan`/`TitanExec`);
  `TestStateS3BJSONParity` pins root-vs-internal byte equality and
  cross-spelling round-trips; `TestStateS3BTitanModeIdentityAndFieldType` pins
  `state.TitanMode == root TitanMode == config.TitanMode` and the
  `TitanStatus.Mode` field type; `TestStateS3BTitanExecStatusJSON` pins the
  exact `titan_exec` zero/full wire form, the 16 mandatory keys and the
  `Snapshot.TitanExec` pointer.
- S3b adds 11 top-level tests in total (seven internal, four root). All
  existing root test files and their assertions are unchanged.
- S3c internal (`kinetic_coverage_test.go`): four top-level tests. The JSON
  goldens (zero, full, optional-cleared and minimal values) were captured from
  the pre-move baseline (S3b HEAD `4c338dc`) before the declarations left the
  root and pin exact keys, field order, `omitempty`, `Layers` keyed by
  `DefenseLayer`, nil-vs-empty `Layers`/`Sensors` maps, `LastOK`/`LastStrikeAt`
  nil vs. RFC3339, enum/map/pointer field types, round-trips and the
  method-free/fully exported shape (8/4/7/26 fields; 4/0/1/2 `omitempty`).
  `TestKineticCoverageClusterJSONContract` covers the 13 goldens;
  `TestKineticCoverageFieldOrderAndOptionalFields` pins declaration order,
  optional omission and map/pointer semantics;
  `TestKineticCoverageEnumMapAndPointerTypes` pins enum kinds and map key/value
  types; `TestKineticCoverageDTOsHaveNoMethodsOrHiddenFields` pins the shape.
- S3c root facade (`control/state_s3c_compat_test.go`):
  `TestStateS3CRootAliases` checks `reflect.TypeOf` identity, the
  `internal/state` package path, kind/field counts, the method-free shape and
  the nested field types (`SensorCoverage.Layer`/`Status`/`LastOK`,
  `SystemCoverage.Sensors`, `DefenseLayerState.Layer`/`EnforcementMode`/
  `Coverage`, `KineticTelemetry.LastStrikeAt`/`Layers`/`Coverage`,
  `Snapshot.Kinetic`/`Coverage`); `TestStateS3CJSONParity` pins root-vs-internal
  byte equality and cross-spelling round-trips plus nil-vs-empty/pointer/
  omitempty semantics and typed `DefenseLayer` map lookup;
  `TestStateS3CEnumAndMapIdentity` pins all 16 root constants and both map
  shapes; `TestStateS3CRootEvaluatorsUnchanged` pins three `EvaluateCoverage`
  branch goldens (20 runs each, sorted summaries) and the complete
  `DefaultKineticTelemetry` baseline golden.
- S3c adds eight top-level tests in total (four internal, four root). All
  existing root test files and their assertions are unchanged.
- S3d internal (`l7_status_test.go`, `l7_attach_test.go`): ten top-level tests.
  The JSON goldens (ten L7Status zero/full/attachment/aggregation cases plus
  WebSurface/WebServer) were captured before the move from the pre-move
  baseline (S3c HEAD `7483ecb`) and pin exact keys, field order, `omitempty`,
  pointer and nil-vs-empty semantics, custom-marshaler aggregation and
  attachment flags, round-trips and stable wire idempotence.
  `TestL7StatusJSONContract` covers the ten L7Status goldens (zero, full,
  inline-only, awaiting, unhealthy-stale, socket-only, TLS-only, mixed raw,
  mixed aggregated, inline-disabled-stale) including pointer marshal and
  round-trip; `TestL7WebSurfaceJSONContract` covers WebSurface/WebServer zero,
  full, empty-lists and nil-vs-`[]`;
  `TestL7StatusFieldOrderOptionalFieldsAndShape` pins 54/18 fields, key order,
  optional presence/omission, pointer `*time.Time` types, non-nil zero times
  and the WebSurface 8/2 field shapes; `TestL7StatusMarshalJSONDeterministic`
  runs 64 sequential plus 8x32 concurrent marshals of full/inline-only/
  mixed-raw and demands identical bytes. `l7_attach_test.go`:
  `TestL7InlineTrafficVerified`, `TestL7AttachmentFlagsFromCounters` (the six
  baseline cases plus disabled with counters, mixed socket+inline, unhealthy
  inline with TLS), `TestL7InlineAttachmentReason` (all four reason constants
  and count format), `TestL7SocketCounterDerivation` (underflow guards for
  requests/blocked/findings), `TestL7AttachmentSemanticsAgreeWithWire`
  (20-cell matrix: inline state x socket traffic x TLS; the in-place
  derivation and the custom marshaler agree on every flag, reason and
  aggregate, and `rate_limited_total` stays pass-through) and
  `TestL7ApplyAttachmentSemanticsNilReceiver`.
- S3d root facade (`control/state_s3d_compat_test.go`): five top-level tests.
  `TestStateS3DRootAliases` checks `reflect.TypeOf` identity, the
  `internal/state` PkgPath, 54/8/2 field counts, the remaining root-defined
  `L7Header`/`L7Inspection*`/`L7Finding`/`L7TLS*` types, nested field types
  (`L7Status.WebSurface`, seven `*time.Time` pointers, `ActiveConnections int32`,
  `WebSurface.Servers []WebServer`, `WebPorts`/`AllPorts []int`), WebServer
  fields and bidirectional assignment; `TestStateS3DMethodSets` pins the
  value-receiver `MarshalJSON`, pointer-receiver `ApplyAttachmentSemantics`,
  1/2 exported method counts, the same set through the state spelling and the
  method-free WebSurface/WebServer; `TestStateS3DJSONParity` compares
  independently built root/state values byte-for-byte for zero, full and nine
  attachment/aggregation cases plus cross-spelling round-trips;
  `TestStateS3DWebSurfaceParity` covers zero/full/empty-lists and the WebServer
  list; `TestStateS3DAttachmentHelpersAndWire` pins `L7AttachmentFlags`
  equality between the root alias and the state helper, the exported helper /
  constant values and the wire verdict agreement.
- S3d adds 15 top-level tests in total (ten internal, five root). Existing root
  test files are unchanged except the two allowed `l7_inline_producer_test.go`
  call lines (plus its `statecore` import); all assertions stay untouched.
- Root compatibility stays covered by the unchanged
  `protection_status_test.go`, `status_core_mode_test.go`, `test_mode_test.go`,
  `xdr_sec_crit_test.go` and the state suites.
- A temporary 47-case before/after differential snapshot of
  `deriveProtectionStatus` was byte-identical after normalising the
  wall-clock-derived test-mode expiry timestamps (harness removed after use).
- `TestIdentifiersAreNotSecretLength` (`path_jail_test.go`) was mechanically
  repointed from `state.go` to `internal/state/id.go`; its assertions are
  unchanged.
- Gates: `go test -count=1 .`, `go vet ./...`,
  `go test -run '^(TestAPIContractGolden|TestArchitectureBoundaries)$' .`
  (full race/audit gates are run by the lead on ext4).

## S4a — Narrow Engine Ports (`ports.go`)

`ports.go` defines the consumer-side interfaces the Wave-3 engines need from
the State hub. They are deliberately small and reference only State-hosted DTOs
(`Event`, `XDRIncident`, `GaiaCell`, `GaiaCellsStatus`) or existing L2b types
(`evidence.Record`, `evidence.CheckpointView`, `settings.ParserCellsStatus`).
No new module import is introduced: `state` already imported `evidence` and
`settings` before this slice.

| Port | Method(s) | Root implementer (compile-pinned) |
| --- | --- | --- |
| `EventSink` | `AddEvent(Event)` | `*State` |
| `IncidentSink` | `AddIncident(XDRIncident)` | `*State` |
| `EvidenceRecorder` | `RecordEvidence(evidence.Record) error` | `*State` |
| `EvidenceGate` | `EvidenceGateCondition() (string, error)` | `*State` |
| `SensorStateSource` | `XDRSensorState() string` | `*State` |
| `CheckpointSource` | `Checkpoint() (evidence.CheckpointView, error)`; `WitnessCheckpointSigner() func([]byte) ([]byte, error)` | `*EvidenceLedger` (promoted `*evidence.Ledger` methods) |
| `CellsStatusSource` | `Status(bool) GaiaCellsStatus` | `*GaiaCellsAdapter` |
| `CellsSource` | `CellsStatusSource` + `List() ([]GaiaCell, error)` | `*GaiaCellsAdapter` |
| `ParserCellsStatusSource` | `Status() settings.ParserCellsStatus` | `*ParserCellManager` |
| `IncidentWindowSource` | `Incidents() []XDRIncident` (newest-first) | root adapter over `Snapshot().Incidents` (method shape pinned in root test) |

`ports_test.go` pins the signatures with fakes (including the two distinct
`Status` methods, which cannot share one concrete type). The root file
`state_ports_compat_test.go` asserts at compile time that `*State`,
`*EvidenceLedger`, `*GaiaCellsAdapter` and `*ParserCellManager` satisfy their
ports without wrappers. `IncidentWindowSource` is intentionally not implemented
by `*State` itself (no new `State` method and no `Snapshot` handed to Layer 3);
the root adapter shape is pinned in the test. **No behaviour, lock, route or
JSON change; 0 SCC delta expected; no engine is unblocked by this slice alone.**
