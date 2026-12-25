# internal/parsercells — Layer 3 ParserCells engine (manager, kernel, supervision, VGT5 client)

The package owns the ParserCells engine between the control-plane composition root
and the privileged `gedefense-cell-helper`. It reached its current shape in two
steps:

- **Welle 3A** extracted the authenticated **VGT5 client**, command codec and
  bounded payload/list parser from `control/parser_cells_client.go` and split it
  into `client.go` (wire DTOs/config/client request), `client_transport.go` (Unix
  dial, `SO_PEERCRED`, bounded round trip, `SCM_RIGHTS`, fd cleanup),
  `client_frame.go` (response authentication, closed error set, MAC,
  protocol-error constructor), `client_codec.go` and `client_payload.go`.
- **Welle 3D-4 (S4e)** moved the **lifecycle manager**, its **operations** and
  the **host-layer kernel** and **supervision** out of the root composition
  package: `manager.go` (admission, lifecycle state machine, TTL watchdog
  scheduling), `manager_ops.go` (evidence-first burn/incident destruction,
  freeze/unfreeze, export download/import), `kernel.go` (BPF-LSM/StyX/Titan
  host layers and re-assert) and `supervision.go` (health/epoch polling, ledger
  reconciliation, TTL deadline handling, staged-input validation) are now in
  this package. `ports.go` and `aliases.go` add the narrow dependency ports and
  the historical-name aliases the moved bodies and audit anchors use.

All engine files stay within the 500-line rule. The client core remains
stdlib-only; the engine imports only Layers 1-2 (`internal/config`,
`internal/coreipc`, `internal/evidence`, `internal/settings`, `internal/state`).

## Package files (production)

| File | Role |
| --- | --- |
| `client.go`, `client_transport.go`, `client_frame.go`, `client_codec.go`, `client_payload.go` | VGT5 client for `gedefense-cell-helper`: Unix-socket transport, HMAC-SHA-512 framing, capability negotiation, closed command codec, all-or-nothing payload/list parser, `SCM_RIGHTS` export reads; `ClientConfig` is the narrow bootstrap input (Socket, KeyPath, RequestTimeout, PeerUID) |
| `ports.go` | `StatePort` (composition of `state.EventSink` + `state.EvidenceRecorder` + `state.EvidenceGate`), `ExportScanner`/`ExportScanResult`, `HostFacts`, `Ports{State, Settings, Kernel, Airlock, Client, Now}` |
| `aliases.go` | local aliases/wrappers for the historical root names (config/settings DTOs, `Event`/`EvidenceRecord`, client DTOs/sentinels, coreipc TITAN/Cell-LSM vocabulary), `randomID`, `newParserCellClient`, exported parity constants (`LayerUnavailable`, `StateIsolated`, `StateBurned`, `TitanExecPathBPFLSM`, `TitanExecLSMActive`) |
| `manager.go` | constants, `parserCellStagedInput`, `ParserCellManager`, `NewParserCellManager(cfg, Ports)`, `Configure`, `Run`, `refresh`, `Status`, `StageInput`, `Create` (the single evidence-gate call lives here) |
| `manager_ops.go` | `Burn`, `BurnForIncident` (CellGuard/lockdown dispatch), `burnCell` (evidence-first), `Freeze`/`Unfreeze`, `ExportDownload`, `Cell`, bounded export import, import write/read-back helpers |
| `kernel.go` | `parserCellKernelCore`, `parserCellKernel` (`ParserCellKernel` alias), `NewParserCellKernel(core, settings, facts)`, `Availability`, `Apply`, `Remove`, `Reassert`, host-layer admission helper |
| `supervision.go` | `reconcile`, adoption/re-assert, `health`, helper failure detection, capability refresh, staged-input validation, TTL watchdog and late-cell handling |

## Ports and decoupling (Welle 3D-4)

`ParserCellManager` no longer holds a `*State` or an `*AirlockInspector`. Its
former field surface is injected through `Ports`:

```go
type StatePort interface {
	state.EventSink
	state.EvidenceRecorder
	state.EvidenceGate
}

type ExportScanner interface {
	ScanExport(filename string, data []byte) (ExportScanResult, error)
}

type HostFacts struct{ HasBPFLSM bool }

type Ports struct {
	State    StatePort
	Settings *settings.SettingsStore
	Kernel   *ParserCellKernel
	Airlock  ExportScanner
	Client   Transport
	Now      func() time.Time
}
```

- **State:** `*State` (root) satisfies `StatePort` directly. `Ports.State == nil`
  keeps the old `state == nil` semantics (no events, no evidence, no gate check).
  The evidence/event function fields stay as before and are filled from the port:
  `manager.evidence = ports.State.RecordEvidence`, `manager.addEvent =
  ports.State.AddEvent`. The **only** evidence-gate call is
  `m.state.EvidenceGateCondition()` in `Create`; it runs before profile/capability
  checks and outside `m.mu`. Burn/TTL paths never consult the gate and keep
  running when evidence commit fails.
- **Airlock:** only `InspectBytes` was ever used by the import path. The root
  adapter `parserCellAirlockScanner` in `control/main_wire.go` maps it to
  `ExportScanner`; it is installed only when `xdr.Airlock() != nil`. A nil port
  keeps the literal scan `"airlock-unavailable"`; a scanner error keeps
  `"airlock-error"` and the `IsClean`/`Sanitized`/`ThreatType` mapping is
  unchanged (`clean`, `sanitized`, `untrusted:<token>`).
- **Host facts:** the kernel reads only `HasBPFLSM`. The root closure in
  `control/main_wire.go` maps `DetectPlatformCapabilities("").HasBPFLSM`; a nil
  facts source is fail-closed (`HostFacts{}` → `HasBPFLSM=false`). The kernel-side
  Titan constants `titanExecPathBPFLSM = "bpf-lsm"` and `titanExecLSMActive =
  "active"` are local mirrors pinned against the root copies in
  `parser_cells_compat_test.go`.
- **Kernel core:** `NewParserCellKernel(core *coreipc.Client, settings, facts)`
  hides a nil `*coreipc.Client` behind a nil interface exactly like before.
- **Client:** `Ports.Client` is test injection only (`nil` builds the VGT5 client
  from `cfg`); the three client methods used by the manager stay behind the
  existing `Transport` interface.
- **No typed nil:** `Ports` fields are untyped nil when absent. Never pass
  `(*State)(nil)` as `StatePort` or a wrapper around a nil `*AirlockInspector` as
  `ExportScanner` — the root wiring guards the Airlock case explicitly.

### Lock / ordering invariants (unchanged)

- `Status()` holds `m.mu`, is a purely local projection and never calls the State
  port, helper or core. `Snapshot` releases the State lock before it calls
  `Status()`.
- `Create`: gate call before `m.mu`; helper/core I/O and kernel calls outside the
  lock; evidence/events never under `m.mu`.
- `burnCell`: `m.evidence(EvidenceRecord{...})` after unlock and **before**
  `client.Burn`; evidence error → critical event `cells.parser.evidence_unavailable`
  and the burn still runs. TTL burn intent and incident burn keep the same
  evidence-first order.
- `reconcile` / `health` / `refreshCapabilities` / export import perform their
  blocking I/O outside `m.mu`, as before.

## Root remainder (intentional)

The following stay in `package main`:

- `parser_cells_api.go` and the `/api/v1/parser-cells*` routes — HTTP
  API/status/list/open/burn/freeze/unfreeze/export. The handler uses the root
  `ParserCellManager` alias and the three compatibility constants; it is
  unchanged.
- `parser_cells_compat.go` — **pure aliases only** (`ParserCellManager`,
  `parserCellLayerUnavailable`, `parserCellStateIsolated`,
  `parserCellStateBurned`) with **zero root outbound edges**; no `*State` or
  `*AirlockInspector` wrapper lives here (that would pull the facade into the
  largest root SCC).
- `main_wire.go` — the only production construction site:
  `parsercells.NewParserCellManager(cfg.ParserCells, parsercells.Ports{...})`,
  `parsercells.NewParserCellKernel(core, settings, hostFactsClosure)` and the
  `parserCellAirlockScanner` adapter.
- `xdr.go` — narrow engine-local `parserCellsRuntime` interface
  (`Configure`/`Run`/`Status`); the correlator, lineage and S12 report are
  unchanged.
- `tuf_shadow.go` — `SandboxShadowParseFeed(m *ParserCellManager, raw []byte,
  maxEntries int, maxBytes int64)` is now a free root function (the former method
  on a root type cannot survive the move; it has no callers). `TUFShadowFeedDocument`
  and `newTUFError` stay root.
- `state.go` / `state_metrics.go` — `State.parserCells *ParserCellManager`
  (root alias → L3; one-directional, no mutual pointer), `AttachParserCells`,
  `ParserCells()` and the snapshot `state.ParserCellsStatusSource` port are
  unchanged.
- `lockdown_phases.go` — `runParserCellPhase` still calls `Status()` +
  `BurnForIncident(...)`; the manager keeps satisfying the future lockdown port
  and `gaiacells.ParserCellsBurner` structurally.
- `parser_cells_client_compat.go`, `settings_compat.go`, `config_compat.go` —
  unchanged historical facades.

`parser_cells_manager.go`, `parser_cells_manager_ops.go`,
`parser_cells_kernel.go` and `parser_cells_supervision.go` no longer exist in
the root; their tests moved to this package (see Tests).

## Trust boundary

- The control plane is unprivileged; every action is one authenticated text
  request to the root helper over a Unix stream socket. The client sets
  `SOCK_CLOEXEC` and receive/send timeouts and requires the helper's
  `SO_PEERCRED` uid to equal `ClientConfig.PeerUID` (shipped value `0`; a
  negative value is the documented local-test-rig escape hatch only).
- Request tag `VGT5`, response tag `VGT5R`; fields are separated by `0x1f` and
  the payload is canonical base64url without padding. The MAC is
  HMAC-SHA-512 over the versioned domain `VGT-GEDEFENSE-CELL-MAC-V2\x00` plus
  the exact frame bytes (no undomained HMAC fallback). Every request carries a
  fresh 64-bit random id and a Unix timestamp inside the ±30 s helper window;
  the response must echo the id, authenticate, decode canonically and carry no
  trailing data or stray frame.
- Hard bounds: request line 8 KiB, response/payload 64 KiB, 24 payload fields,
  4096-byte values, 64 list cells, 32-byte key, 64 profile ids, 16 profiles.
  The key file must be a regular non-symlink file with no world permissions and
  exactly 32 bytes.
- `SCM_RIGHTS` is accepted for `CELL_EXPORT_READ` only, and exactly one
  descriptor: it is marked `FD_CLOEXEC`, `Fstat`-checked as a regular file and
  size-checked against the authenticated metadata before the caller owns it.
  Zero or multiple descriptors, or a descriptor on any other command, fail
  closed.
- Failure classes are distinct sentinels: `ErrRuntimeUnavailable` (capability
  missing / unreachable helper / unsupported ABI), `ErrProtocol` (malformed or
  hostile frame) and `ErrPeer` (uid mismatch). The closed helper error set
  (`bad-request`, `bad-mac`, `stale`, `replay`, …) is the only code vocabulary
  accepted; unknown codes are protocol violations.
- No security check, bound, charset or error classification was weakened during
  the extractions: the manager keeps O_NOFOLLOW/O_EXCL, exact 0640 modes, owner
  checks, bounded reads, SHA-256 read-back, evidence-before-burn and the
  host-layer admission gate; the root client/API tests stay unchanged and the
  internal tests pin the moved behavior.

## Imports / architecture

- **Client core (Welle 3A):** stdlib only — `bytes`, `crypto/hmac`,
  `crypto/rand`, `crypto/sha512`, `encoding/base64`, `encoding/hex`, `errors`,
  `fmt`, `os`, `strconv`, `strings`, `syscall`, `time`.
- **Engine (Welle 3D-4):** `internal/config` (L1), `internal/coreipc` (L2a),
  `internal/evidence` (L2a), `internal/settings` (L2b), `internal/state` (L2c);
  no root, no Layer-3 peer, no `secguard`/`capture`/`policy`/`gaiacells` import.
- `internal/parsercells` is classified as Layer 3 in
  `control/arch_boundaries_test.go`. `TestArchitectureBoundaries` must report
  0 violations, `packages=29 (layer3=12)` and the five engine edges
  (`parsercells → config/coreipc/evidence/settings/state`).
- Because the client core does not import settings/config, `ABI`,
  `MaxConcurrentCap`, `MaxInputBytesCap`, `MaxExportBytesCap`, `MaxTTLSeconds`,
  `MaxProfiles`, `MaxProfileIDBytes`, `ErrorMaxBytes` and `ProfileValid` mirror
  the root settings/config values. `control/parser_cells_client_compat_test.go`
  locks both copies together; drift fails the root suite.
- Linux/Unix syscall primitives in the client: `SO_PEERCRED`, `Recvmsg`,
  `MSG_CMSG_CLOEXEC`, `ParseSocketControlMessage`, `ParseUnixRights`,
  `Fstat`, `F_SETFD`; the manager/import path uses `O_NOFOLLOW`, `O_EXCL`,
  `fchmod`/`chmod`, `fsync` and owner/mode read-back.

## Exported surface

### VGT5 client (old root name → new name)

| Area | Exported in `internal/parsercells` |
| --- | --- |
| Client | `Client`, `ClientConfig`, `NewClient`, `(*Client).SetClock`, `Transport`, methods `Capabilities`, `Create`, `Prepare`, `Start`, `List`, `Freeze`, `Unfreeze`, `Burn`, `ExportRead`, `Health` |
| Wire DTOs | `Capabilities`, `CreateRequest`, `CreateResult`, `Remote`, `BurnResult`, `Health`, `ExportMeta`, `Error` (`Code`), `ErrorCode` |
| Key/sentinel | `LoadKey`, `ErrRuntimeUnavailable`, `ErrProtocol`, `ErrPeer`, `ProtocolError` |
| Payload codec | `BuildPayload`, `ParsePayload`, `ParseList`, `PayloadKeyValid`, `PayloadValueValid`, `StateValid`, `ProfileValid`, `ProfileList`, `Token` |
| Response/codec | `ParseResponse`, `ParseError`, `ParseCapabilitiesPayload`, `CommandValid`, `MAC` |
| Constants | `RequestMaxBytes`, `ResponseMaxBytes`, `FrameTag`, `ResponseTag`, `MACDomainV2`, `FieldSep`, `MaxFields`, `MaxValueBytes`, `MaxListCells`, `KeyBytes`, `IDBytes`, `TimestampSkewSeconds`, `CommandCreate`, `CommandPrepare`, `CommandStart`, `CommandExportRead`, `CreateMaxRSSBytes`, `CreateMaxPIDs`, `ABI`, `MaxConcurrentCap`, `MaxInputBytesCap`, `MaxExportBytesCap`, `MaxTTLSeconds`, `MaxProfiles`, `MaxProfileIDBytes`, `ErrorMaxBytes` |

### Engine (Welle 3D-4)

| Area | Exported in `internal/parsercells` |
| --- | --- |
| Manager | `ParserCellManager`, `NewParserCellManager(cfg, Ports)`, `Configure`, `Run`, `Status`, `StageInput`, `Create`, `Burn`, `BurnForIncident`, `Freeze`, `Unfreeze`, `Cell`, `ExportDownload` |
| Ports | `StatePort`, `ExportScanner`, `ExportScanResult` (`IsClean`, `Sanitized`, `ThreatType`), `HostFacts` (`HasBPFLSM`), `Ports{State, Settings, Kernel, Airlock, Client, Now}` |
| Kernel | `ParserCellKernel` (alias of the unexported `parserCellKernel`), `NewParserCellKernel(core, settings, facts)` |
| Parity constants | `LayerUnavailable`, `StateIsolated`, `StateBurned`, `TitanExecPathBPFLSM`, `TitanExecLSMActive` |

Historical root names (`parserCellKernel`, `parserCellState*`, `parserCellKind*`,
`parserCellStagedInput`, …) stay as unexported names inside this package where
the moved code and audit anchors spell them; the root facade only re-exports the
three constants the unchanged API/tests use.

## Audit anchor map

`scripts/audit/05_rust_core_and_wire.sh` reads the old paths through its
`internal/parsercells` fallback: `parser_cells_client*` (Welle 3A) and
`parser_cells_manager*` / `parser_cells_kernel*` / `parser_cells_supervision*`
(Welle 3D-4) all resolve to the concatenated non-test `.go` files of this
package. `parser_cells_settings*` keeps using the settings fallback;
`parser_cells_api.go` stays root and is read directly.

Anchors that changed with the moves, and where they now live:

| Old anchor | New location / text |
| --- | --- |
| `state.RecordEvidence` | `manager.go`: `ports.State.RecordEvidence` (+ `StatePort`, `state.EvidenceGate`, `state.EvidenceRecorder`, `state.EventSink` in `ports.go`) |
| `type ParserCellManager struct {` | `manager.go` (unchanged text) |
| `parserCellKindBurnIntent  = "cells.parser.burn.intent"` | `manager.go` (unchanged text) |
| `Helper: "disabled"`, `capability-missing`, `parserCellStateBurned` | `manager.go` (unchanged) |
| `m.evidence(EvidenceRecord{Severity: "high", Kind: kind` | `manager_ops.go` (unchanged) |
| `m.cfg.ImportsDir`, `durable copy is written to the control-owned parser-imports root`, `No stored claim without the mandatory evidence record` | `manager_ops.go` (unchanged) |
| `parserCellLayerUnavailable + ":bpf-lsm-inactive"` / `":styx-disabled"` | `kernel.go` (unchanged) |
| `func (k *parserCellKernel) Reassert(settings RuntimeSettings, active []uint64)` | `kernel.go` (unchanged) |
| `m.kernel.Reassert(m.runtimeSettings(), activeCgroups)` | `supervision.go` (unchanged) |
| `parserCellFrameTag = "VGT5"` / `parserCellResponseTag = "VGT5R"` / `parserCellTimestampSkewSecs = 30` | `client.go`: `FrameTag`, `ResponseTag`, `TimestampSkewSeconds` (unchanged since Welle 3A) |
| `ErrParserCellsRuntimeUnavailable` / `ErrParserCellsPeer` | `client.go`: `ErrRuntimeUnavailable` / `ErrPeer` (root facade keeps old aliases) |
| `len(fds) == 1 && command != parserCellCommandExportRead` | `client.go`: `len(fds) == 1 && command != CommandExportRead` |
| `parserCellCloseFDs` | `client_transport.go`: `closeFDs` |
| `parserCellRoundTrip` / `parserCellRights` / `parserCellMAC` / `parseParserCellResponse` / `parseParserCellError` / `parserCellProtocol` | `client_transport.go`: `roundTrip`, `parseRights`; `client_frame.go`: `MAC`, `ParseResponse`, `ParseError`, `ProtocolError` |
| `parseParserCellCapabilitiesPayload` | `client_codec.go`: `ParseCapabilitiesPayload` |
| `parserCellResponseMaxBytes` / `parserCellRequestMaxBytes` | `client.go`: `ResponseMaxBytes` / `RequestMaxBytes` |
| `parserCellMACDomainV2` | `client.go`: `MACDomainV2` |

Unchanged anchors still present: `syscall.SO_PEERCRED`, `syscall.Recvmsg`,
`syscall.ParseUnixRights`, `syscall.CmsgSpace`, `"capability-missing"`,
`"sandbox-unavailable"`, `"export-overflow"`, the eight `/api/v1/parser-cells*`
routes in `server.go`, `request.Confirm != "BURN "+uuid`, `Content-Disposition`,
`X-Content-Type-Options`, `"nosniff"`, `parserCellInputBodyLimit int64 = 12 << 20`,
`manager.BurnForIncident(cgroupID, score, incidentID,` in `internal/gaiacells`.

## Tests

```bash
cd control
go test -count=1 ./internal/parsercells
go test -race -count=1 ./internal/parsercells
go test -count=1 -run 'ParserCell|ParserCells|SecurityFuzz|TUFShadow|XDREngine|Lockdown|StatePort|CellsCompat' .
go test -count=1 ./...
go vet ./...
```

Internal (moved with the engine, 23 tests + new port tests; every file ≤500
lines): `manager_fixture_test.go` (StatePort fake, settings store, fixture),
`manager_test.go` (12 manager tests), `kernel_test.go` (7 kernel/host-layer
tests), `supervision_test.go` (4 export/adoption tests), `fake_helper_test.go`
(manager fake helper speaking the real VGT5 wire protocol), `test_aliases_test.go`
+ `testmain_test.go` (historical test names and deterministic settings hooks),
`ports_test.go` (gate only on Create, evidence failure does not block burn,
ExportScanner mapping, nil Ports/HostFacts, local Status while the State port is
locked). `parser_cells_manager_test.go` was split into
`manager_fixture_test.go` + `manager_test.go`; all 23 moved test names and
assertions are preserved.

Root (unchanged or fixture-only): `parser_cells_api_test.go` (7 tests; fixture
now wires `parsercells.Ports`), `parser_cells_client_compat_test.go`,
`parser_cells_client_fake_test.go`, `parser_cells_client_start_test.go`,
`parser_cells_client_test.go`, `parser_cells_mac_v2_test.go`,
`parser_cells_settings_test.go`, `security_fuzz_test.go` (ParserCell fuzz),
`state_ports_compat_test.go`, `cells_compat_test.go`, `v6_autoarm_test.go`;
`lockdown_engine_test.go` and `xdr_sec_crit_test.go` only adapted their parser
cell fixture (real manager + fake helper / three-method runtime fake). New:
`parser_cells_compat_test.go` (port pins, alias/constant parity, Airlock adapter
mapping, free `SandboxShadowParseFeed` signature). Root client tests and the
root fake helper are byte-identical to the pre-move state.
