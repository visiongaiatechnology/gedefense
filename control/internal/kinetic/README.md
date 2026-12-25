# `control/internal/kinetic` — Kinetic-Detektor/Response/XDR-Kontext (Welle 4 / W4-K1+K2+K3a)

**Layer:** L3 (Domain Engine). **Stand:** 2026-12-24, Branch `refactor/v7-modularization`, Basis `da30e8e` + W4-K1-Arbeitsbaum + W4-K2/K3a-Arbeitsbaum.
**Importe:** nur Go-Standardbibliothek plus L1/L2: `internal/config` (`Config`/`KineticConfig`), `internal/contracts` (`PolicyBlock`, `ErrSuppressedByTestMode`), `internal/evidence` (`Record`), `internal/settings` (`KineticRuntimeSettings`/`NetworkRuntimeSettings`), `internal/state` (`Event`, `XDRIncident`, `AttackStoryNode`, `KineticTelemetry`, Coverage-DTOs) und `internal/testmode` (`Settings`, `SuppressesIPBan`, `EventSuppressed`, `ActionKinetic`). Kein Root (`package main`), kein L3-Peer, kein Kernel-/Netlink-/Core-IPC-Aufruf, keine XDR-Correlator-/Release-/StyX-/Policy-Implementierung.

## Umfang

- **K1 (Detektor/Telemetrie):** `kinetic_types.go`, `kinetic_rules.go`, `kinetic_cache.go`, `kinetic_engine.go`, `kinetic_eval.go`, `kinetic_live.go`, `kinetic_probes.go` → `types.go`, `rules.go`, `cache.go`, `engine.go` + `engine_sweep.go`, `eval.go`, `live.go` + `aggregate.go`, `ingest.go` + `l7_signals.go`.
- **K2 (Response):** `kinetic_response.go` + `(*KineticResponseEngine).recordTestModeSuppression` aus `test_mode.go` → `response.go`, `response_execute.go`, `response_commit.go`, `response_testmode.go`. Gates 0–8, `r.mu → State.mu`-Reihenfolge, Self-IP-Gate 0.5 vor Allowlist/Token/Reputation, Test-Mode-Suppression, OBS-01, Overlap-Merge, Core-Compensation, Evidence/Telemetrie und der `CommitAppliedState`-Export sind 1:1 erhalten. `ErrSelfBanPrevented` und `SelfBanSourceKinetic` sind hier kanonisch; der Root-Guard aliasiert beide.
- **K3a (XDR-Kontext):** `kinetic_xdr_context.go` → `procnet.go` (read-only `/proc/net`-Parser, Service-/MITRE-Auflösung) + `xdr_context.go` (`XDRContext`, `XDRContextSink`, 5-min-Dedupe/Cap 4096, Incident-/Story-/Metadata-Felder 1:1). Die Root-Datei ist gelöscht; die XDR-Correlator-/Incident-/Event-Ring-Implementierung bleibt im Root.
- **K3b (Runtime-Loop):** bewusst **nicht** in Welle 4; `kinetic_runtime.go`, Handler, Wiring und der Self-IP-Guard bleiben Root/Welle 5.

Alle Produktionsdateien sind ≤500 Z.; die ehemaligen Root-Dateien sind entfernt, der Root-Rest ist nur die Kompatibilitätsfassade, der State-Adapter, die XDR-Sink-Methoden und die minimale Runtime-Verdrahtung.

## Ports und Signale

- `StatePort` (4 Methoden, unverändert): `AddEvent`, `BlocksSnapshot`, `KineticTelemetry`, `UpdateKineticTelemetry`.
- `ResponseHost` = `ResponseStatePort` (7 Methoden: `KineticResponseReadiness`, `BlockByTarget`, `AddBlockAt`, `RestoreBlock`, `RemoveBlockByID`, `RecordEvidence`, `UpdateKineticTelemetry`) + `ResponseAuditPort` (7 Methoden: `AddIncident`, `KineticResponseTestMode`, `ReconcileKineticTestModeExpiry`, `NoteKineticTestModeSuppression`, `RecordKineticTestModeAudit`, `KineticHostSelfIPMatch`, `RecordKineticSelfBanPrevented`). `*State` erfüllt ihn über die bestehenden Methoden plus 7 dünne Adapter in `control/state.go`; `StatePort` wurde **nicht** erweitert.
- `BlockCore { Add, Delete }` + optionale `AdditiveContainmentCore { ContainAdd, ContainDelete }`; `AddContainment`/`DeleteContainment` bevorzugen die additive Familie und fallen auf `Add`/`Delete` zurück. `*CoreClient` und `mockNetworkBlockCore` erfüllen `BlockCore`; der Root übergibt ein typisiertes Nil nur als untypisiertes `nil` (Server-Guard).
- `XDRContextSink` (3 Methoden: `IngestKineticAttackNode`, `AppendXDRIncident`, `AddXDRKineticEvent`), `XDRBatchBlock { RuleID, Target }`, `XDRContext`/`NewXDRContext`. `*XDREngine` erfüllt den Sink über 3 Methoden in `control/xdr_correlator.go`; `kineticContextMu/Seen` leben jetzt in `XDRContext` (Lock nie über `/proc/net`/XDR-Aufrufe gehalten).
- `ThreatMatcher { ContainsString(string) bool }`, `TLSHelloSummary`, `SignalFinding` unverändert aus K1.
- Root-Fassade: `control/kinetic_compat.go` bleibt **pure** (0 Root-Outbound; Alias-Anker A für die 7 State-DTOs), erweitert um 3 Response-Typ-Aliase, 9 Error-Vars und den Response-Konstruktor. `ErrSelfBanPrevented` ist eine Identität über `kinetic` ↔ Root-Guard ↔ XDR; `ErrSuppressedByTestMode` bleibt der `contracts`-Sentinel.

## Seams und Tests

- Produktions-Seams: `(*KineticEngine).EventCapacity()`, `(*KineticResponseEngine).CommitAppliedState`; Exporte: `KineticConfigFromRuntime`, `ParseKineticWindow`, `AggregateKineticSubnets/Rules/Ports`, `KineticDecisions`, `SourceRetention`, `SourceBlockedWithFeeds`, `GenerateEventID`, `AddContainment/DeleteContainment`.
- Test-Seams: `PushEventForTest`, `TrackedL7BlockWindows`, `ConfigForTest`, `TokensForTest`, `SetRateLimitForTest`, `TargetReputationForTest`, `SetTargetReputationForTest`, `ReputationLenForTest`, `SetProcNetRootForTest` (Prozess-global; Tests sequenziell). Keine HTTP-/Netz-Exposition.
- Intern (11 Top-Level-Tests): `cache_test.go` (1), `live_test.go` (1), `soak_test.go` (2), `ports_test.go` (4), `response_ports_test.go` (1 BlockCore-Fallback), `xdr_context_test.go` (2 Batch-/Dedupe-/Nil-Sink-Pins), `helpers_test.go` (Fake). Root behält alle 79 `kinetic*`-Tests; 4 Root-Dateien nur an Seams/Call-Sites angepasst, K3a nur `m51_m52_m13_test.go` (Fixture/3 Aufrufe), 0 Tests gelöscht oder verschoben.

## Root-Rest (bewusst nicht K2/K3a)

`kinetic_runtime.go` (Loop/Core-Drain/Policy-Persist, K3b/Welle 5), `server_handlers_kinetic.go` (HTTP), Self-IP-Guard-Implementierung (`self_ip_guard.go` samt `selfIpAudit`-Pfad), `response_compat.go`/`internal/policy`-ResponseEngine, State-/Core-/Evidence-/Release-/Geo-/Overview-Wiring, XDR-Correlator und DAG. `kinetic_xdr_context.go` und `kinetic_response.go` existieren im Root nicht mehr.
