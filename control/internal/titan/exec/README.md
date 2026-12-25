# `internal/titan/exec`

Layer-3-Paket für den GeDefense Titan Exec-Gate Plan-Compiler, Policy-Syncer, Status-Zustandsautomaten und den §3.3-Event-Wire-Parser (Welle 4 / Titan S2+S3).

- **Zweck:** Seiteneffektfreier Policy-Plan-Compiler (`CompilePolicyPlan`), fail-safe geordneter Policy-Syncer (`PolicySyncer`: `global off -> adds before deletes -> scopes set/del -> global mode`), ehrliche Status-/Capability-Zustandsmaschine (`SyncStatus`, `EnforcementUnavailable`) sowie all-or-nothing Event-Wire-Parser und `comm`-Sanitizer (`events.go`: `ParseCoreTitanExecEvents`, `DecodeComm`, `SanitizeComm`).
- **Vertrauensgrenze:** Kein eBPF-/Kernel-Code (liegt in `rust/gedefense-ebpf/src/titan_exec.rs` und `rust/gedefense-core/src/titan_exec.rs`). Spricht ausschließlich über den `PolicyCore`-Port mit dem privilegierten Core. Fehlende Paket-/FIM-Evidenz senkt Vertrauen; `STRICT` ohne vollständige Evidenz wird verweigert.
- **Abhängigkeiten (nur abwärts L1/L2):** `internal/coreipc`, `internal/settings`, `internal/state`. Keine L3-Peer-Importe, kein Root.
- **Ports (`ports.go`):** `PackageVerifier`, `BaselineLookup`, `ReadIdentityFunc`, `PlanDeps`, `PolicyCore` (+ `state.EventSink`).
- **Root-Rest:** `control/titan_exec_events.go` (Event-Bridge auf `*XDREngine`), `control/titan_integration.go` (Host-Adapter), `control/titan_exec_compat.go` (pure Fassade ohne Root-Outbound-Kanten).
- **Tests:** 27 verschobene Domänen-Tests (`plan_test.go`, `syncer_test.go`, `syncer_status_test.go`, `events_test.go`, `helpers_test.go`).
