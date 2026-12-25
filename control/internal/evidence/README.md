# internal/evidence — Layer-2a evidence core (Welle 2A)

**Purpose:** the pure evidence core extracted from the Wave-0 `package main` root:
append-only hash-chained ledger v2 (`Ledger`/`Record`), ML-DSA-87 V2 records with
the V1 Ed25519 dual-verify window, authenticated checkpoints/watermarks, bounded
startup and incremental verification, durable batch commit and crash recovery,
status/query views, deterministic gzip archives, rotation core and archive
retention, plus the per-record chain verification.

**Trust boundary:** owns the evidence chain, its authenticated `.head`
checkpoint, the encrypted bridge key reference and rotation markers. It never
reads policy/state, never emits audit events, never decides enforcement, and
never logs key or record content. Imports only the Go standard library,
`internal/secguard` and `pqc` (Layer 1). It never imports `package main`, the
settings/policy/state layers or Layer 3. The runtime ML-DSA-87 key facade and the
build version are injected through `Options` (the composition root owns both).

**Contents:**
- `ledger.go`, `new.go` — `Ledger`, `Options`, `NewLedger`, `Append`, `Verify`,
  `VerifyIncremental`, budgets, quarantine, constructor and bounded startup.
- `ledger_crypto.go`, `record_verify.go` — Ed25519 key load, canonical payload,
  hash chain, checkpoint read/write/verify, chain walk, bounded tail verify.
- `ledger_query.go` — `Status`, `Checkpoint`/`Head`, `PublicKey`,
  `PublicKeyFingerprint`, witness signer callback, `Recent`, `Healthy`, watermark.
- `batch.go`, `batch_recovery.go` — `AppendBatch` and multi-record crash tails.
- `pqc.go` — `PQCSigner` seam, dual verifier, V1/V2 dispatch, downgrade rules.
- `archive_gzip.go`, `rotation.go`, `rotation_recovery.go`, `retention.go` —
  gzip archives, rotation/marker core, interrupted-rotation recovery, retention.
- `helpers.go`, `settings.go`, `export.go` — local recovery helpers, neutral
  `FabricSettings` DTO and the narrow exported bridge for the root facade.

**Compatibility:** `control/evidence_compat.go` keeps type aliases and thin
`EvidenceLedger` root wrapper (`ApplyPolicy`/`Policy` adapters, archive and
retention wrappers); `control/evidence_adapter_state.go` holds
`maybeRotateStateEvidenceLedger`, `control/evidence_batch.go` holds
`State.RecordEvidenceBatch`, `control/pqc_evidence.go` injects the real runtime
PQC signer. Forensics (`forensics*.go`) and `chronos_fim.go` remain root for now.
**Tests:** `go test -count=1 ./internal/evidence` (moved pure ledger/rotation/
archive/retention/verification suites); root PQC/witness/state integration tests
stay in `control/*_test.go`.
