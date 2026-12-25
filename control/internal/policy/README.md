# internal/policy — Layer 2b policy core (Welle 2B)

**Purpose:** the pure policy/trust logic extracted from the Wave-0 root package:
signed policy snapshots (`PolicyStore`, envelope/document/floor/status,
last-known-good recovery, Ed25519 pin resolution), release-manifest model and
pure sign/verify logic, response-engine core, durable security transaction
engine + reconciliation, explainability vocabulary, and the PermitV1 trust-object
model + permit-store crypto primitives.

**Trust boundary:** pure logic, types and stores only. No `internal/state`, no
Layer-3 engine, no `package main`. The PQC document signer
(`runtimePQCSigner`), the hard host self-IP guard, the offline root hybrid
signing keys, XDR types (`ProcessSample`, `XDRDecision`, `XDRIncident`), the
permit broker's XDR hooks and all settings DTOs stay in the root composition and
are connected through narrow injected interfaces/callbacks:

- `policy.DocumentCrypto` — implemented in `control/policy_compat.go` (pqc_policy.go).
- `policy.ManifestRootOps` — root hybrid sign/verify + legacy window (`release_manifest.go`).
- `policy.SelfIPGuard` / `SelfIPBanErr` — `selfIPGuardMatch` + `ErrSelfBanPrevented`
  (`response_compat.go`); a nil guard fails closed.
- `contracts.PolicyBlock` / `contracts.PolicyTrustView` — the only cross-layer DTOs.

**Imports:** stdlib + Layer 1 (`contracts`, `config`, `secguard`, `pqc`) and
Layer 2a (`evidence`, `updater`). Never `internal/settings`, `internal/state`,
`internal/coreipc`, Layer 3 or the root composition.

**Tests:** `go test -count=1 ./internal/policy` (store crypto seam, manifest
legacy/V2-window rules, response bookkeeping, transaction store/recovery,
moved root assertions). Root integration suites (`policy*`, `release*`,
`permit*`, `transactions*`, `response_engine_test.go`, `explainability_test.go`,
`pqc_policy*`, `pqc_permit*`) stay green through the compatibility facades.
