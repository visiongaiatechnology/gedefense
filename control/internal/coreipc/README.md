# internal/coreipc — Layer 2a VGT4 transport & wire contracts

Extracted in Welle 2A from the 23 `control/coreipc*.go` production files. This
package owns the authenticated privileged-core channel and every pure wire
DTO/parser that crossed it: VGT4 framing, HMAC-SHA-512 MAC/auth, nonce and
replay-safe request construction, `Client` (key loading, SO_PEERCRED, timeout),
plus the Strict status/event/batch parsers for StyX, TitanExec, lockdown,
hardening, BpfGuard, CredGuard, CrossView, DNS, ExecInode, KernelHooks,
Persistence, Ransom, SecCrit, SelfGuard, XdrKernel, worker guard, quarantine,
canary, trust and network/ingress/egress families.

## Trust boundary

- Layer 2a: imports **only stdlib + Layer 1** (`internal/secguard` for key file
  permissions/symlink checks). No root, settings, policy, state, evidence,
  testmode or Layer-3 imports; the architecture guard (`TestArchitectureBoundaries`)
  enforces this.
- No auth/MAC/framing/parser check was weakened. Strict bounds and closed
  vocabularies are unchanged; the package tests pin the shared VGT4 vector and
  an end-to-end authenticated round trip.
- Root policy validators that cannot move down (immutable quarantine path
  boundary, hardening sysctl catalogue, TitanExec canonical-path contract) are
  injected once via `DomainValidators` from `NewCoreClient`; a missing validator
  fails closed before any transport activity.
- A few closed ABI vocabularies (TitanExec flags/version/ceilings, lockdown
  tokens, canary type tokens) are mirrored here while their package-main
  constants still exist. `control/coreipc_compat_contract_test.go` locks both
  copies together.

## Root facade

`control/coreipc_compat*.go` keeps the historical package-main names
(`type CoreClient = coreipc.Client`, DTO aliases, const/error aliases, thin
parser wrappers) for not-yet-migrated callers/tests. Welle 5 removes it.

## Tests

`go test -count=1 ./internal/coreipc` (package tests: MAC vector, strict
response rejection, fake-core VGT4 round trip, validator injection/fail-closed,
lockdown event parser). Root wire-parser suites stay in `control/`.
