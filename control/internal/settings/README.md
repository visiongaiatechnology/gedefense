# `control/internal/settings` — Layer 2b (Settings core)

Welle 2B extraction of the runtime-settings document, its authenticated store
and the pure per-module settings DTOs from `package main` (behaviour-preserving).

## Trust boundary / imports

- Layer 2b: imports **stdlib + Layer 1** (`config`, `secguard`, `contracts`,
  `pqc`) and **Layer 2a** (`coreipc`, `evidence`, `testmode`).
- **No** `internal/policy` (2b peer), **no** `internal/state`, **no** Layer 3
  engines (`webposture`, XDR rule engine, feed URL policy), **no** `package main`
  and no third-party module. `settings_contract_test.go` pins this allowlist.
- Engine vocabularies the validators need are injected as callbacks through
  `RuntimeHooks` (`hooks.go`); the root adapter `control/settings_adapter.go`
  registers them in `init()`. Missing hooks fail closed.

## Contents

- `RuntimeSettings` + nested module DTOs, `SettingsStore` (load, HMAC-SHA-256
  MAC, authenticated history, rollback, allowlist, temporary allowlist,
  encrypted envelope via `secguard.StorageCipher`, atomic write via
  `secguard.AtomicWriteFile`).
- `defaultRuntimeSettings`, effective-value helpers and `validateRuntimeSettings`
  for all 20 namespaces (kinetic, network, protection, xdr, l7, threat_intel,
  hardening, integrity, detection, boot_trust, policy_trust, forensics, system,
  styx, titan_exec, parser_cells, lockdown, witness, web_exposure, worker_guard,
  tls_sensor, lpe_guard, edge_proxy).
- Fabric schema registry (`fabric_schema_*`), module snapshot/decode/diff
  (`fabric_validate.go`), search + signed bundle format + import preview store
  (`fabric_surface.go`, `fabric_preview.go`), detection apply.
- `api.go`: generated exported wrappers for historical unexported helpers; the
  root facade `control/settings_compat.go` aliases/wraps them under the old
  package-main names. `store_export.go` carries the exported MAC/in-memory
  helpers used by root integration tests.

## Tests

`go test -count=1 ./internal/settings` — store lifecycle/MAC/tamper, allowlist
and temp-allowlist, validation rejects, fail-closed hooks, schema/diff/search,
bundle sign/verify/decode, preview store, module canonicalisation.

Root integration: `go test -count=1 .` (settings, fabric, l7, styx, trust,
hardening, integrity, forensics, threat-intel, detection suites) plus
`TestArchitectureBoundaries` and `TestAPIContract`.
