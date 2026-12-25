# internal/contracts — Layer-1 shared vocabulary

**Purpose:** the single dependency-free place for cross-layer sentinels, neutral
event types and the narrow interfaces that let Layer-3 engines collaborate
without importing each other.

**Trust boundary:** pure data and interface declarations. Nothing here performs
I/O, parses hostile input, holds keys, or decides authorisation. The package
imports only the Go standard library and must never import another GeDefense
package (not even `pqc`).

**Current contents (Welle 1):**
- `ErrSuppressedByTestMode` — the expected-suppression sentinel for the
  time-boxed `block_without_ban` mode. `control/contracts_compat.go` keeps the
  historical `package main` name as an alias to the same error value.

**Growth rule:** add an interface here only when a concrete engine pair needs
it (for example, evidence recording when the evidence engine is extracted in
Welle 2). No speculative interfaces, no domain types without a consumer.

**Layer:** 1 (0 backward dependencies). See root `ARCHITECTURE.md` and
`control/internal/README.md`.

**Tests:** `go test ./internal/contracts ./ -run 'Contracts|SuppressedByTestMode'`
