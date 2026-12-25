# `internal/httpapi`

Layer-4-Paket für die HTTP-API-Schicht von `gedefense-control` (Welle 5 + 5B: W5-S1–S8).

- **Architektur:** Layer 4 (`archRoleLayer4` in `control/arch_boundaries_test.go`). Darf ausschließlich abwärts in L1–L3 importieren, niemals Root `package main`.
- **Infrastruktur & Sicherheit:**
  - `operator_messages.go`: explizite Allowlist für Operator-sichtbare Fehlermeldungen
  - `response.go`: `WriteJSON`, `WritePublicError`, `OpaqueFaultMessage`, `APIFault`, `APIError`, `DecodeStrictJSON`
  - `rate_limit.go`: `RateLimiter`, `ReplayGuard`, `RequestIDPattern`, `RemoteIdentity`
  - `rbac_types.go`: `Role`, Step-Up-/Gateway-Claim-Verträge, kanonische kritische Pfade
  - `rbac_guard.go`: `AttemptLockout`, `NonceReplayCache`, `ParseBoundedUnix`, `IsLowerHex`
  - `rbac_crypto.go`: Credential-File-Prüfung, Direct-Step-Up-Proofs, Gateway-Claim-MAC-Verifikation
- **Handler-Familien (12/12 hinter schmalen Ports):**
  - `test_mode.go`, `undo.go`, `compliance.go`, `transactions.go`
  - `feeds.go`, `integrity.go`, `titan_styx.go`, `updates.go`
  - `kinetic.go`, `xdr.go`, `defense.go`, `permits.go`, `antispyware.go`, `metrics.go`
- **Exports / Tests:** `exports.go`, `testhooks.go`, `httpapi_test.go` (`-race` PASS).
- **Root-Rest:** `control/httpapi_compat.go` (pure Fassade), dünne `api*Host`-Adapter in `control/server_handlers_*.go` & `control/server_test_mode.go`, sowie die bewusste Kompositionswurzel (`server.go` mux, `server_handlers_middleware.go` mit Audit-Literalen, `server_handlers_web.go` mit `//go:embed web`, `server_handlers_lifecycle.go`, `server_settings.go`, `server_temporary_allowlist.go`, `clientSnapshot`/`stream` in `server_handlers_overview.go`).
