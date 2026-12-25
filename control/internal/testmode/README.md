# internal/testmode - Layer-2a test-mode policy

**Purpose:** the single home for the pure policy, validation and runtime state
of the TTL-bounded `block_without_ban` test mode: `Settings`, CIDR/TTL
validation, the `SuppressesIPBan` decision, `ProtectionSuffix`, the operator
`StatusView`, the suppression `RuntimeState` and the transition-audit
classification. Moved from `control/test_mode.go` and
`control/runtime_settings_types.go` in Welle 2A (behaviour-preserving).

**Trust boundary:** no I/O, no network, no kernel access, no settings store and
no dependency on `RuntimeSettings`, `State`, `APIServer` or
`KineticResponseEngine`. The only GeDefense import is Layer-1
`internal/config` for the canonical `NormalizeTarget`; everything else is Go
standard library. The decision is fail-closed: nil/disabled/invalid/expired
settings, unlisted targets, an unarmed source scope or a broad target never
suppress a persistent IP ban.

**Layer:** 2a (leaf infrastructure) - may import Layer 1 only and no Layer-2
peer. See root `ARCHITECTURE.md` and `control/arch_boundaries_test.go`.

**Compatibility facade:** `control/testmode_compat.go` keeps the historical
`package main` type names, constants and pure-function wrappers. Receiver
methods on `*State`, `*APIServer` and `*KineticResponseEngine` remain thin
adapters in `control/test_mode.go`.

**Tests:** `cd control && go test -count=1 ./internal/testmode` and
`go test -count=1 -run 'TestTestMode|TestLegacyRuntimeSettingsWithoutTestMode' .`
