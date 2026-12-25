# internal/config — Layer-1 configuration core

**Purpose:** the single home for the GeDefense control-plane configuration:
types, shipped defaults, the TOML-like parser, canonicalization and validation.
Moved verbatim from `control/config*.go` in Welle 1 (behaviour-preserving).

**Trust boundary:** Layer 1, zero third-party dependencies (Go standard library
only) and no imports of any other GeDefense package. `LoadConfig` parses an
operator-owned configuration file over `DefaultConfig`, rejects unknown
sections/keys and then runs `ValidateConfig`; it performs no network, kernel or
secret-file I/O. Paths are checked, never opened, during validation. Callers in
later layers may import this package; this package must never import them.

**Entry points:** `DefaultConfig`, `LoadConfig(path)`,
`LoadConfigWithDefaults(path, defaults)`, `ValidateConfig`,
`ValidateTitanConfig`, `AssignTitanConfig`, `ParseL7InlineUpstream` /
`ValidateL7InlineUpstream`, and `Default{Titan,Desktop,StartupSupervisor,Advisory}Config`.

**Config-adjacent symbols moved with their validators (single source of truth):**
- Titan modes/bounds and path normalizer (`TitanMode`, `ValidTitanMode`, `NormalizeTitanPaths`).
- Feed catalogue and actions (`FeedAction`, `ThreatFeedSource`, `DefaultThreatFeedSources`, `DefaultThreatFeeds`).
- L7 enforce-rule allowlist (`SupportedL7RuleOverrides`, `IsL7RuleFamily`, `L7RuleOverrideLimit`).
- TLS allowed-domain/hostname normalization (`NormalizeTLSAllowedPattern`, `ParseTLSWireHostname`).
- Shared validators `NormalizeTarget`, `ValidatePortList`, `IsSafeUnixIdentityName`,
  parser-cell profile rules and the `L7Config.InlineHealthyOrConfigured` method.
- Desktop socket defaults, startup-supervisor defaults and advisory modes/defaults.

**Compatibility facade:** `control/config_compat.go` re-exports the historical
`package main` names as type aliases, constants, read-only variables and thin
wrappers. It holds no logic; the test-isolated dashboard token path is passed
to `LoadConfigWithDefaults` without mutating this package.

**Layer:** 1 (0 backward dependencies). See root `ARCHITECTURE.md`.

**Tests:** `cd control && go test -count=1 ./internal/config` and
`go test -count=1 -run 'ConfigCompat|LoadConfig|TitanPolicy|AdvisoryConfig' .`
