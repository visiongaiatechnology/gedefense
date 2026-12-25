// Package-main compatibility facade for control/internal/config.
//
// Configuration logic lives in the Layer-1 package internal/config. Existing
// package-main callers and tests keep their original names through the type
// aliases, constants, variables and thin wrappers below. No policy, default or
// validation logic is duplicated here; every wrapper delegates to internal/config.
package main

import (
	"net/url"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// Configuration types. Aliases (not new defined types) keep assignments,
// conversions and method sets identical to the pre-move package-main types.
type (
	Config                  = config.Config
	NodeConfig              = config.NodeConfig
	DashboardConfig         = config.DashboardConfig
	CoreConfig              = config.CoreConfig
	DefenseConfig           = config.DefenseConfig
	PolicyConfig            = config.PolicyConfig
	FeedConfig              = config.FeedConfig
	XDRConfig               = config.XDRConfig
	L7Config                = config.L7Config
	ReleaseConfig           = config.ReleaseConfig
	RuntimeConfig           = config.RuntimeConfig
	CellsConfig             = config.CellsConfig
	KineticConfig           = config.KineticConfig
	DesktopConfig           = config.DesktopConfig
	StartupSupervisorConfig = config.StartupSupervisorConfig
	AdvisoryConfig          = config.AdvisoryConfig
	TitanConfig             = config.TitanConfig
	ParserCellsConfig       = config.ParserCellsConfig
	TitanMode               = config.TitanMode
	FeedAction              = config.FeedAction
	ThreatFeedSource        = config.ThreatFeedSource
)

const (
	canonicalDashboardInternalListen = config.CanonicalDashboardInternalListen
	canonicalAccessPublicPort        = config.CanonicalAccessPublicPort
	canonicalAccessBackendTarget     = config.CanonicalAccessBackendTarget

	// Desktop status socket defaults (consumed by desktop_status_linux.go and
	// its existing tests).
	defaultDesktopSocketPath            = config.DesktopDefaultSocketPath
	defaultDesktopSocketMode            = config.DesktopDefaultSocketMode
	defaultDesktopAlertWindowSeconds    = config.DesktopDefaultAlertWindowSeconds
	defaultDesktopMaxConnectionsPerUser = config.DesktopDefaultMaxConnectionsPerUser
	defaultDesktopRateLimitPerMinute    = config.DesktopDefaultRateLimitPerMinute
	defaultDesktopRateLimitBurst        = config.DesktopDefaultRateLimitBurst

	// Cell confinement actions.
	cellActionFreeze        = config.CellActionFreeze
	cellActionRevokeNetwork = config.CellActionRevokeNetwork

	// Advisory engine modes.
	advisoryModeReport = config.AdvisoryModeReport
	advisoryModeStrict = config.AdvisoryModeStrict

	// Titan bounds and modes shared with the Titan policy compiler.
	titanMinJournalEvents = config.TitanMinJournalEvents
	titanMaxJournalEvents = config.TitanMaxJournalEvents
	titanMinJournalBytes  = config.TitanMinJournalBytes
	titanMaxJournalBytes  = config.TitanMaxJournalBytes
	titanMinFileBytes     = config.TitanMinFileBytes
	titanMaxFileBytes     = config.TitanMaxFileBytes
	titanMaxRoots         = config.TitanMaxRoots
	titanMaxPathBytes     = config.TitanMaxPathBytes

	TitanModeObserve = config.TitanModeObserve
	TitanModeContain = config.TitanModeContain
	TitanModeStrict  = config.TitanModeStrict

	// Threat-feed actions and the migrated FireHOL identifier.
	FeedActionBlock         = config.FeedActionBlock
	FeedActionCorrelateOnly = config.FeedActionCorrelateOnly
	FeedActionAnnotateOnly  = config.FeedActionAnnotateOnly
	fireholLevelOneFeedID   = config.FireholLevelOneFeedID

	// L7 rule-override and parser-cell profile bounds.
	l7RuleOverrideLimit          = config.L7RuleOverrideLimit
	parserCellsMaxProfiles       = config.ParserCellsMaxProfiles
	parserCellsMaxProfileIDBytes = config.ParserCellsMaxProfileIDBytes
)

// Package-level variables that package-main code reads directly. The slices,
// maps and feed catalogue are read-only in package main; the facade variables
// keep the original names.
var (
	// defaultDashboardTokenFile is overridden by test_isolation_test.go's init.
	// defaultConfig and loadConfig pass it explicitly to internal/config so the
	// test isolation stays effective without mutating config package state.
	defaultDashboardTokenFile = config.DefaultDashboardTokenFile

	DefaultThreatFeedSources = config.DefaultThreatFeedSources
	DefaultThreatFeeds       = config.DefaultThreatFeeds

	supportedL7RuleOverrides = config.SupportedL7RuleOverrides
	l7RuleFamilyPrefixes     = config.L7RuleFamilyPrefixes
)

// defaultConfig returns the shipped configuration with the test-isolated
// dashboard token path applied, exactly as the former package-main defaultConfig.
func defaultConfig() Config {
	cfg := config.DefaultConfig()
	cfg.Dashboard.TokenFile = defaultDashboardTokenFile
	return cfg
}

// loadConfig parses a configuration file over defaultConfig, preserving the
// package-main test-isolated token path for files that do not set token_file.
func loadConfig(path string) (Config, error) {
	return config.LoadConfigWithDefaults(path, defaultConfig())
}

func validateConfig(cfg *Config) error { return config.ValidateConfig(cfg) }

func defaultTitanConfig() TitanConfig { return config.DefaultTitanConfig() }

func validateTitanConfig(cfg *TitanConfig) error { return config.ValidateTitanConfig(cfg) }

func assignTitanConfig(cfg *Config, key, raw string) error {
	return config.AssignTitanConfig(cfg, key, raw)
}

func defaultDesktopConfig() DesktopConfig { return config.DefaultDesktopConfig() }

func defaultStartupSupervisorConfig() StartupSupervisorConfig {
	return config.DefaultStartupSupervisorConfig()
}

func defaultAdvisoryConfig() AdvisoryConfig { return config.DefaultAdvisoryConfig() }

func validateL7InlineUpstream(raw string) error { return config.ValidateL7InlineUpstream(raw) }

func parseL7InlineUpstream(raw string) (*url.URL, string, string, error) {
	return config.ParseL7InlineUpstream(raw)
}

func isSafeUnixIdentityName(value string) bool { return config.IsSafeUnixIdentityName(value) }

func validTitanMode(mode TitanMode) bool { return config.ValidTitanMode(mode) }

func normalizeTitanPaths(values []string, limit int) ([]string, error) {
	return config.NormalizeTitanPaths(values, limit)
}

func normalizeTLSAllowedPattern(pattern string) (string, error) {
	return config.NormalizeTLSAllowedPattern(pattern)
}

func normalizeTLSHostname(host string) string { return config.NormalizeTLSHostname(host) }

func parseTLSWireHostname(raw []byte) (string, bool, error) {
	return config.ParseTLSWireHostname(raw)
}

func normalizeTarget(target string) (string, error) { return config.NormalizeTarget(target) }

func validatePortList(name string, ports []uint16) error {
	return config.ValidatePortList(name, ports)
}

func parserCellProfileValid(profile string) bool { return config.ParserCellProfileValid(profile) }

func l7RuleOverrideIDAllowed(id string) bool { return config.L7RuleOverrideIDAllowed(id) }

func isL7RuleFamily(id string) bool { return config.IsL7RuleFamily(id) }
