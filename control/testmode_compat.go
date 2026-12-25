// Package-main compatibility facade for control/internal/testmode.
//
// The pure test-mode policy, validation and runtime state live in the Layer-2a
// package internal/testmode (Welle 2A). Existing package-main callers and tests
// keep their historical names through the type aliases, constants and thin
// wrappers below. No policy or validation logic is duplicated here; every
// wrapper delegates to internal/testmode. Receiver methods stay in
// test_mode.go as thin adapters around State, APIServer and
// KineticResponseEngine.
package main

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// Test-mode types. Aliases (not new defined types) keep assignments, JSON
// serialization, conversions and method sets identical to the former
// package-main types, including the RuntimeSettings.TestMode field.
type (
	TestModeSettings     = testmode.Settings
	TestModeStatusView   = testmode.StatusView
	testModeRuntimeState = testmode.RuntimeState
)

const (
	testModeMaxTTL         = testmode.MaxTTL
	testModeMinIPv4Prefix  = testmode.MinIPv4Prefix
	testModeMinIPv6Prefix  = testmode.MinIPv6Prefix
	testModeMaxCIDRs       = testmode.MaxCIDRs
	testModeMaxReasonBytes = testmode.MaxReasonBytes

	testModeEventEnabled    = testmode.EventEnabled
	testModeEventSuppressed = testmode.EventSuppressed
	testModeEventExpired    = testmode.EventExpired
	testModeEventDisabled   = testmode.EventDisabled
	testModeActionKinetic   = testmode.ActionKinetic
	testModeActionXDR       = testmode.ActionXDR
	testModeCounterName     = testmode.CounterName
)

func cloneTestModeSettings(in TestModeSettings) TestModeSettings {
	return testmode.CloneSettings(in)
}

func parseTestModeExpiry(tm *TestModeSettings) (time.Time, error) {
	return testmode.ParseExpiry(tm)
}

func normalizeTestModeCIDR(raw string) (string, error) {
	return testmode.NormalizeCIDR(raw)
}

func testModeTargetAllowed(allowedCIDRs []string, target string) bool {
	return testmode.TargetAllowed(allowedCIDRs, target)
}

// testModeSuppressesIPBan keeps the historical package-main signature: the
// caller passes the full RuntimeSettings snapshot and the facade extracts the
// test-mode namespace before delegating to the pure decision function.
func testModeSuppressesIPBan(settings RuntimeSettings, target string, source string, now time.Time) (bool, string) {
	return testmode.SuppressesIPBan(settings.TestMode, target, source, now)
}

// testModeProtectionSuffix keeps the historical package-main signature for
// deriveProtectionStatus and the existing tests.
func testModeProtectionSuffix(settings RuntimeSettings, now time.Time) string {
	return testmode.ProtectionSuffix(settings.TestMode, now)
}

func validateTestModeSettings(settings *TestModeSettings, now time.Time, allowExpired bool) error {
	return testmode.ValidateSettings(settings, now, allowExpired)
}
