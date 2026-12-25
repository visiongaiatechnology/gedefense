// Root-side helpers for the compatibility facade. The test-facing store
// constructors and the cross-layer contract accessors delegate to
// internal/settings; nothing is reimplemented here.
package main

import "github.com/visiongaiatechnology/gedefense/control/internal/settings"

// Exported aliases for the policy-view / plan types whose historical root names
// were unexported. The historical lowercase aliases live in settings_compat.go.
type (
	QuarantinePolicy    = settings.QuarantinePolicy
	CasePolicy          = settings.CasePolicy
	FIMPolicy           = settings.FIMPolicy
	ChronosPolicy       = settings.ChronosPolicy
	PackagePolicy       = settings.PackagePolicy
	BootTrustPolicy     = settings.BootTrustPolicy
	HardeningThresholds = settings.HardeningThresholds
	StyxCellPlan        = settings.StyxCellPlan
	StyxAllowPlan       = settings.StyxAllowPlan
	StyxResolverPlan    = settings.StyxResolverPlan
	StyxPolicyPlan      = settings.StyxPolicyPlan
)

// ErrL7InvalidRequest is the settings core's L7 request-validation sentinel;
// the root facade aliases the identical value so errors.Is keeps working.
var ErrL7InvalidRequest = settings.ErrL7InvalidRequest

// newSettingsStoreWithKey builds a MAC-only store; used by the runtime-settings
// envelope-forging regression tests that previously constructed
// &SettingsStore{key: key}.
func newSettingsStoreWithKey(key []byte) *SettingsStore {
	return settings.NewSettingsStoreWithKey(key)
}

// newSettingsStoreWithCurrent seeds an in-memory store without disk I/O; used by
// engine tests that previously constructed &SettingsStore{defaults: ..., current: ...}.
func newSettingsStoreWithCurrent(defaults, current RuntimeSettings) *SettingsStore {
	return settings.NewSettingsStoreWithCurrent(defaults, current)
}

// settingsBootstrapPolicyGenerationFloor exposes the settings-side mirror for the
// cross-layer contract test (settings is Layer 2b and must not import policy).
func settingsBootstrapPolicyGenerationFloor() uint64 {
	return settings.BootstrapPolicyGenerationFloor()
}
