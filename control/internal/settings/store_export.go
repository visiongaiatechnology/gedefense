package settings

import "errors"

var errNilSettingsStore = errors.New("settings store is nil")

// Small exported accessors used by integration tests and MAC tooling. They do
// not change store behaviour: MAC/MACHistory are the same HMAC routines the
// persist/load path uses, and the constructors build stores without touching
// disk (no persistence key, no load).
//
// They exist because the historical package-main tests forged runtime-settings
// envelopes with a keyed store and read the history MAC directly; after the
// Welle-2B extraction that is only possible through exported methods.

// MAC authenticates one RuntimeSettings document with the store's MAC key. The
// wire representation is identical to the one persistLocked/load verify.
func (s *SettingsStore) MAC(settings RuntimeSettings) ([]byte, error) {
	if s == nil {
		return nil, errNilSettingsStore
	}
	return s.mac(settings)
}

// MACHistory authenticates a settings history slice with the store's MAC key.
func (s *SettingsStore) MACHistory(history []RuntimeSettings) ([]byte, error) {
	if s == nil {
		return nil, errNilSettingsStore
	}
	return s.macHistory(history)
}

// Path returns the persistence path the store was created with. It is the
// document the store authenticates and rewrites; tests use it to reload.
func (s *SettingsStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// NewSettingsStoreWithKey returns a store carrying only the MAC key. It is used
// for MAC verification tooling and by the envelope-forging regression tests.
func NewSettingsStoreWithKey(key []byte) *SettingsStore {
	return &SettingsStore{key: append([]byte(nil), key...)}
}

// NewSettingsStoreWithCurrent returns an in-memory store seeded with the given
// defaults and current revision. No file is read or written.
func NewSettingsStoreWithCurrent(defaults, current RuntimeSettings) *SettingsStore {
	return &SettingsStore{defaults: cloneRuntimeSettings(defaults), current: cloneRuntimeSettings(current)}
}

// BootstrapPolicyGenerationFloor mirrors policy.BootstrapPolicyGenerationFloor
// for the cross-layer contract test. The settings core cannot import the
// Layer-2b peer internal/policy.
func BootstrapPolicyGenerationFloor() uint64 { return bootstrapPolicyGenerationFloor }

// Wrapper exported for the key-policy contract test; see hooks.go.
func XDRRuleScoresConfigured() bool { return currentRuntimeHooks().BuiltinXDRRuleScores != nil }
