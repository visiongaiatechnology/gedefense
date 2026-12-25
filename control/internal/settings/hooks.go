// Runtime hook seam for the settings core.
//
// Layer 2b (settings) may only import Layer 1 and Layer 2a. A few pure
// validators nevertheless belong to a Layer-3 engine vocabulary that the
// settings core must not import:
//
//   - the built-in XDR rule catalogue (override allowlist and scores),
//   - the feed-source URL policy compiler (feeds engine),
//   - the webposture extra-advisory parser (web exposure engine),
//   - the host protection-root candidate list (secguard is Layer 1, but the
//     package-main test hook overrides its root list at runtime).
//
// Instead of importing those engines, the root composition layer registers the
// four callbacks below in its init(). Every callback fails closed when absent:
// a revision that cannot be validated is rejected, never silently accepted.
package settings

import (
	"encoding/json"
	"errors"
	"sync"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// RuntimeHooks carries the engine callbacks the settings core cannot import.
type RuntimeHooks struct {
	// ValidateFeedSourceURL validates one feed source URL against the feed
	// transport policy. Nil rejects every enabled feed source.
	ValidateFeedSourceURL func(raw string) error
	// ValidateExtraAdvisories parses the web-exposure ExtraAdvisoriesJSON
	// document. Nil rejects every non-empty advisory document.
	ValidateExtraAdvisories func(raw json.RawMessage) error
	// BuiltinXDRRuleScores returns the built-in rule id -> score catalogue.
	// Nil yields no generated detection overrides.
	BuiltinXDRRuleScores func() map[string]int
	// XDRRuleOverrideAllowed reports whether an id is a supported built-in XDR
	// rule override. Nil rejects every rule override.
	XDRRuleOverrideAllowed func(id string) bool
	// DetectionSecurityRoots resolves the host's protection root candidates.
	// Nil falls back to the compiled-in secguard candidate list.
	DetectionSecurityRoots func(configured []string, includeSecurityRoots bool, limit int) ([]string, []string)
}

var (
	runtimeHooksMu sync.RWMutex
	runtimeHooks   RuntimeHooks
)

// RegisterRuntimeHooks installs the engine callbacks. It is called once by the
// root package's init before any settings store is created.
func RegisterRuntimeHooks(hooks RuntimeHooks) {
	runtimeHooksMu.Lock()
	runtimeHooks = hooks
	runtimeHooksMu.Unlock()
}

func currentRuntimeHooks() RuntimeHooks {
	runtimeHooksMu.RLock()
	hooks := runtimeHooks
	runtimeHooksMu.RUnlock()
	return hooks
}

// securityProtectionRootLimit mirrors secguard.SecurityProtectionRootLimit.
const securityProtectionRootLimit = secguard.SecurityProtectionRootLimit

func validateFeedSourceURL(raw string) error {
	hooks := currentRuntimeHooks()
	if hooks.ValidateFeedSourceURL == nil {
		return errors.New("feed source URL validation is unavailable")
	}
	return hooks.ValidateFeedSourceURL(raw)
}

func validateExtraAdvisories(raw json.RawMessage) error {
	trimmed := string(raw)
	if len(raw) == 0 || trimmed == "null" || trimmed == "[]" {
		// The shipped default is the empty advisory list; it needs no parser.
		return nil
	}
	hooks := currentRuntimeHooks()
	if hooks.ValidateExtraAdvisories == nil {
		return errors.New("extra advisory validation is unavailable")
	}
	return hooks.ValidateExtraAdvisories(raw)
}

func builtinXDRRuleScoresSnapshot() map[string]int {
	hooks := currentRuntimeHooks()
	if hooks.BuiltinXDRRuleScores == nil {
		return nil
	}
	return hooks.BuiltinXDRRuleScores()
}

func xdrRuleOverrideAllowed(id string) bool {
	hooks := currentRuntimeHooks()
	if hooks.XDRRuleOverrideAllowed == nil {
		return false
	}
	return hooks.XDRRuleOverrideAllowed(id)
}

func detectionSecurityRoots(configured []string, includeSecurityRoots bool, limit int) ([]string, []string) {
	hooks := currentRuntimeHooks()
	if hooks.DetectionSecurityRoots != nil {
		return hooks.DetectionSecurityRoots(configured, includeSecurityRoots, limit)
	}
	return secguard.SecurityProtectionRoots(configured, includeSecurityRoots, limit, secguard.SecurityProtectionRootCandidates)
}
