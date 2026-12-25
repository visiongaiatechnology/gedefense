// Welle 2B root adapter for control/internal/settings.
//
// The settings core is Layer 2b and may only import Layer 1 + Layer 2a. The few
// engine vocabularies it validates against (XDR built-in rule catalogue, feed
// URL policy, webposture advisories, host protection-root candidates) are
// registered here as callbacks instead of being imported by the core. Missing
// callbacks fail closed inside the settings package.
package main

import (
	"encoding/json"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/webposture"
)

func init() {
	settings.RegisterRuntimeHooks(settings.RuntimeHooks{
		ValidateFeedSourceURL: func(raw string) error {
			_, err := validateFeedSourceURL(raw)
			return err
		},
		ValidateExtraAdvisories: func(raw json.RawMessage) error {
			_, err := webposture.ParseExtraAdvisories(raw)
			return err
		},
		BuiltinXDRRuleScores: func() map[string]int {
			return builtinRuleScores
		},
		XDRRuleOverrideAllowed: xdrRuleOverrideIDAllowed,
		DetectionSecurityRoots: securityProtectionRoots,
	})
}
