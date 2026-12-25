package settings

import "time"

// BuildSettingsBundle is the exported entry point for the root adapter. The
// signing key stays in the policy engine (Layer 2b peer, never imported here):
// the caller passes a callback that signs the canonical payload and returns the
// signature plus its signer fingerprint. A nil callback produces an unsigned
// bundle, exactly like the former nil *PolicyStore argument.
func BuildSettingsBundle(node string, current RuntimeSettings, sign func(payload []byte) (signature []byte, signer string, err error), at time.Time) (SettingsBundle, error) {
	return buildSettingsBundle(node, current, sign, at)
}
