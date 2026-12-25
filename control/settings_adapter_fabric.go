// Root adapter for the signed Fabric settings bundle. The settings core owns
// the bundle format, digest and verification; the policy signer stays a
// Layer-2b peer and is bridged through a narrow callback.
package main

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func buildSettingsBundle(node string, current RuntimeSettings, signer *PolicyStore, at time.Time) (SettingsBundle, error) {
	var sign func(payload []byte) ([]byte, string, error)
	if signer != nil {
		sign = func(payload []byte) ([]byte, string, error) {
			signature, err := signer.SignBytes(payload)
			if err != nil {
				return nil, "", err
			}
			return signature, signer.Status().Signer, nil
		}
	}
	return settings.BuildSettingsBundle(node, current, sign, at)
}
