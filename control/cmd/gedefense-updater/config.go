// STATUS: V6.4.0 AP 6
package main

// V6.4.0 FIND-001 fix: production hybrid-PQC wiring of the privileged worker.
//
// The worker and the control-plane pre-verification must apply exactly the same
// trust policy: a pinned root-key registry (GEDEFENSE_PQC_ROOT_KEYS), the
// production FIPS 205 verifier and the dual-verify window
// (GEDEFENSE_PQC_LEGACY_VERIFY). Without a registry the legacy Ed25519 manifest
// is only accepted while that window is open; a closed window is fail-closed.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// productionUpdaterConfig applies the hybrid-PQC environment policy to one base
// configuration. Errors are configuration/trust errors: the caller must abort
// the update and never fall back to Ed25519-only verification.
func productionUpdaterConfig(base updater.Config) (updater.Config, error) {
	return updater.ConfigFromEnvironment(base)
}
