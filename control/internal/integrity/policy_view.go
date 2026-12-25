// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package integrity

import "github.com/visiongaiatechnology/gedefense/control/internal/settings"

// PolicySnapshot returns a copy of the active FIM policy bounds. It is the
// exported read surface the root fabric parity test uses to prove that a
// published Integrity revision reached the engine; mutating the returned value
// cannot change the engine state.
func (e *FIMEngine) PolicySnapshot() settings.FIMPolicy {
	if e == nil {
		return settings.FIMPolicy{}
	}
	return e.policySnapshot()
}

// PolicySnapshot returns a copy of the active Chronos policy bounds. It is the
// exported read surface the root fabric parity test uses to prove that a
// published Integrity revision reached the scanner.
func (c *ChronosScanner) PolicySnapshot() settings.ChronosPolicy {
	if c == nil {
		return settings.ChronosPolicy{}
	}
	return c.policySnapshot()
}
