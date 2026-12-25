// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import "time"

// ObserveForTest feeds one normalized observation directly into the engine and
// returns the recorded event. It is intended for root HTTP handler fixtures
// only and is not wired to any production endpoint.
func (e *Engine) ObserveForTest(path string, change ChangeType, at time.Time) Event {
	if e == nil {
		return Event{}
	}
	return e.observe(Observation{
		Path:        path,
		ChangeType:  change,
		ObservedUTC: at,
		Sensor:      "test-observer",
		Live:        true,
	})
}
