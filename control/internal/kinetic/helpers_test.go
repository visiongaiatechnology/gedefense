// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// recordingState is the minimal StatePort fake shared by the internal engine
// tests. It records events and applies telemetry updates like the root State
// does, without pulling in evidence, block mutations or any root wiring.
type recordingState struct {
	events    []state.Event
	blocks    []contracts.PolicyBlock
	telemetry state.KineticTelemetry
}

func (s *recordingState) AddEvent(event state.Event) {
	s.events = append(s.events, event)
}

func (s *recordingState) BlocksSnapshot() []contracts.PolicyBlock {
	return append([]contracts.PolicyBlock(nil), s.blocks...)
}

func (s *recordingState) KineticTelemetry() state.KineticTelemetry {
	return s.telemetry
}

func (s *recordingState) UpdateKineticTelemetry(fn func(*state.KineticTelemetry)) {
	if fn == nil {
		return
	}
	fn(&s.telemetry)
}

// eventsOfKind returns the recorded events of one kind, preserving order.
func (s *recordingState) eventsOfKind(kind string) []state.Event {
	var found []state.Event
	for _, event := range s.events {
		if event.Kind == kind {
			found = append(found, event)
		}
	}
	return found
}

// testKineticConfig is the shipped Kinetic configuration. The moved root tests
// used defaultConfig().Kinetic; the engine only needs the KineticConfig value.
func testKineticConfig() config.KineticConfig {
	return config.DefaultConfig().Kinetic
}
