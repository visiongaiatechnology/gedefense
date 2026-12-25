// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/deception"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// deceptionCorrelatorAdapter maps the root IncidentCorrelator onto the
// consumer-side deception.CorrelatorPort without adding an L3-peer import to
// internal/xdr/core or edges to deception_compat.go.
type deceptionCorrelatorAdapter struct {
	correlator *IncidentCorrelator
}

func (a deceptionCorrelatorAdapter) Correlate(now time.Time, actor, entityFamily, category string, node statecore.AttackStoryNode) (deception.Correlation, error) {
	if a.correlator == nil {
		return deception.Correlation{}, nil
	}
	graph, _, err := a.correlator.IngestEvent(now, actor, entityFamily, category, node)
	if err != nil || graph == nil {
		return deception.Correlation{}, err
	}
	return deception.Correlation{EvidenceRoot: graph.EvidenceRoot(), Nodes: graph.CloneNodes()}, nil
}

func deceptionCorrelatorPort(correlator *IncidentCorrelator) deception.CorrelatorPort {
	if correlator == nil {
		return nil
	}
	return deceptionCorrelatorAdapter{correlator: correlator}
}
