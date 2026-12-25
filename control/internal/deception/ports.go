// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// ResponsePort is the exact slice of ResponseEngine used by HandleCanaryAccess.
// The root *main.ResponseEngine wrapper satisfies it directly; the embedded
// policy.ResponseEngine must NOT be passed (self-IP guard and selfIPAudit live
// in the root wrapper, response_compat.go).
type ResponsePort interface {
	ApplyResponse(ctx context.Context, now time.Time, incidentUUID string,
		action policy.ResponseActionType, targetType, targetID string,
		confidence int, reasonCode, evidenceRoot string) (*policy.ResponseRecord, error)
}

// Correlation is the bounded DAG result the engine needs. AttackStoryGraph
// itself stays root; the adapter computes exactly EvidenceRoot + CloneNodes.
type Correlation struct {
	EvidenceRoot string
	Nodes        []state.AttackStoryNode
}

// CorrelatorPort is implemented by a root adapter over *IncidentCorrelator.
// It maps the original IngestEvent(now, actor, "HONEYTOKEN", "DECEPTION", node)
// and returns graph.EvidenceRoot()/graph.CloneNodes() on success.
type CorrelatorPort interface {
	Correlate(now time.Time, actor, entityFamily, category string, node state.AttackStoryNode) (Correlation, error)
}

// IncidentSink receives one fully built incident synchronously, before any
// response is applied. Errors are ignored by the engine (historical behavior).
type IncidentSink func(state.XDRIncident) error
