// STATUS: DIAMANT VGT SUPREME
//
// XDR incident contracts, Wave 3/State-Hub S2 (Layer 2c).
//
// The six incident DTOs moved verbatim from the root composition
// (control/xdr_types.go, control/xdr_dag.go, control/gief_types.go,
// control/sbc_types.go, control/permit_broker.go). Field names, JSON tags,
// field order, omitempty and the existing comments are unchanged. The
// historical package-main names stay type aliases in control/state_compat.go,
// except FindingExplainability: its root alias remains in
// control/explainability.go and the type is re-exported here from its Layer-2b
// owner internal/policy. AttackStoryGraph, IncidentCorrelator, the GIEF/SBC/
// Permit engines and all state/snapshot code stay in the root composition.
package state

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// FindingExplainability is the mandatory explainability block of a finding. The
// struct stays owned by Layer-2b internal/policy; this alias keeps the incident
// contract self-contained without duplicating the type. The historical root
// alias remains in control/explainability.go (intentionally not redeclared in
// state_compat.go).
type FindingExplainability = policy.FindingExplainability

type XDRIncident struct {
	ID               string            `json:"id"`
	Time             time.Time         `json:"time"`
	Severity         string            `json:"severity"`
	Score            int               `json:"score"`
	ResponseScore    int               `json:"response_score,omitempty"`
	KillSignals      int               `json:"kill_signals,omitempty"`
	PID              int               `json:"pid,omitempty"`
	PPID             int               `json:"ppid,omitempty"`
	StartTicks       uint64            `json:"start_ticks,omitempty"`
	UID              uint32            `json:"uid,omitempty"`
	CellCgroupID     uint64            `json:"cell_cgroup_id,omitempty"`
	SocketFamily     int32             `json:"socket_family,omitempty"`
	Process          string            `json:"process,omitempty"`
	Executable       string            `json:"executable,omitempty"`
	Parent           string            `json:"parent,omitempty"`
	Remote           string            `json:"remote,omitempty"`
	CommandPreview   string            `json:"command_preview,omitempty"`
	CommandSHA256    string            `json:"command_sha256,omitempty"`
	RequestID        string            `json:"request_id,omitempty"`
	HTTPMethod       string            `json:"http_method,omitempty"`
	HTTPHost         string            `json:"http_host,omitempty"`
	HTTPPath         string            `json:"http_path,omitempty"`
	BodySHA256       string            `json:"body_sha256,omitempty"`
	RuleIDs          []string          `json:"rule_ids"`
	Categories       []string          `json:"categories"`
	Summary          string            `json:"summary"`
	Decision         string            `json:"decision"`
	Action           string            `json:"action"`
	Outcome          string            `json:"outcome"`
	Acknowledged     bool              `json:"acknowledged"`
	EvidenceRoot     string            `json:"evidence_root,omitempty"`
	RecordHash       string            `json:"record_hash,omitempty"`
	ExecutionChainID string            `json:"execution_chain_id,omitempty"`
	AttackStory      []AttackStoryNode `json:"attack_story,omitempty"`
	// V6.3.0 AP-6: GIEF v1.0 envelope (capability, correlation quality, SBC
	// family). Metadata only; it never changes the response decision.
	GIEF *GIEFEnvelope `json:"gief,omitempty"`
	// V6.3.0 AP-7: mandatory explainability block of the finding.
	Explainability *FindingExplainability `json:"explainability,omitempty"`
	// V6.3.0 AP-7: the PermitV1 decision that authorised a tolerated/downgraded
	// outcome (absent for findings that were not suppressed).
	Permit *PermitDecision `json:"permit,omitempty"`
}

// AttackStoryNode represents an atomic node in the causal graph of an incident.
type AttackStoryNode struct {
	NodeID         string            `json:"node_id"`
	Timestamp      time.Time         `json:"timestamp"`
	Sensor         string            `json:"sensor"`
	Category       string            `json:"category"`
	EventType      string            `json:"event_type"`
	EntityID       string            `json:"entity_id"`
	Actor          string            `json:"actor"`
	Severity       string            `json:"severity"`
	Confidence     int               `json:"confidence"`
	CausalEdge     string            `json:"causal_edge"`
	CausalParentID string            `json:"causal_parent_id,omitempty"`
	EventUUID      string            `json:"event_uuid"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	Digest         string            `json:"digest"`
}

// GIEFEnvelope is the versioned finding envelope attached to XDR incidents.
//
// The pre-existing exported fields are a stable JSON contract. `SBC` is an
// additive, omitempty extension carrying the time-weighted fusion context that
// existed for the same entity *before* this finding was observed.
type GIEFEnvelope struct {
	Version            string         `json:"version"`
	Capability         GIEFCapability `json:"capability"`
	CorrelationQuality string         `json:"correlation_quality"`
	SBCFamily          string         `json:"sbc_family"`
	Stages             []string       `json:"stages,omitempty"`
	EvidenceHashes     []string       `json:"evidence_hashes,omitempty"`
	Explanations       []string       `json:"explanations,omitempty"`
	Blindspots         []string       `json:"blindspots,omitempty"`
	SBC                *SBCContext    `json:"sbc,omitempty"`
}

// GIEFCapability is the GIEF v1.0 capability block of one finding.
//
// Degraded is true when the platform's XDR state is degraded or when the
// observation channel this finding depends on is not available (e.g. a
// BPF-LSM-derived finding on a kernel without an active BPF LSM). Reason names
// the concrete condition in bounded, secret-free text; it is never a generic
// "degraded" claim.
type GIEFCapability struct {
	Level      string `json:"level"`
	Visibility string `json:"visibility"`
	Degraded   bool   `json:"degraded"`
	Reason     string `json:"reason,omitempty"`
}

// SBCContext is the corroboration context attached to a GIEF envelope. It
// describes evidence that existed for the same entity *before* the current
// finding was observed; the current observation is added afterwards.
type SBCContext struct {
	// Families are the decayed family names observed for the entity before this
	// finding, sorted; never more than the eight closed SBC families.
	Families []string `json:"families,omitempty"`
	// DecayedScore is the summed, exponentially decayed observation weight.
	DecayedScore float64 `json:"decayed_score"`
	// HalfLifeMinutes is the decay half-life used by the graph.
	HalfLifeMinutes float64 `json:"half_life_minutes"`
	// Corroborations is the number of distinct decayed families in Families.
	Corroborations int `json:"corroborations"`
}

// PermitDecision is the broker's bounded decision record. It is attached to
// XDRIncident.Permit for findings a permit downgraded, and is informational
// only: the suppression itself is already applied to the decision/action.
type PermitDecision struct {
	PermitID   string `json:"permit_id,omitempty"`
	TrustLevel string `json:"trust_level"`
	Scope      string `json:"scope,omitempty"`
	Reason     string `json:"reason,omitempty"`
}
