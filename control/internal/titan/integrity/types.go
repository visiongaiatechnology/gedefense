// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// GeDefense Titan - trust-aware integrity / ingress observation core (Linux).
//
// Titan observes file creation and modification inside operator-configured roots,
// evaluates every observation against owner authorization evidence and records
// what it genuinely observed. It does not attribute an actor: the trust state is
// a statement about authorization and system integrity, never about a person,
// organization or state. Missing evidence always lowers trust.
//
// Modes:
//   OBSERVE - record and evidence everything, never act.
//   CONTAIN - record; when armed and auto-containment is enabled, unexpected or
//             compromised changes are handed to the existing quarantine
//             transaction applier (never a delete, never an invented success).
//   STRICT  - record and contain as CONTAIN, and additionally surface changes
//             that are not explicitly AUTHORIZED as needing operator review.
//
// Persistence is two bounded, atomically written documents under the control
// plane state directory: the owner policy and the observation journal. The
// signed evidence ledger is the tamper-evident record; the journal is the
// bounded working set the interface reads.

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	policySchema   = "vgt-gedefense-titan-policy-v1"
	journalSchema  = "vgt-gedefense-titan-journal-v1"
	journalVersion = 1

	maxPolicyBytes      = 64 << 10
	maxJournalReadBytes = 8 << 20

	MaxAllowlist    = 256
	MaxEventIDBytes = 64
	MinReasonBytes  = 8
	MaxReasonBytes  = 512
	DefaultLimit    = 20
	MaxLimit        = 50
	maxSensorEvents = 256
	maxQuarantine   = 200

	// Titan sensor restart backoff (FIND-031): a recoverable sensor error must never
	// turn the Run loop into a CPU spin. The delay already exceeds 100ms on the first
	// retry, doubles per consecutive failure, is capped and carries bounded positive
	// jitter so independent instances do not retry in lockstep.
	sensorRestartBackoffBase = 250 * time.Millisecond
	sensorRestartBackoffMax  = 30 * time.Second
	// sensorHealthyResetAfter marks a sensor run long enough that the next restart
	// starts from the base delay again instead of continuing to grow.
	sensorHealthyResetAfter = 30 * time.Second
)

// TrustState classifies whether an observed change is covered by owner
// authorization evidence.
type TrustState string

const (
	TrustAuthorized  TrustState = "AUTHORIZED"
	TrustTolerated   TrustState = "TOLERATED"
	TrustUnexpected  TrustState = "UNEXPECTED"
	TrustCompromised TrustState = "COMPROMISED"
)

func (t TrustState) String() string { return string(t) }

// Correlation records whether a temporal XDR incident window overlapped the
// observation. It is never actor attribution.
type Correlation string

const (
	CorrelationObserved Correlation = "OBSERVED"
	CorrelationTemporal Correlation = "TEMPORAL"
	CorrelationNone     Correlation = "NONE"
)

// ChangeType describes the kind of filesystem change reported by the sensor.
type ChangeType string

const (
	ChangeCreated    ChangeType = "CREATED"
	ChangeModified   ChangeType = "MODIFIED"
	ChangeRemoved    ChangeType = "REMOVED"
	ChangeAttributes ChangeType = "ATTRIBUTES"
	// ChangeUnavailable marks a change whose type could not be determined
	// from the sensor event. It is deliberately visible instead of guessed.
	ChangeUnavailable ChangeType = "UNKNOWN"
)

// Engine response values. Only ResponseContained states that a transaction
// verified the moved object; every other value says explicitly that no
// containment succeeded.
const (
	ResponseObserved           = "OBSERVED"
	ResponseContained          = "CONTAINED"
	ResponseContainUnavailable = "CONTAIN_UNAVAILABLE"
	ResponseContainFailed      = "CONTAIN_FAILED"
	ResponseNoAction           = "NO_ACTION"
	ResponseReviewRequired     = "REVIEW_REQUIRED"
)

// Status DTO aliases point straight at internal/state so the JSON wire format
// remains byte-identical across root and Layer 3.
type SensorStatus = state.TitanSensorStatus
type TrustCounts = state.TitanTrustCounts
type CorrelationCounts = state.TitanCorrelationCounts
type Status = state.TitanStatus

// Event is one observed change. The contract fields are the first block; the
// remaining fields are additive forensic context for the operator surface.
type Event struct {
	ID                  string      `json:"id"`
	ObservedUTC         time.Time   `json:"observed_utc"`
	Path                string      `json:"path"`
	ChangeType          ChangeType  `json:"change_type"`
	TrustState          TrustState  `json:"trust_state"`
	AuthorizationReason string      `json:"authorization_reason"`
	Response            string      `json:"response"`
	CorrelationQuality  Correlation `json:"correlation_quality"`
	Severity            string      `json:"severity"`
	Sensor              string      `json:"sensor"`
	SHA256              string      `json:"sha256"`
	Size                int64       `json:"size"`

	Mode              config.TitanMode `json:"mode,omitempty"`
	FileMode          string           `json:"file_mode,omitempty"`
	Review            string           `json:"review,omitempty"`
	ReviewReason      string           `json:"review_reason,omitempty"`
	ReviewUTC         *time.Time       `json:"review_utc,omitempty"`
	Containment       string           `json:"containment,omitempty"`
	ContainmentDetail string           `json:"containment_detail,omitempty"`
	QuarantineID      string           `json:"quarantine_id,omitempty"`
	EvidenceID        string           `json:"evidence_id,omitempty"`
	JournalSequence   uint64           `json:"journal_sequence"`
}

// QuarantineItem is one bounded quarantine entry surfaced by Titan.
type QuarantineItem struct {
	ID           string    `json:"id"`
	EventID      string    `json:"event_id"`
	Path         string    `json:"path"`
	SampleSHA256 string    `json:"sample_sha256"`
	CreatedUTC   time.Time `json:"created_utc"`
	State        string    `json:"state"`
}

// QuarantineStatus is the payload of GET /api/v1/titan/quarantine.
type QuarantineStatus struct {
	Items []QuarantineItem `json:"items"`
	Count int              `json:"count"`
}

// ContainResponse is the payload of POST /api/v1/titan/contain.
type ContainResponse struct {
	Status       string `json:"status"`
	Action       string `json:"action"`
	Detail       string `json:"detail"`
	EventID      string `json:"event_id,omitempty"`
	QuarantineID string `json:"quarantine_id,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
}

// RebaselineAcceptance is the bounded result of one acceptance pass.
type RebaselineAcceptance struct {
	ApprovedPaths       int      `json:"approved_paths"`
	ClosedFindings      int      `json:"closed_findings"`
	FreshObservations   int      `json:"fresh_observations"`
	CompromisedDeferred int      `json:"compromised_deferred"`
	Skipped             []string `json:"skipped,omitempty"`
}

// Policy is the effective owner authorization policy.
type Policy struct {
	Mode             config.TitanMode `json:"mode"`
	Armed            bool             `json:"armed"`
	AutoContain      bool             `json:"auto_contain"`
	Roots            []string         `json:"roots"`
	Allowlist        []string         `json:"allowlist"`
	DevelopmentRoots []string         `json:"development_roots"`
	ProtectedPaths   []string         `json:"protected_paths"`
	MaxFileBytes     int64            `json:"max_file_bytes"`
	MaxEvents        int              `json:"max_events"`
	JournalMaxBytes  int64            `json:"journal_max_bytes"`
	UpdatedUTC       time.Time        `json:"updated_utc"`
	Revision         uint64           `json:"revision"`
}

type policyDocument struct {
	Schema   string    `json:"schema"`
	Version  int       `json:"version"`
	Policy   Policy    `json:"policy"`
	SavedUTC time.Time `json:"saved_utc"`
}

type journalDocument struct {
	Schema      string           `json:"schema"`
	Version     int              `json:"version"`
	SavedUTC    time.Time        `json:"saved_utc"`
	TotalEvents uint64           `json:"total_events"`
	Events      []Event          `json:"events"`
	Quarantine  []QuarantineItem `json:"quarantine"`
}

// Observation is the normalized sensor report handed to the engine.
type Observation struct {
	Path        string
	ChangeType  ChangeType
	ObservedUTC time.Time
	Sensor      string
	// Live is true when the sensor observed the change directly instead of a
	// periodic reconciliation reconstructing it from a scan diff.
	Live bool
}

// FileIdentity is the bounded, non-symlink identity snapshot of one path.
type FileIdentity struct {
	Path     string
	SHA256   string
	Size     int64
	FileMode string
	Exists   bool
	Regular  bool
	Symlink  bool
	Readable bool
	Error    string
}
