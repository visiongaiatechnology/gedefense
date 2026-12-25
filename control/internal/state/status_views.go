// STATUS: DIAMANT VGT SUPREME
//
// Leaf status views, Wave 3/State-Hub S1 (Layer 2c).
//
// Nine pure leaf status DTOs moved verbatim from the root composition
// (control/release.go, control/release_soak.go, control/witness_api.go and
// control/startup_supervisor.go). They carry no methods, no unexported fields
// and no type dependency beyond time.Time/*time.Time. control/state_compat.go
// keeps the historical package-main names as type aliases: one struct,
// byte-identical JSON wire format, no copy. State, Snapshot, cloneReleaseStatus
// and the engines stay in the root composition (documented 2C residual).
package state

import "time"

type ReleaseStatus struct {
	Channel  string    `json:"channel"`
	Phase    string    `json:"phase"`
	Since    time.Time `json:"since"`
	Ready    bool      `json:"ready"`
	Blockers []string  `json:"blockers"`
	// PolicyQuarantined, PolicyQuarantineDetail and PolicyQuarantineEvidence report the
	// fail-closed startup quarantine of a policy document that could not be verified
	// (FIND-013 / VGT-AUDIT-20261114-GD51). While the quarantine is active the document on
	// disk is forensic evidence, not state: no automatic path may re-sign it, and only an
	// explicit operator action resolves it.
	PolicyQuarantined        bool   `json:"policy_quarantined,omitempty"`
	PolicyQuarantineDetail   string `json:"policy_quarantine_detail,omitempty"`
	PolicyQuarantineEvidence string `json:"policy_quarantine_evidence,omitempty"`
	// AutoDegradeHeld reports that blockers are present while the operator disabled the
	// automatic degradation. It separates "nothing to report" from "reported and
	// intentionally not acted upon" (FIND-014).
	AutoDegradeHeld   bool       `json:"auto_degrade_held,omitempty"`
	CoreMisses        int        `json:"core_misses"`
	EmergencyStop     bool       `json:"emergency_stop"`
	FailSafeVerified  bool       `json:"fail_safe_verified"`
	KernelPolicyState string     `json:"kernel_policy_state"`
	LastTransition    *time.Time `json:"last_transition,omitempty"`
	Detail            string     `json:"detail"`
	// FailSafeReason and FailSafeAt preserve why the platform fell back and when.
	//
	// Detail is recomputed on every refresh from the current blockers, so the cause of a
	// fail-safe was overwritten within seconds of it happening - and once the blockers
	// cleared it read "release gates satisfied" while the platform was still sitting in
	// Observe. The operator was told a fail-safe had fired and never told what fired it.
	//
	// The fall-back is a latch on the *phase*: a fault pauses automatic decisions and the
	// phase does not lift by itself until the cause has cleared and the calm has held. It is
	// deliberately not a latch on the kernel policy. The fall-back retains and verifies the
	// enforcement that was already in place, and the recovery path re-evaluates every
	// substantive gate before automatic decisions resume. Reporting a stale reason as the
	// present state was the original defect, so the cause is kept separate from the live
	// detail and carries the moment it was observed.
	FailSafeReason string     `json:"fail_safe_reason,omitempty"`
	FailSafeAt     *time.Time `json:"fail_safe_at,omitempty"`
	// NominalSince records when the platform last became free of substantive blockers. The
	// recovery soak is measured from this moment rather than from the fall-back, so a cause
	// that persisted for hours does not count as already soaked once it clears.
	NominalSince *time.Time `json:"nominal_since,omitempty"`
}

type ReleaseReadiness struct {
	Target               string     `json:"target"`
	Ready                bool       `json:"ready"`
	Blockers             []string   `json:"blockers"`
	CurrentPhase         string     `json:"current_phase"`
	ReadyAt              *time.Time `json:"ready_at,omitempty"`
	SoakRemainingSeconds int64      `json:"soak_remaining_seconds"`
	MinimumSoakSeconds   int64      `json:"minimum_soak_seconds"`
	ElapsedSoakSeconds   int64      `json:"elapsed_soak_seconds"`
}

// ReleaseReadinessSet is the readiness of the two promotion targets the dashboard shows together.
// It travels inside the state snapshot so a client never has to poll the readiness endpoint beside
// the status it already receives: a browser capture showed 46 readiness requests against 21 status
// requests, and each of them was a second round trip for data that changes with a transition.
type ReleaseReadinessSet struct {
	Canary  ReleaseReadiness `json:"canary"`
	Enforce ReleaseReadiness `json:"enforce"`
}

// WitnessCheckpointStatus is the bounded checkpoint projection of the status API.
type WitnessCheckpointStatus struct {
	Epoch     uint64 `json:"epoch"`
	Sequence  uint64 `json:"sequence"`
	HeadHash  string `json:"head_hash,omitempty"`
	ID        string `json:"id"`
	CreatedAt string `json:"created_at"`
}

// WitnessAckStatus is the bounded last-ack projection of the status API.
type WitnessAckStatus struct {
	WitnessSeq   uint64 `json:"witness_seq"`
	CheckpointID string `json:"checkpoint_id"`
	At           string `json:"at"`
}

// WitnessOutboxStatus is the bounded outbox projection of the status API.
type WitnessOutboxStatus struct {
	Depth    int        `json:"depth"`
	Bytes    int64      `json:"bytes"`
	Full     bool       `json:"full"`
	OldestAt *time.Time `json:"oldest_at,omitempty"`
}

// WitnessStatus is the §7 status object. It never carries a path, endpoint,
// token or key: only enums, hashes, fingerprints and counters.
type WitnessStatus struct {
	Enabled          bool                     `json:"enabled"`
	Mode             string                   `json:"mode"`
	Wired            bool                     `json:"wired"`
	Healthy          bool                     `json:"healthy"`
	Degraded         bool                     `json:"degraded"`
	DegradedReason   string                   `json:"degraded_reason,omitempty"`
	LastError        string                   `json:"last_error,omitempty"`
	Checkpoint       *WitnessCheckpointStatus `json:"checkpoint,omitempty"`
	LastAck          *WitnessAckStatus        `json:"last_ack,omitempty"`
	Outbox           WitnessOutboxStatus      `json:"outbox"`
	ChallengePending bool                     `json:"challenge_pending"`
	Equivocation     bool                     `json:"equivocation"`
	EquivocationAt   *time.Time               `json:"equivocation_at,omitempty"`
	EquivocationKind string                   `json:"equivocation_kind,omitempty"`
	QuoteKind        string                   `json:"quote_kind"`
	KeyBinding       string                   `json:"key_binding"`
}

// StartupModuleStatus is one bounded line of the exposed self-check.
type StartupModuleStatus struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Detail   string `json:"detail,omitempty"`
	Healed   bool   `json:"healed"`
	Blocking bool   `json:"blocking"`
}

// StartupStatus is the bounded startup-supervisor view served by the API. It
// contains no secrets: module names, states, operator-facing refusals and the
// re-arm decision only.
type StartupStatus struct {
	CheckedAt      time.Time             `json:"checked_at"`
	Modules        []StartupModuleStatus `json:"modules"`
	BlockingIssues int                   `json:"blocking_issues"`
	Healed         int                   `json:"healed"`
	ReArm          string                `json:"re_arm"`
	ReArmReason    string                `json:"re_arm_reason,omitempty"`
	Fingerprint    string                `json:"fingerprint,omitempty"`
	ReportAgeSec   int64                 `json:"report_age_seconds"`
	Stale          bool                  `json:"stale"`
}
