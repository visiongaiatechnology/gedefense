// STATUS: DIAMANT VGT SUPREME
//
// XDR status contracts, Wave 3/State-Hub S2 (Layer 2c).
//
// The four operator-projection DTOs moved verbatim from the root composition
// (control/xdr_types.go, control/xdr_ransom.go, control/xdr_credguard.go).
// Field names, JSON tags, field order, omitempty and the existing comments are
// unchanged. control/state_compat.go keeps the historical package-main names
// as type aliases: one struct, byte-identical JSON wire format, no copy.
// The XDR engine, state metrics, ransomware/credential-guard engines and all
// report helpers stay in the root composition.
package state

import "time"

type XDRStatus struct {
	Enabled          bool            `json:"enabled"`
	Mode             string          `json:"mode"`
	Degraded         bool            `json:"degraded"`
	DegradedReason   string          `json:"degraded_reason,omitempty"`
	Processes        int             `json:"processes"`
	OpenConnections  int             `json:"open_connections"`
	IncidentsTotal   uint64          `json:"incidents_total"`
	ActionsTotal     uint64          `json:"actions_total"`
	LastScan         *time.Time      `json:"last_scan,omitempty"`
	Sensor           string          `json:"sensor"`
	ProtectedObjects int             `json:"protected_objects"`
	QueueDepth       int             `json:"queue_depth"`
	QueueCapacity    int             `json:"queue_capacity"`
	EvaluationDrops  uint64          `json:"evaluation_drops"`
	EvaluationsTotal uint64          `json:"evaluations_total"`
	AnomaliesTotal   uint64          `json:"anomalies_total"`
	Behavior         BehaviorSummary `json:"behavior"`
	// M2.2: the kernel ransomware sensor is projected separately from the process
	// sensor so "armed but LSM hook not attached" can never read as "active".
	RansomSensor RansomSensorStatus `json:"ransom_sensor"`
	// M2.4: kernel credential-file guard state. Active is only claimed when the
	// hook is armed, attached and actually watches protected objects.
	CredentialGuard CredentialGuardStatus `json:"credential_guard"`
}

type BehaviorSummary struct {
	Profiles            int        `json:"profiles"`
	WarmProfiles        int        `json:"warm_profiles"`
	MaxProfiles         int        `json:"max_profiles"`
	Saturated           bool       `json:"saturated"`
	DroppedObservations uint64     `json:"dropped_observations"`
	LastSaved           *time.Time `json:"last_saved,omitempty"`
	IntegrityOK         bool       `json:"integrity_ok"`
	Error               string     `json:"error,omitempty"`
}

// RansomSensorStatus is the honest operator projection of the kernel sensor. It
// distinguishes "no capability" from "disarmed by the core", "armed but the LSM
// hook is not attached" and an active sensor.
type RansomSensorStatus struct {
	State         string     `json:"state"` // active | disarmed | degraded | unavailable
	Capability    string     `json:"capability"`
	Armed         bool       `json:"armed"`
	Attached      bool       `json:"attached"`
	Emitted       uint64     `json:"emitted"`
	Drops         uint64     `json:"drops"`
	StopsOK       uint64     `json:"stops_ok"`
	StopsFailed   uint64     `json:"stops_failed"`
	StopsSkipped  uint64     `json:"stops_skipped"`
	TrackFailures uint64     `json:"track_failures"`
	Reason        string     `json:"reason,omitempty"`
	SampledAt     *time.Time `json:"sampled_at,omitempty"`
}

// CredentialGuardStatus is the bounded operator projection. Active is only
// claimed when the sensor is armed, attached and actually watches files.
type CredentialGuardStatus struct {
	State        string     `json:"state"` // active | degraded | disarmed | unavailable
	Capability   string     `json:"capability"`
	Active       bool       `json:"active"`
	Attached     bool       `json:"attached"`
	Armed        bool       `json:"armed"`
	Files        uint64     `json:"files"`
	Dirs         uint64     `json:"dirs"`
	Emitted      uint64     `json:"emitted"`
	Drops        uint64     `json:"drops"`
	Denied       uint64     `json:"denied"`
	ReadFailures uint64     `json:"read_failures"`
	Reason       string     `json:"reason,omitempty"`
	SampledAt    *time.Time `json:"sampled_at,omitempty"`
}
