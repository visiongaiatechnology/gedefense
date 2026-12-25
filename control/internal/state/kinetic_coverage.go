// STATUS: DIAMANT VGT SUPREME
//
// Kinetic/Coverage status contracts, Wave 3/State-Hub S3c (Layer 2c).
//
// The three enum types (DefenseLayer, EnforcementMode, SensorCoverageStatus)
// and the four status DTOs (SensorCoverage, SystemCoverage, DefenseLayerState,
// KineticTelemetry) moved verbatim from the root composition
// (control/kinetic_types.go). Field names, JSON tags, field order, omitempty
// and the existing comments are unchanged; the types carry no methods and no
// unexported fields. The historical package-main names stay type aliases in
// control/kinetic_types.go itself (alias anchor A): one defined type,
// byte-identical JSON wire format, no copy. EvaluateCoverage,
// DefaultKineticTelemetry, KineticEvent, BoundedEventQueue and all Layer* /
// Enforcement* / Coverage* constants stay in the root composition.
package state

import "time"

// DefenseLayer represents a verified security boundary in GeDefense.
type DefenseLayer string

// EnforcementMode defines how active reactions are applied.
type EnforcementMode string

// SensorCoverageStatus represents the operational coverage of an individual sensor.
type SensorCoverageStatus string

// SensorCoverage represents the telemetry and self-test state of a specific sensor.
type SensorCoverage struct {
	Name           string               `json:"name"`
	Layer          DefenseLayer         `json:"layer"`
	Status         SensorCoverageStatus `json:"status"`
	Required       bool                 `json:"required"`
	LastOK         *time.Time           `json:"last_ok,omitempty"`
	LastError      string               `json:"last_error,omitempty"`
	SelfTest       string               `json:"self_test,omitempty"`
	CoverageReason string               `json:"coverage_reason,omitempty"`
}

// SystemCoverage aggregates coverage across all sensors deterministically.
type SystemCoverage struct {
	OverallStatus SensorCoverageStatus      `json:"overall_status"`
	Nominal       bool                      `json:"nominal"`
	Sensors       map[string]SensorCoverage `json:"sensors"`
	Summary       string                    `json:"summary"`
}

// DefenseLayerState models separated detection and enforcement state (Point 6).
type DefenseLayerState struct {
	Layer              DefenseLayer         `json:"layer"`
	DetectionEnabled   bool                 `json:"detection_enabled"`
	DetectionHealthy   bool                 `json:"detection_healthy"`
	EnforcementMode    EnforcementMode      `json:"enforcement_mode"`
	EnforcementHealthy bool                 `json:"enforcement_healthy"`
	ModeReason         string               `json:"mode_reason,omitempty"`
	Coverage           SensorCoverageStatus `json:"coverage"`
}

// KineticTelemetry captures the aggregate performance and incident metrics.
type KineticTelemetry struct {
	HitsTotal                 uint64 `json:"hits_total"`
	VelocityBurstsTotal       uint64 `json:"velocity_bursts_total"`
	PortscansTotal            uint64 `json:"portscans_total"`
	SubnetStrikesTotal        uint64 `json:"subnet_strikes_total"`
	L7StrikesTotal            uint64 `json:"l7_strikes_total"`
	BansEnforcedTotal         uint64 `json:"bans_enforced_total"`
	BansExpiredTotal          uint64 `json:"bans_expired_total"`
	ResponseAppliedTotal      uint64 `json:"response_applied_total"`
	ResponseSuppressedTotal   uint64 `json:"response_suppressed_total"`
	ResponseRollbackTotal     uint64 `json:"response_rollback_total"`
	ResponseFailedTotal       uint64 `json:"response_failed_total"`
	ActiveTrackingIPs         int    `json:"active_tracking_ips"`
	ActiveSubnetsV4           int    `json:"active_subnets_v4"`
	ActiveSubnetsV6           int    `json:"active_subnets_v6"`
	ActiveWideV4              int    `json:"active_wide_v4"`
	TrackingCapacity          int    `json:"tracking_capacity"`
	TrackingDropsTotal        uint64 `json:"tracking_drops_total"`
	TrackingEvictionsTotal    uint64 `json:"tracking_evictions_total"`
	AggregateEvictionsTotal   uint64 `json:"aggregate_evictions_total"`
	KernelEventsEmitted       uint64 `json:"kernel_events_emitted"`
	KernelRingDrops           uint64 `json:"kernel_ring_drops"`
	KernelTrackInsertFailures uint64 `json:"kernel_track_insert_failures"`
	// IngressMode names the hook that is actually enforcing ingress on this host:
	// NATIVE_XDP in the driver path, GENERIC_XDP in the generic path, TC_INGRESS when
	// neither was available. It is reported because "the kernel producer is verified"
	// was previously true for all three, and they perform very differently under load -
	// an operator could not tell whether their hardware was doing the work.
	IngressMode  string                             `json:"ingress_mode,omitempty"`
	LastStrikeAt *time.Time                         `json:"last_strike_at,omitempty"`
	Layers       map[DefenseLayer]DefenseLayerState `json:"layers"`
	Coverage     SystemCoverage                     `json:"coverage"`
}
