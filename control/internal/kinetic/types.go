// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package kinetic

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	state "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Wave 3 / State-Hub S3c + Welle 4 / W4-K1: the three Kinetic/Coverage enum
// types and the four coverage/telemetry DTOs are defined in internal/state and
// aliased here for the engine package. The historical package-main names are
// aliases in the root compatibility facade control/kinetic_compat.go (alias
// anchor A, not state_compat.go), so the JSON wire format stays byte-identical.
// EvaluateCoverage, DefaultKineticTelemetry, KineticEvent, BoundedEventQueue and
// all Layer* / Enforcement* / Coverage* constants live in this package and are
// re-exported by that facade.
type DefenseLayer = state.DefenseLayer
type EnforcementMode = state.EnforcementMode
type SensorCoverageStatus = state.SensorCoverageStatus
type SensorCoverage = state.SensorCoverage
type SystemCoverage = state.SystemCoverage
type DefenseLayerState = state.DefenseLayerState
type KineticTelemetry = state.KineticTelemetry

const (
	LayerIngressNetwork DefenseLayer = "ingress_network"
	LayerHostXDR        DefenseLayer = "host_xdr"
	LayerEgress         DefenseLayer = "egress"
	LayerApplicationL7  DefenseLayer = "application_l7"
	LayerThreatIntel    DefenseLayer = "threat_intel"
	LayerFIM            DefenseLayer = "fim"
	LayerBootTrust      DefenseLayer = "boot_trust"
	LayerPolicyTrust    DefenseLayer = "policy_trust"
)

const (
	EnforcementObserve EnforcementMode = "observe"
	EnforcementContain EnforcementMode = "contain"
	EnforcementBlock   EnforcementMode = "block"
)

const (
	CoverageOnline        SensorCoverageStatus = "online"
	CoverageDegraded      SensorCoverageStatus = "degraded"
	CoverageOffline       SensorCoverageStatus = "offline"
	CoverageDisabled      SensorCoverageStatus = "disabled"
	CoverageNotApplicable SensorCoverageStatus = "not_applicable"
)

// EvaluateCoverage determines system nominal status deterministically (Rule 5).
func EvaluateCoverage(sensors map[string]SensorCoverage) SystemCoverage {
	out := SystemCoverage{
		OverallStatus: CoverageOnline,
		Nominal:       true,
		Sensors:       make(map[string]SensorCoverage, len(sensors)),
	}

	hasDegradedRequired := false
	hasOfflineRequired := false
	var offlineNames []string
	var degradedNames []string

	for k, v := range sensors {
		out.Sensors[k] = v
		if !v.Required {
			continue
		}
		switch v.Status {
		case CoverageOffline, CoverageDisabled:
			hasOfflineRequired = true
			offlineNames = append(offlineNames, v.Name)
		case CoverageDegraded:
			hasDegradedRequired = true
			degradedNames = append(degradedNames, v.Name)
		}
	}

	if hasOfflineRequired {
		out.OverallStatus = CoverageOffline
		out.Nominal = false
		// The names are sorted before they are joined. The sensors arrive in a map, so the
		// summary named them in a different order on every refresh while its own contract
		// says it determines the status deterministically.
		sort.Strings(offlineNames)
		out.Summary = fmt.Sprintf("Critical mandatory sensors offline: %s", strings.Join(offlineNames, ", "))
	} else if hasDegradedRequired {
		out.OverallStatus = CoverageDegraded
		out.Nominal = false
		sort.Strings(degradedNames)
		out.Summary = fmt.Sprintf("Mandatory sensors degraded: %s", strings.Join(degradedNames, ", "))
	} else {
		out.OverallStatus = CoverageOnline
		out.Nominal = true
		out.Summary = "All mandatory sensors operational"
	}

	return out
}

// KineticEvent provides the unified security event schema across all layers (Point 4).
type KineticEvent struct {
	ID               string                 `json:"id"`
	Time             time.Time              `json:"time"`
	Layer            DefenseLayer           `json:"layer"`
	Sensor           string                 `json:"sensor"`
	RuleID           string                 `json:"rule_id"`
	Category         string                 `json:"category"`
	Severity         string                 `json:"severity"` // "info", "low", "medium", "high", "critical"
	Score            int                    `json:"score"`
	Confidence       float64                `json:"confidence"` // 0.0 to 1.0
	SourceIP         string                 `json:"source_ip,omitempty"`
	DestinationIP    string                 `json:"destination_ip,omitempty"`
	Port             uint16                 `json:"port,omitempty"`
	Protocol         string                 `json:"protocol,omitempty"` // "tcp", "udp", "icmp"
	Interface        string                 `json:"interface,omitempty"`
	Process          string                 `json:"process,omitempty"`
	PID              int                    `json:"pid,omitempty"`
	Domain           string                 `json:"domain,omitempty"`
	JA3Fingerprint   string                 `json:"ja3_fingerprint,omitempty"`
	Subnet           string                 `json:"subnet,omitempty"` // e.g. /24, /16, /64
	Hits             int                    `json:"hits,omitempty"`
	RatePerSec       float64                `json:"rate_per_sec,omitempty"`
	Action           string                 `json:"action"` // "track", "warn", "contain", "block", "drop"
	Decision         string                 `json:"decision"`
	EvidenceID       string                 `json:"evidence_id,omitempty"`
	PolicyGeneration uint64                 `json:"policy_generation,omitempty"`
	Fingerprint      string                 `json:"fingerprint"`
	Metadata         map[string]interface{} `json:"metadata,omitempty"`
}

// ComputeFingerprint generates a deterministic SHA-256 deduplication key.
func (e *KineticEvent) ComputeFingerprint() string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%d|%s|%s",
		e.Layer, e.RuleID, e.SourceIP, e.DestinationIP, e.Subnet, e.Port, e.Protocol, e.Domain)
	sum := sha256.Sum256([]byte(raw))
	e.Fingerprint = hex.EncodeToString(sum[:16])
	return e.Fingerprint
}

// DefaultKineticTelemetry initializes a fail-safe baseline. No sensor is
// considered healthy until a real producer has verified its data path.
func DefaultKineticTelemetry() KineticTelemetry {
	layers := map[DefenseLayer]DefenseLayerState{
		LayerIngressNetwork: {
			Layer:              LayerIngressNetwork,
			DetectionEnabled:   true,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageOffline,
			ModeReason:         "awaiting verified kernel ingress telemetry",
		},
		LayerHostXDR: {
			Layer:              LayerHostXDR,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the XDR subsystem, not inferred by Kinetic Defense",
		},
		LayerEgress: {
			Layer:              LayerEgress,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the egress subsystem, not inferred by Kinetic Defense",
		},
		LayerApplicationL7: {
			Layer:              LayerApplicationL7,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the L7 subsystem, not inferred by Kinetic Defense",
		},
		LayerThreatIntel: {
			Layer:              LayerThreatIntel,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the threat-intelligence subsystem",
		},
		LayerFIM: {
			Layer:              LayerFIM,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the integrity subsystem",
		},
		LayerBootTrust: {
			Layer:              LayerBootTrust,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the boot-trust subsystem",
		},
		LayerPolicyTrust: {
			Layer:              LayerPolicyTrust,
			DetectionEnabled:   false,
			DetectionHealthy:   false,
			EnforcementMode:    EnforcementObserve,
			EnforcementHealthy: false,
			Coverage:           CoverageNotApplicable,
			ModeReason:         "reported by the policy/evidence subsystem",
		},
	}

	sensors := map[string]SensorCoverage{
		"xdp_ingress": {
			Name:           "xdp_ingress",
			Layer:          LayerIngressNetwork,
			Status:         CoverageOffline,
			Required:       true,
			SelfTest:       "unverified",
			CoverageReason: "no verified kernel ingress producer has reported yet",
		},
	}

	return KineticTelemetry{
		TrackingCapacity: 65536,
		Layers:           layers,
		Coverage:         EvaluateCoverage(sensors),
	}
}

// BoundedEventQueue implements a ring buffer for realtime SSE stream and backpressure.
type BoundedEventQueue struct {
	mu       sync.Mutex
	capacity int
	events   []KineticEvent
	drops    uint64
}

// NewBoundedEventQueue creates an event queue with fixed capacity.
func NewBoundedEventQueue(capacity int) *BoundedEventQueue {
	if capacity <= 0 {
		capacity = 250
	}
	return &BoundedEventQueue{
		capacity: capacity,
		events:   make([]KineticEvent, 0, capacity),
	}
}

// Push adds an event, dropping the oldest if capacity is exceeded.
func (q *BoundedEventQueue) Push(event KineticEvent) {
	q.mu.Lock()
	defer q.mu.Unlock()

	if len(q.events) >= q.capacity {
		q.events = q.events[1:]
		q.drops++
	}
	q.events = append(q.events, event)
}

// Snapshot returns a copy of current events and drop count.
func (q *BoundedEventQueue) Snapshot() ([]KineticEvent, uint64) {
	q.mu.Lock()
	defer q.mu.Unlock()

	out := make([]KineticEvent, len(q.events))
	copy(out, q.events)
	return out, q.drops
}

// Capacity returns the fixed event buffer capacity.
func (q *BoundedEventQueue) Capacity() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.capacity
}

// minInt and maxInt are the two small integer helpers the Kinetic core used to
// share with the root L7 validator. They live here so internal/kinetic does not
// import the L7 package (and never a root file).
func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
