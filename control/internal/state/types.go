// STATUS: DIAMANT VGT SUPREME
//
// Wave 2C: neutral state projection DTOs (Layer 2c).
//
// These are the historical package-main wire types of control/state.go. They
// live here so the pure state projection core does not depend on the root
// composition. control/state_compat.go keeps the old package-main names as
// type aliases: the JSON wire format, assignments and method sets are
// unchanged. State, Snapshot and the persistence/engine pointer hub stay in
// the root composition (documented 2C residual).
package state

import "time"

// Event is one operator-visible event of the control plane.
type Event struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"`
	Kind     string    `json:"kind"`
	Source   string    `json:"source"`
	Message  string    `json:"message"`
	Target   string    `json:"target,omitempty"`
}

type Telemetry struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	MemoryUsed    uint64  `json:"memory_used"`
	MemoryTotal   uint64  `json:"memory_total"`
	RXBytes       uint64  `json:"rx_bytes"`
	TXBytes       uint64  `json:"tx_bytes"`
	RXRate        float64 `json:"rx_rate"`
	TXRate        float64 `json:"tx_rate"`
	Interface     string  `json:"interface"`
}

// ProtectionDomain is one layer whose enforcement the operator relies on when
// the product claims "full protection".
type ProtectionDomain struct {
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Mode   string `json:"mode"`
	Detail string `json:"detail,omitempty"`
}

// ProtectionStatus is the single honest answer to "is full protection active?".
//
// It is derived from the effective enforcement state, never from a single release
// phase flag: a release in enforce whose XDR layer is still in observe (or whose
// core/censor/evidence layer is down) is restricted, and the gaps name exactly why.
type ProtectionStatus struct {
	Effective bool               `json:"effective"`
	Level     string             `json:"level"`
	Summary   string             `json:"summary"`
	Domains   []ProtectionDomain `json:"domains"`
	Gaps      []string           `json:"gaps"`
}

type DetectionRulesCount struct {
	BuiltinXDR  int `json:"builtin_xdr"`
	Custom      int `json:"custom"`
	Behavior    int `json:"behavior"`
	Kinetic     int `json:"kinetic"`
	L7          int `json:"l7"`
	ThreatFeeds int `json:"threat_feeds"`
	Total       int `json:"total"`
}

type StreamDiagnostics struct {
	ActiveClients    int        `json:"active_clients"`
	TotalConnects    int64      `json:"total_connects"`
	TotalDisconnects int64      `json:"total_disconnects"`
	LastHeartbeatAt  *time.Time `json:"last_heartbeat_at,omitempty"`
	WriteErrors      int64      `json:"write_errors"`
}
