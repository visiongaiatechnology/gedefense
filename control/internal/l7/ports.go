// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"net"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Sensor coverage vocabulary mirrored locally so internal/l7 never imports
// peer Layer-3 package internal/kinetic. Root adapters convert 1:1.
const (
	CoverageOnline        = "online"
	CoverageDegraded      = "degraded"
	CoverageOffline       = "offline"
	CoverageDisabled      = "disabled"
	CoverageNotApplicable = "not_applicable"
	LayerApplicationL7    = "application_l7"
)

// SensorCoverage is the L7-local mirror of the Kinetic sensor coverage DTO.
type SensorCoverage struct {
	Name           string     `json:"name"`
	Layer          string     `json:"layer"`
	Status         string     `json:"status"`
	Required       bool       `json:"required"`
	SelfTest       string     `json:"self_test"`
	CoverageReason string     `json:"coverage_reason"`
	LastOK         *time.Time `json:"last_ok,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
}

// AirlockResult is the narrow malware-inspector verdict consumed by L7.
type AirlockResult struct {
	ThreatType string
	RiskScore  int
	SHA256     string
}

// AirlockInspector inspects multipart uploads and raw opaque request bodies.
type AirlockInspector interface {
	InspectBytes(filename string, data []byte) (*AirlockResult, error)
	InspectRequestBody(contentType string, body []byte) (*AirlockResult, error)
}

// CMSAdapter connects the optional CMS detector and trusted-editor surface.
type CMSAdapter interface {
	ObserveRequest(req NormalizedRequest)
	ObserveResponse(host string, headers http.Header, bodyPrefix []byte)
	Trusted(remoteIP, host string, now time.Time) bool
	ShouldRelax(req NormalizedRequest) bool
	RelaxedClientBudget(host string) (int, int)
	TrustedEditorSurface(req NormalizedRequest) bool
}

// XDRSink receives L7 inspection findings and exposes the shared Airlock.
type XDRSink interface {
	Airlock() AirlockInspector
	RecordL7Inspection(req NormalizedRequest, response L7InspectionResponse)
	RecordL7ResponseInspection(req NormalizedRequest, statusCode int, findings []L7Finding)
}

// StateHost is the narrow subset of *State required by L7Service,
// L7EdgeService, the upstream watchdog and the self-test.
type StateHost interface {
	AddEvent(event state.Event)
	SetSensorCoverage(cov SensorCoverage)
	SnapshotL7() state.L7Status
	UpdateL7Status(fn func(*state.L7Status))
}

// EngineDeps injects optional host integrations into NewEngine. Nil fields
// preserve fail-closed behavior without implicit trust.
type EngineDeps struct {
	XDR              XDRSink
	ReleaseStatus    func() state.ReleaseStatus
	EgressClassifier func(ip net.IP) (bool, string)
	SelfCronMatcher  func(req NormalizedRequest) bool
	IsScriptableExt  func(ext string) bool
}

// validRequestID validates a request identifier using pure ASCII bounds
// (equivalent to ^[A-Za-z0-9_-]{16,96}$) without static regex compilation.
func validRequestID(id string) bool {
	if len(id) < 16 || len(id) > 96 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}
