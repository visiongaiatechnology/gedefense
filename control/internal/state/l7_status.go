// STATUS: DIAMANT VGT SUPREME
//
// L7 status and web-surface contracts, Wave 3/State-Hub S3d (Layer 2c).
//
// L7Status and the two web-surface types WebSurface/WebServer moved verbatim
// from the root composition (control/l7_types.go and
// control/l7_discovery_linux.go). Field names, types, JSON tags, field order,
// omitempty and the existing comments are unchanged: 3 types, 64 fields, 19
// omitempty. The historical package-main names stay type aliases in the files
// that used to define them (alias anchor A): L7Status in control/l7_types.go,
// WebSurface and WebServer in control/l7_discovery_linux.go and - because the
// scan is Linux-only - mirrored in control/l7_discovery_other.go for !linux
// builds. The attachment derivation, the custom marshaler and the four
// attachment reason constants live in l7_attach.go; they are methods and
// helpers of the same defined L7Status type.
package state

import "time"

type L7Status struct {
	Enabled           bool       `json:"enabled"`
	Mode              string     `json:"mode"`
	Healthy           bool       `json:"healthy"`
	Socket            string     `json:"socket,omitempty"`
	RequestsTotal     uint64     `json:"requests_total"`
	FindingsTotal     uint64     `json:"findings_total"`
	BlockedTotal      uint64     `json:"blocked_total"`
	RateLimitedTotal  uint64     `json:"rate_limited_total"`
	RejectedTotal     uint64     `json:"rejected_total"`
	ActiveConnections int32      `json:"active_connections"`
	LastInspection    *time.Time `json:"last_inspection,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
	InlineEnabled     bool       `json:"inline_enabled"`
	InlineHealthy     bool       `json:"inline_healthy"`
	// SelfTestOutcome and SelfTestAt record the last time the inspection path was
	// measured end to end rather than inferred from events.
	//
	// InlineHealthy is event-driven and sticky: it is set when the listener starts and
	// when a request traverses it, and cleared by any error, but nothing ever re-derives
	// it. A single transient accept error therefore left the inline path reported as
	// degraded indefinitely, and no amount of evidence to the contrary changed that - a
	// passing self-test proved the path worked and had no influence on the verdict at
	// all. Recording the measurement lets the stronger evidence win, within a bounded
	// window so a stale pass cannot mask a path that has since broken.
	SelfTestOutcome           string     `json:"self_test_outcome,omitempty"`
	SelfTestAt                *time.Time `json:"self_test_at,omitempty"`
	InlineSocket              string     `json:"inline_socket,omitempty"`
	InlineRequestsTotal       uint64     `json:"inline_requests_total"`
	InlineBlockedTotal        uint64     `json:"inline_blocked_total"`
	InlineRateLimitedTotal    uint64     `json:"inline_rate_limited_total"`
	InlineUpstreamErrorsTotal uint64     `json:"inline_upstream_errors_total"`
	InlineLastError           string     `json:"inline_last_error,omitempty"`
	// InlineUpstreamHealthy, InlineUpstreamLastError and InlineUpstreamDownSince are
	// the watchdog's evidence about l7.inline_upstream. The listener fields above
	// describe the edge socket the web server writes to; these three describe the
	// origin the edge proxies to, which is a different failure domain: the socket can
	// be bound and healthy while the upstream refuses every connection. The fields are
	// written by the watchdog and never derived from the listener verdict.
	//
	// LastError is sanitized: it names the class of the failure and never the raw dial
	// error, so the upstream address and any Unix-socket path stay out of the published
	// status. DownSince is the time of the first failed probe of the current outage,
	// not the time the second failure confirmed it, so the reported outage does not
	// start one watchdog interval late.
	InlineUpstreamHealthy   bool       `json:"inline_upstream_healthy"`
	InlineUpstreamLastError string     `json:"inline_upstream_last_error,omitempty"`
	InlineUpstreamDownSince *time.Time `json:"inline_upstream_down_since,omitempty"`
	// InlineFindingsTotal and InlineLastRequestAt make the inline edge a
	// first-class producer in the published status. Before they existed the only
	// inline facts were request/blocked counters, so a host that served all of its
	// traffic through the inline edge reported producer_attached=false.
	InlineFindingsTotal uint64     `json:"inline_findings_total"`
	InlineLastRequestAt *time.Time `json:"inline_last_request_at,omitempty"`
	// InlineProducerAttached states the inline edge's own verdict: the listener is
	// enabled, healthy and has inspected at least one request. It is published next
	// to ProducerAttached so a consumer never has to infer one from the other.
	InlineProducerAttached        bool   `json:"inline_producer_attached"`
	InlineAttachmentReason        string `json:"inline_attachment_reason,omitempty"`
	ResponsesInspectedTotal       uint64 `json:"responses_inspected_total"`
	ResponseFindingsTotal         uint64 `json:"response_findings_total"`
	ResponseInspectionErrorsTotal uint64 `json:"response_inspection_errors_total"`
	// Coverage, attachment and the discovered web surface are three separate facts and
	// are published as such, so a consumer can never derive one from another. An
	// operator sees engine health, whether a path is attached, and whether the host
	// even has web traffic to inspect.
	Coverage                 string     `json:"coverage"`
	TrafficPathAttached      bool       `json:"traffic_path_attached"`
	CoverageRequired         bool       `json:"coverage_required"`
	ProducerAttached         bool       `json:"producer_attached"`
	LastProducerSeen         *time.Time `json:"last_producer_seen,omitempty"`
	RequestsSeen             uint64     `json:"requests_seen"`
	LastRequestAt            *time.Time `json:"last_request_at,omitempty"`
	WebSurface               WebSurface `json:"web_surface"`
	WebSurfaceNote           string     `json:"web_surface_note,omitempty"`
	Miswired                 bool       `json:"miswired"`
	CoverageReason           string     `json:"coverage_reason,omitempty"`
	TrafficPathVerified      bool       `json:"traffic_path_verified"`
	TLSEnabled               bool       `json:"tls_enabled"`
	TLSPathVerified          bool       `json:"tls_path_verified"`
	TLSHandshakesTotal       uint64     `json:"tls_handshakes_total"`
	TLSFindingsTotal         uint64     `json:"tls_findings_total"`
	TLSLastHandshake         *time.Time `json:"tls_last_handshake,omitempty"`
	TLSLastError             string     `json:"tls_last_error,omitempty"`
	TLSFingerprintVersion    int        `json:"tls_fingerprint_version"`
	TLSFingerprintSource     string     `json:"tls_fingerprint_source,omitempty"`
	TLSFingerprintSignatures int        `json:"tls_fingerprint_signatures"`
	TLSFingerprintProfiles   int        `json:"tls_fingerprint_profiles"`
}

// WebSurface is what discovery found. It is deliberately separate from coverage: a
// detected server with no L7 attachment is the miswiring case, and the two facts must
// stay distinguishable in every consumer.
type WebSurface struct {
	Servers     []WebServer `json:"servers"`
	WebPorts    []int       `json:"web_ports"`
	AllPorts    []int       `json:"all_ports"`
	Detected    bool        `json:"detected"`
	Scanned     bool        `json:"scanned"`
	Reason      string      `json:"reason,omitempty"`
	Listeners   int         `json:"listeners"`
	ExpectsHTTP bool        `json:"expects_http"`
}

// WebServer is one recognised process, named by the allowlist rather than by the
// executable path, so no filesystem detail reaches a client.
type WebServer struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}
