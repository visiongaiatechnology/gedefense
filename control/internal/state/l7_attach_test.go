package state

// Internal tests for the L7 attachment semantics moved in S3d (l7_attach.go):
// pure counter derivation, the four reason states, counter underflow guards,
// ApplyAttachmentSemantics vs. wire agreement over the attachment matrix, the
// nil receiver, the exported constant values and the helper/marshaler identity.
// The exact JSON goldens and the aggregation bytes are pinned in
// l7_status_test.go; the root facade is in control/state_s3d_compat_test.go.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestL7InlineTrafficVerified(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status L7Status
		want   bool
	}{
		{"disabled", L7Status{}, false},
		{"unhealthy with traffic", L7Status{InlineEnabled: true, InlineRequestsTotal: 2}, false},
		{"healthy silent", L7Status{InlineEnabled: true, InlineHealthy: true}, false},
		{"healthy no requests", L7Status{InlineEnabled: true, InlineHealthy: true}, false},
		{"verified", L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 2}, true},
		{"disabled but healthy counters", L7Status{InlineHealthy: true, InlineRequestsTotal: 2}, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := L7InlineTrafficVerified(test.status); got != test.want {
				t.Fatalf("L7InlineTrafficVerified = %v, want %v", got, test.want)
			}
		})
	}
}

func TestL7AttachmentFlagsFromCounters(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		status   L7Status
		inline   bool
		producer bool
		attached bool
	}{
		{
			name:     "inline_verified",
			status:   L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 2},
			inline:   true,
			producer: true,
			attached: true,
		},
		{
			name:     "inline_awaiting",
			status:   L7Status{InlineEnabled: true, InlineHealthy: true},
			inline:   false,
			producer: false,
			attached: true,
		},
		{
			name:     "inline_unhealthy",
			status:   L7Status{InlineEnabled: true, InlineRequestsTotal: 2},
			inline:   false,
			producer: false,
			attached: false,
		},
		{
			name:     "socket_producer",
			status:   L7Status{RequestsTotal: 3},
			inline:   false,
			producer: true,
			attached: true,
		},
		{
			name:     "tls_telemetry",
			status:   L7Status{TLSHandshakesTotal: 1},
			inline:   false,
			producer: false,
			attached: true,
		},
		{
			name:     "disabled",
			status:   L7Status{},
			inline:   false,
			producer: false,
			attached: false,
		},
		{
			name:     "inline_disabled_with_counters",
			status:   L7Status{InlineHealthy: true, InlineRequestsTotal: 2},
			inline:   false,
			producer: false,
			attached: false,
		},
		{
			name:     "mixed_socket_and_inline",
			status:   L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 2, RequestsTotal: 5},
			inline:   true,
			producer: true,
			attached: true,
		},
		{
			name:     "unhealthy_inline_with_tls",
			status:   L7Status{InlineEnabled: true, InlineRequestsTotal: 2, TLSHandshakesTotal: 1},
			inline:   false,
			producer: false,
			attached: true,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			inline, producer, attached := L7AttachmentFlags(test.status)
			if inline != test.inline || producer != test.producer || attached != test.attached {
				t.Fatalf("flags mismatch: inline=%v producer=%v attached=%v, want %v/%v/%v",
					inline, producer, attached, test.inline, test.producer, test.attached)
			}
			clone := test.status
			clone.ApplyAttachmentSemantics()
			if clone.InlineProducerAttached != test.inline || clone.ProducerAttached != test.producer || clone.TrafficPathAttached != test.attached {
				t.Fatalf("ApplyAttachmentSemantics mismatch: %#v", clone)
			}
			if clone.InlineAttachmentReason != L7InlineAttachmentReason(clone) {
				t.Fatalf("reason mismatch: %q != %q", clone.InlineAttachmentReason, L7InlineAttachmentReason(clone))
			}
			if clone.InlineAttachmentReason == "" {
				t.Fatal("the attachment reason is empty")
			}
			// TrafficPathVerified is the stricter verdict: verified traffic observed.
			verified := test.inline || L7SocketRequests(test.status) > 0 || test.status.TLSHandshakesTotal > 0
			if clone.TrafficPathVerified != verified {
				t.Fatalf("TrafficPathVerified = %v, want %v", clone.TrafficPathVerified, verified)
			}
		})
	}
}

func TestL7InlineAttachmentReason(t *testing.T) {
	t.Parallel()
	const verifiedPrefix = "inline listener has inspected request traffic"
	if L7InlineAttachmentDisabled != "inline edge is disabled by configuration" {
		t.Fatalf("disabled reason drifted: %q", L7InlineAttachmentDisabled)
	}
	if L7InlineAttachmentUnhealthy != "inline listener is not healthy and has not been verified" {
		t.Fatalf("unhealthy reason drifted: %q", L7InlineAttachmentUnhealthy)
	}
	if L7InlineAttachmentAwaiting != "inline listener is attached and healthy, awaiting the first inspected request" {
		t.Fatalf("awaiting reason drifted: %q", L7InlineAttachmentAwaiting)
	}
	if L7InlineAttachmentVerified != verifiedPrefix {
		t.Fatalf("verified reason drifted: %q", L7InlineAttachmentVerified)
	}
	cases := []struct {
		name   string
		status L7Status
		want   string
	}{
		{"disabled", L7Status{}, L7InlineAttachmentDisabled},
		{"disabled_with_healthy_counters", L7Status{InlineHealthy: true, InlineRequestsTotal: 9}, L7InlineAttachmentDisabled},
		{"unhealthy", L7Status{InlineEnabled: true}, L7InlineAttachmentUnhealthy},
		{"unhealthy_with_traffic", L7Status{InlineEnabled: true, InlineRequestsTotal: 4}, L7InlineAttachmentUnhealthy},
		{"awaiting", L7Status{InlineEnabled: true, InlineHealthy: true}, L7InlineAttachmentAwaiting},
		{"verified", L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 16}, verifiedPrefix + " (16 request(s) inspected)"},
		{"verified_single_request", L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 1}, verifiedPrefix + " (1 request(s) inspected)"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got := L7InlineAttachmentReason(test.status)
			if got != test.want {
				t.Fatalf("reason = %q, want %q", got, test.want)
			}
			if test.name == "verified" || test.name == "verified_single_request" {
				if !strings.Contains(got, "request(s) inspected") {
					t.Fatalf("verified reason does not report the inspected count: %q", got)
				}
			}
		})
	}
}

func TestL7SocketCounterDerivation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		status   L7Status
		requests uint64
		blocked  uint64
		findings uint64
	}{
		{"zero", L7Status{}, 0, 0, 0},
		{"socket_only", L7Status{RequestsTotal: 7, BlockedTotal: 2, FindingsTotal: 3}, 7, 2, 3},
		{
			"inline_only",
			L7Status{InlineRequestsTotal: 16, InlineBlockedTotal: 3, InlineFindingsTotal: 5, ResponseFindingsTotal: 4},
			0, 0, 0,
		},
		{
			"raw_socket_below_inline",
			L7Status{
				RequestsTotal: 7, InlineRequestsTotal: 16,
				BlockedTotal: 2, InlineBlockedTotal: 3,
				FindingsTotal: 1, InlineFindingsTotal: 5, ResponseFindingsTotal: 4,
			},
			7, 2, 1,
		},
		{
			"aggregated",
			L7Status{
				RequestsTotal: 23, InlineRequestsTotal: 16,
				BlockedTotal: 5, InlineBlockedTotal: 3,
				FindingsTotal: 10, InlineFindingsTotal: 5, ResponseFindingsTotal: 4,
			},
			7, 2, 1,
		},
		{
			"equal_no_underflow",
			L7Status{
				RequestsTotal: 16, InlineRequestsTotal: 16,
				BlockedTotal: 3, InlineBlockedTotal: 3,
				FindingsTotal: 9, InlineFindingsTotal: 5, ResponseFindingsTotal: 4,
			},
			0, 0, 0,
		},
		{
			"findings_equal_response_and_inline",
			L7Status{FindingsTotal: 4, ResponseFindingsTotal: 4},
			0, 0, 0,
		},
		{
			"findings_below_inline_and_response",
			L7Status{FindingsTotal: 2, InlineFindingsTotal: 1, ResponseFindingsTotal: 4},
			0, 0, 2,
		},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := L7SocketRequests(test.status); got != test.requests {
				t.Errorf("L7SocketRequests = %d, want %d", got, test.requests)
			}
			if got := L7SocketBlocked(test.status); got != test.blocked {
				t.Errorf("L7SocketBlocked = %d, want %d", got, test.blocked)
			}
			if got := L7SocketFindings(test.status); got != test.findings {
				t.Errorf("L7SocketFindings = %d, want %d", got, test.findings)
			}
		})
	}
}

// TestL7AttachmentSemanticsAgreeWithWire runs the full attachment matrix
// (inline listener state x socket traffic x TLS telemetry) and proves that the
// in-place derivation and the custom marshaler publish the same verdict, the
// same reason and the same aggregated counters.
func TestL7AttachmentSemanticsAgreeWithWire(t *testing.T) {
	t.Parallel()
	inlineStates := []struct {
		name    string
		enabled bool
		healthy bool
		reqs    uint64
	}{
		{"disabled", false, false, 0},
		{"enabled_unhealthy_silent", true, false, 0},
		{"enabled_unhealthy_traffic", true, false, 4},
		{"enabled_healthy_awaiting", true, true, 0},
		{"enabled_healthy_verified", true, true, 4},
	}
	var cases int
	for _, inline := range inlineStates {
		for _, socketRequests := range []uint64{0, 5} {
			for _, tlsHandshakes := range []uint64{0, 2} {
				status := L7Status{
					Enabled:                true,
					Healthy:                true,
					InlineEnabled:          inline.enabled,
					InlineHealthy:          inline.healthy,
					InlineRequestsTotal:    inline.reqs,
					InlineBlockedTotal:     1,
					InlineFindingsTotal:    2,
					InlineRateLimitedTotal: 7,
					ResponseFindingsTotal:  3,
					RequestsTotal:          socketRequests + inline.reqs,
					BlockedTotal:           1,
					FindingsTotal:          2,
					RateLimitedTotal:       3,
					TLSHandshakesTotal:     tlsHandshakes,
				}
				label := inline.name + "/socket=" + map[bool]string{true: "5", false: "0"}[socketRequests > 0] + "/tls=" + map[bool]string{true: "2", false: "0"}[tlsHandshakes > 0]
				cases++
				t.Run(label, func(t *testing.T) {
					clone := status
					clone.ApplyAttachmentSemantics()

					raw, err := json.Marshal(status)
					if err != nil {
						t.Fatalf("marshal: %v", err)
					}
					var wire map[string]any
					if err := json.Unmarshal(raw, &wire); err != nil {
						t.Fatalf("unmarshal: %v", err)
					}
					if wire["inline_producer_attached"] != clone.InlineProducerAttached {
						t.Errorf("inline_producer_attached wire=%v apply=%v", wire["inline_producer_attached"], clone.InlineProducerAttached)
					}
					if wire["producer_attached"] != clone.ProducerAttached {
						t.Errorf("producer_attached wire=%v apply=%v", wire["producer_attached"], clone.ProducerAttached)
					}
					if wire["traffic_path_attached"] != clone.TrafficPathAttached {
						t.Errorf("traffic_path_attached wire=%v apply=%v", wire["traffic_path_attached"], clone.TrafficPathAttached)
					}
					if wire["traffic_path_verified"] != clone.TrafficPathVerified {
						t.Errorf("traffic_path_verified wire=%v apply=%v", wire["traffic_path_verified"], clone.TrafficPathVerified)
					}
					if wire["inline_attachment_reason"] != clone.InlineAttachmentReason {
						t.Errorf("inline_attachment_reason wire=%v apply=%q", wire["inline_attachment_reason"], clone.InlineAttachmentReason)
					}
					inline, producer, attached := L7AttachmentFlags(status)
					if inline != clone.InlineProducerAttached || producer != clone.ProducerAttached || attached != clone.TrafficPathAttached {
						t.Errorf("L7AttachmentFlags disagrees with ApplyAttachmentSemantics: %v/%v/%v vs %v/%v/%v",
							inline, producer, attached, clone.InlineProducerAttached, clone.ProducerAttached, clone.TrafficPathAttached)
					}
					// Counter aggregation: inline traffic is folded into the wire totals,
					// rate_limited_total stays pass-through (the inline edge has no limiter).
					if got, want := uint64(wire["requests_total"].(float64)), L7SocketRequests(status)+status.InlineRequestsTotal; got != want {
						t.Errorf("requests_total wire=%d want=%d", got, want)
					}
					if got, want := uint64(wire["blocked_total"].(float64)), L7SocketBlocked(status)+status.InlineBlockedTotal; got != want {
						t.Errorf("blocked_total wire=%d want=%d", got, want)
					}
					if got, want := uint64(wire["findings_total"].(float64)), L7SocketFindings(status)+status.InlineFindingsTotal+status.ResponseFindingsTotal; got != want {
						t.Errorf("findings_total wire=%d want=%d", got, want)
					}
					if got := uint64(wire["rate_limited_total"].(float64)); got != status.RateLimitedTotal {
						t.Errorf("rate_limited_total wire=%d, want pass-through %d", got, status.RateLimitedTotal)
					}
				})
			}
		}
	}
	if cases != 20 {
		t.Fatalf("attachment matrix lost cases: %d", cases)
	}
}

func TestL7ApplyAttachmentSemanticsNilReceiver(t *testing.T) {
	t.Parallel()
	var status *L7Status
	status.ApplyAttachmentSemantics()
	if status != nil {
		t.Fatal("nil receiver changed")
	}
	var zero L7Status
	(&zero).ApplyAttachmentSemantics()
	if zero.InlineProducerAttached || zero.ProducerAttached || zero.TrafficPathAttached || zero.TrafficPathVerified {
		t.Fatalf("zero status derived attached flags: %#v", zero)
	}
	if zero.InlineAttachmentReason != L7InlineAttachmentDisabled {
		t.Fatalf("zero status reason = %q, want disabled", zero.InlineAttachmentReason)
	}
}
