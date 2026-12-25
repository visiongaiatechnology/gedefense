// STATUS: DIAMANT VGT SUPREME
//
// L7 attachment semantics and the custom L7Status JSON marshaler, Wave 3/State-Hub
// S3d (Layer 2c).
//
// The four attachment reason constants, the six pure derivation helpers,
// ApplyAttachmentSemantics and the value-receiver MarshalJSON moved verbatim from
// control/l7_types.go. Only the unexported package-main names became exported
// names in internal/state (L7...); the strings, formulas and the wire bytes are
// identical. The root composition reaches them through the L7Status alias anchor
// in control/l7_types.go (the inline edge publisher calls
// ApplyAttachmentSemantics). State, Snapshot, locking, routes and counters are
// untouched by this move.
package state

import (
	"encoding/json"
	"fmt"
)

// L7 attachment semantics.
//
// Two independent traffic paths can feed the L7 engine: the envelope producer on the
// inspection socket and the inline edge, which proxies real HTTP through a Unix socket.
// The inline edge is not a fallback for the producer path; it is the first-class path
// for hosts whose web server cannot post envelopes, and it must be reported as a
// producer. Historically ProducerAttached was derived from the socket-producer counter
// alone, so an inline deployment kept reporting producer_attached=false while it was
// inspecting and blocking every request.
//
// The three facts stay separate and are each derived from observed counters:
//   - inline_producer_attached: the inline listener is enabled, healthy and has
//     inspected at least one request (a bound-but-silent socket is NOT a producer);
//   - traffic_path_attached: one of the paths is wired and usable (inline listener
//     bound and healthy, socket producer traffic, or TLS telemetry);
//   - traffic_path_verified: the derived coverage verdict says verified traffic exists,
//     and the inline path never claims verification without an inspected request.
const (
	L7InlineAttachmentDisabled  = "inline edge is disabled by configuration"
	L7InlineAttachmentUnhealthy = "inline listener is not healthy and has not been verified"
	L7InlineAttachmentAwaiting  = "inline listener is attached and healthy, awaiting the first inspected request"
	L7InlineAttachmentVerified  = "inline listener has inspected request traffic"
)

// L7InlineTrafficVerified reports whether the inline edge has actually inspected
// traffic: enabled, healthy and at least one request counted. Any one of those missing
// means the inline path is not a verified producer.
func L7InlineTrafficVerified(status L7Status) bool {
	return status.InlineEnabled && status.InlineHealthy && status.InlineRequestsTotal > 0
}

func L7InlineAttachmentReason(status L7Status) string {
	switch {
	case !status.InlineEnabled:
		return L7InlineAttachmentDisabled
	case !status.InlineHealthy:
		return L7InlineAttachmentUnhealthy
	case status.InlineRequestsTotal == 0:
		return L7InlineAttachmentAwaiting
	default:
		return fmt.Sprintf("%s (%d request(s) inspected)", L7InlineAttachmentVerified, status.InlineRequestsTotal)
	}
}

// L7SocketRequests derives the socket-producer request count from a status that may
// already carry inline traffic. The counters are additive and the publisher may have
// written either the raw producer count or the aggregate, so the difference is taken
// only when it cannot go negative. With several producers this is an estimate until the
// next inline publish rewrites the aggregate; for the inline-only deployment it is
// exact.
func L7SocketRequests(status L7Status) uint64 {
	if status.RequestsTotal >= status.InlineRequestsTotal {
		return status.RequestsTotal - status.InlineRequestsTotal
	}
	return status.RequestsTotal
}

func L7SocketBlocked(status L7Status) uint64 {
	if status.BlockedTotal >= status.InlineBlockedTotal {
		return status.BlockedTotal - status.InlineBlockedTotal
	}
	return status.BlockedTotal
}

func L7SocketFindings(status L7Status) uint64 {
	inlineFindings := status.InlineFindingsTotal + status.ResponseFindingsTotal
	if status.FindingsTotal >= inlineFindings {
		return status.FindingsTotal - inlineFindings
	}
	return status.FindingsTotal
}

// L7AttachmentFlags derives the attachment verdict purely from observed counters.
func L7AttachmentFlags(status L7Status) (inlineProducer, producerAttached, trafficPathAttached bool) {
	inlineProducer = L7InlineTrafficVerified(status)
	socketProducer := L7SocketRequests(status) > 0
	producerAttached = socketProducer || inlineProducer
	inlineAttached := status.InlineEnabled && status.InlineHealthy
	trafficPathAttached = inlineAttached || socketProducer || status.TLSHandshakesTotal > 0
	return inlineProducer, producerAttached, trafficPathAttached
}

// ApplyAttachmentSemantics rewrites the derived attachment fields in place. It is
// called by the inline edge publisher, which observes the inline counters directly.
func (status *L7Status) ApplyAttachmentSemantics() {
	if status == nil {
		return
	}
	inlineProducer, producerAttached, trafficPathAttached := L7AttachmentFlags(*status)
	status.InlineProducerAttached = inlineProducer
	status.ProducerAttached = producerAttached
	status.TrafficPathAttached = trafficPathAttached
	status.TrafficPathVerified = inlineProducer || L7SocketRequests(*status) > 0 || status.TLSHandshakesTotal > 0
	status.InlineAttachmentReason = L7InlineAttachmentReason(*status)
}

// MarshalJSON publishes the attachment verdict and the aggregated counters.
//
// The status has two publishers: the inspection service, which owns the socket-producer
// counters, and the inline edge, which owns the inline counters. Neither can see the
// other's atomics, and the last publisher wins. Deriving the verdict at serialization
// time keeps the wire format correct even when the other publisher wrote last, which is
// exactly the gap that made a live host report producer_attached=false with verified
// inline traffic.
//
// The four totals aggregate inline traffic: requests_total, findings_total,
// blocked_total and rate_limited_total are the numbers an operator and the JSON
// consumers read. rate_limited_total has no inline component because the inline edge
// has no rate limiter; it is passed through unchanged.
func (status L7Status) MarshalJSON() ([]byte, error) {
	type plain L7Status
	view := plain(status)

	inlineVerified := L7InlineTrafficVerified(status)
	socketRequests := L7SocketRequests(status)
	inlineAttached := status.InlineEnabled && status.InlineHealthy

	view.InlineProducerAttached = inlineVerified
	view.ProducerAttached = socketRequests > 0 || inlineVerified
	view.TrafficPathAttached = inlineAttached || socketRequests > 0 || status.TLSHandshakesTotal > 0
	view.InlineAttachmentReason = L7InlineAttachmentReason(status)
	view.RequestsTotal = socketRequests + status.InlineRequestsTotal
	view.BlockedTotal = L7SocketBlocked(status) + status.InlineBlockedTotal
	view.FindingsTotal = L7SocketFindings(status) + status.InlineFindingsTotal + status.ResponseFindingsTotal

	// No false "full": a verified path requires observed HTTP traffic. A stale flag
	// from an earlier computation must not survive an idle or degraded inline path.
	// The positive case must be derived here as well, because the wire contract is
	// what the dashboard and the protection status consume; a verified inline edge
	// that succeeded after the last socket publisher wrote the struct still counts.
	view.TrafficPathVerified = socketRequests > 0 || inlineVerified || status.TLSHandshakesTotal > 0
	if status.InlineEnabled && !status.InlineHealthy && socketRequests == 0 && status.TLSHandshakesTotal == 0 {
		view.TrafficPathVerified = false
	}

	return json.Marshal(view)
}
