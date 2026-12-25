// STATUS: DIAMANT VGT SUPREME
package sensors

// V6.3.0 AP-6: DNS tunnelling analytics (multi-signal, observe-only).
//
// The kernel captures bounded DNS query observations (UDP/53 sendto/sendmsg);
// this engine drains them on a 5 s cadence and runs the documented multi-signal
// test over a 5-minute sliding window (five 1-minute buckets):
//
//	a. subdomain Shannon entropy > 3.5 bits/char,
//	b. Zipf deviation: distinct subdomains / expected-distinct >= 3.0,
//	c. FQDN presentation length > 50 chars,
//	d. TXT/NULL share > 10 % of the domain's queries (>= 20 queries),
//	e. > 100 distinct subdomains in the last hour.
//
// An `XDR.DNS_TUNNEL` incident is produced only when **at least three signals
// fire simultaneously** for the same registrable domain; a single or double
// signal never escalates. The finding is evidence-first (mandatory evidence
// commit before the incident; an evidence failure is carried into the incident
// outcome), severity `high`, score 100, `Decision:"alert"`, `Action:"none"`,
// categories `network`/`c2`, and it is never kill-eligible: this engine has no
// path into the kill gate and derives no response action. GIEF v1.0 and SBC
// enrichment are attached later by `appendIncident` (not by this file).
//
// Bounds (all enforced, never grown on demand):
//
//   - 4096 query observations in the ring, 2048 tracked domains,
//   - 128 distinct-subdomain hash entries per domain for the 1-hour signal,
//   - 512 deduped domains (per-domain incident dedupe TTL 1 h),
//   - every text field that reaches evidence/events is truncated to a fixed
//     budget, and the overflow telemetry is rate-limited to one event per 5 min.
//
// The registrable-domain key is the documented "last two labels" heuristic. It
// is a heuristic, not a PSL implementation: single-label names (local search
// domains / pxy-style forwarders) use the label itself, and public-suffix corner
// cases (e.g. `co.uk`) are grouped under their last two labels. That is stated
// in the incident evidence rather than silently mis-grouped.
//
// Capability honesty: a core that does not advertise `DNS_CAPTURE_*` is a
// capability fact (info), never an XDR degradation. `DNSReport()` exposes
// `dns_observation: available|unavailable` so a later StyX phase-2/beacon
// consumer can use real DNS attribution instead of assuming it.

import (
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

const (
	// dnsCaptureDrainInterval is the DNS_EVENTS drain cadence.
	dnsCaptureDrainInterval = 5 * time.Second
	// dnsCaptureRetryInterval is the retry cadence after a drain failure (and
	// the cadence while the capability is absent).
	dnsCaptureRetryInterval = 10 * time.Second
	// dnsCaptureStatusInterval is the status (capability/arm/counter) cadence.
	dnsCaptureStatusInterval = 30 * time.Second
	// dnsWindowBucketCount / dnsWindowBucketWidth describe the sliding window.
	dnsWindowBucketCount = 5
	dnsWindowBucketWidth = time.Minute
	// dnsMaxObservations is the hard ring capacity for query observations.
	dnsMaxObservations = 4096
	// dnsMaxDomains is the hard capacity of the per-domain map.
	dnsMaxDomains = 2048
	// dnsMaxHourDistinct bounds the per-domain 1-hour distinct-subdomain set.
	dnsMaxHourDistinct = 128
	// dnsHourWindow / dnsIncidentDedupeTTL bound the 1-hour aggregations.
	dnsHourWindow        = time.Hour
	dnsIncidentDedupeTTL = time.Hour
	// dnsMaxIncidentDomains bounds the per-domain incident dedupe map.
	dnsMaxIncidentDomains = 512
	// dnsOverflowMinGap rate-limits the ring-overflow telemetry event.
	dnsOverflowMinGap = 5 * time.Minute
	// dnsEntropySampleCap bounds the bytes fed into one entropy estimate.
	dnsEntropySampleCap = 4096
	// Analysis thresholds (documented in the module comment).
	dnsEntropyThreshold      = 3.5
	dnsMinEntropyLabels      = 4
	dnsMinEntropyBytes       = 32
	dnsZipfRatioThreshold    = 3.0
	dnsZipfMinQueries        = 8
	dnsLongFQDNThreshold     = 50
	dnsTXTNULLShareThreshold = 0.10
	dnsTXTNULLMinQueries     = 20
	dnsHourlyDistinctLimit   = 100
	dnsMinSignals            = 3
	// dnsMaxSampleSubdomains bounds the evidence sample.
	dnsMaxSampleSubdomains = 3
	// dnsReportReasonBytes bounds operator-facing reason text.
	dnsReportReasonBytes = 240
	// dnsEventTextBytes bounds state-event message text.
	dnsEventTextBytes = 512
)

// dnsSignals enumerates the five documented signals in a stable order.
var dnsSignalNames = []string{
	"entropy",
	"zipf",
	"fqdn_length",
	"txt_null_share",
	"subdomains_per_hour",
}

// dnsCaptureCore is the subset of the privileged client the AP-6 DNS contract
// needs (an interface so tests need no socket and no kernel).
type dnsCaptureCore interface {
	DnsSet(enabled bool) error
	DnsEvents() ([]coreipc.CoreDnsEvent, uint64, error)
	DnsStatus() (coreipc.CoreDnsStatus, error)
}

// dnsObservation is one query observation inside the bounded sliding window.
type dnsObservation struct {
	bucket    int64
	domain    string
	subdomain string
	qname     string
	qtype     uint16
	longFQDN  bool
	pid       int
	uid       uint32
	comm      string
}

// dnsDomainState is the per-domain bookkeeping that outlives the 5-minute ring
// (the 1-hour distinct-subdomain signal).
type dnsDomainState struct {
	lastSeen     time.Time
	hourDistinct map[uint64]time.Time
}

// dnsDomainAggregate is the bounded per-domain projection of the 5-minute ring.
type dnsDomainAggregate struct {
	queries     int
	subdomains  map[string]struct{}
	txtNull     int
	longFQDN    bool
	firstPID    int
	firstUID    uint32
	firstComm   string
	sampleSubs  []string
	lastQName   string
	qtypes      []uint16
	lastQueryAt int64
}

// dnsTunnelSignals is the deterministic result of the five-signal evaluation.
type dnsTunnelSignals struct {
	count          int
	names          []string
	entropy        float64
	entropyHit     bool
	zipfRatio      float64
	zipfHit        bool
	distinct       int
	fqdnLong       bool
	txtShare       float64
	txtShareHit    bool
	hourlyDistinct int
	hourlyHit      bool
}

// dnsTunnelTrigger is one deduped candidate handed to the incident writer.
type dnsTunnelTrigger struct {
	domain      string
	signals     dnsTunnelSignals
	queries     int
	windowStart time.Time
	firstPID    int
	firstUID    uint32
	firstComm   string
	sampleSubs  []string
	qtypes      []uint16
}

// DNSTunnelEngine holds the bounded per-domain window state and capability.
type DNSTunnelEngine struct {
	mu              sync.Mutex
	core            dnsCaptureCore
	status          coreipc.CoreDnsStatus
	statusAt        time.Time
	statusErr       string
	capabilityKnown bool
	capabilitySeen  bool
	armedRequested  bool
	// observations is a fixed-size circular ring: never re-allocated on growth.
	observations     []dnsObservation
	observationHead  int
	observationCount int
	windowEvictions  uint64
	domains          map[string]*dnsDomainState
	seen             map[string]time.Time
	pidLastQuery     map[int]time.Time
	lastOverflow     time.Time
	queries          uint64
	droppedTotal     uint64
	incidents        uint64
	suppressed       uint64
}

// NewDNSTunnelEngine constructs the inert DNS tunnelling engine. It is called
// once from NewXDREngine; the capability is unknown until the first successful
// drain/status answer.
func NewDNSTunnelEngine() *DNSTunnelEngine {
	return &DNSTunnelEngine{
		domains:      make(map[string]*dnsDomainState),
		seen:         make(map[string]time.Time),
		pidLastQuery: make(map[int]time.Time),
	}
}

// bindCore latches the privileged client (the core pointer is immutable on the
// XDR engine, so the first non-nil binding is final).
func (t *DNSTunnelEngine) bindCore(core dnsCaptureCore) {
	if t == nil || core == nil {
		return
	}
	t.mu.Lock()
	if t.core == nil {
		t.core = core
	}
	t.mu.Unlock()
}

func (t *DNSTunnelEngine) coreSnapshot() dnsCaptureCore {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.core
}

func (t *DNSTunnelEngine) statusDue(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.statusAt.IsZero() || now.Sub(t.statusAt) >= dnsCaptureStatusInterval
}

func (t *DNSTunnelEngine) setStatusError(errText string) {
	if t == nil || errText == "" {
		return
	}
	t.mu.Lock()
	t.statusErr = "dns capture " + errText
	t.mu.Unlock()
}

func (t *DNSTunnelEngine) clearDrainError() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.statusErr != "" {
		t.statusErr = ""
	}
	t.mu.Unlock()
}

func (t *DNSTunnelEngine) armDue() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return !t.armedRequested
}

func (t *DNSTunnelEngine) markArmedRequested() {
	t.mu.Lock()
	t.armedRequested = true
	t.mu.Unlock()
}

// pollDnsTunnel runs one status + drain cycle and returns the next due time.
// Failure isolation: a status query failure never blocks the drain and vice
// versa; both use the bounded 10 s retry cadence on error.

func dnsBoundedText(text string, limit int) string {
	text = strings.TrimSpace(strings.Join(strings.Fields(text), " "))
	if limit > 0 && len(text) > limit {
		text = text[:limit]
	}
	return text
}
