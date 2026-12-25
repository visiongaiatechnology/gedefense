// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// POINT 3 / P3-T2: STYX_BEACON detector (docs/POINT3-EGRESS-BEACON.md §8.2).
// Passive Phase-1 sensor: no response, no fake DNS/rx claims, mode=off reports off.
// Welle 4 / S1: moved from control/styx_beacon.go; the flow state stays private
// to this package and the incident sink is the only output path.
import (
	"container/list"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	MaxTrackedBeaconFlows      = 8192
	MaxFlowsPerCgroup          = 64
	FlowTTLSeconds             = 900
	MaxIncidentsPerMinute      = 6
	DedupeSeconds              = 300
	localPrefixRefreshInterval = 60 * time.Second
	kernelThreadCacheTTL       = 5 * time.Minute
	kernelThreadCacheLimit     = 256
)
const (
	StyxBeaconEventPeriodicity = "BEACON_PERIODICITY"
	StyxBeaconEventAsymmetry   = "EXFIL_ASYMMETRY"
	StyxBeaconEventDirectIP    = "DIRECT_IP_NO_DNS"
	StyxBeaconRulePeriodicity  = "STYX.BEACON.PERIODIC"
	StyxBeaconRuleAsymmetry    = "STYX.EXFIL.ASYMMETRY"
	StyxBeaconRuleDirectIP     = "STYX.EGRESS.DIRECT_IP"
	styxBeaconSensorName       = "STYX_BEACON"
)

type StyxBeaconConfig struct {
	Enabled             bool
	Mode                string
	FlowCapabilityKnown bool
	// RxObservationAvailable=false in Phase 1: no ingress deltas => no ratio claim.
	// Phase 2 keeps this Phase-1 gate untouched: the beacon detector still does
	// not pair ingress deltas into its egress aggregates, so the asymmetry rule
	// must not claim a ratio. The *capability* fact (the AP-6 cgroup_skb/ingress
	// observer is attached and is the source of the phase-2 PCR telemetry) is
	// reported separately through RxObservationCapability; it only enriches
	// incident metadata/reporting and never changes a score or a decision.
	RxObservationAvailable, DNSObservationAvailable bool
	RxObservationCapability                         bool
	ResolverPrefixes                                []netip.Prefix
	AllowPrefixes                                   []netip.Prefix
	LocalPrefixes                                   []netip.Prefix
	LocalPrefixSource                               func() []netip.Prefix
	KernelSoftirqCheck                              func(pid int) bool
	DNSAttribution                                  func(pid int, since time.Time) bool
	CanaryCorrelation                               func(cgroupID uint64, pid int, since time.Time) bool
	Now                                             func() time.Time
	PruneInterval                                   time.Duration
}
type beaconFlowKey struct {
	cgroupID uint64
	pid      int
	uid      uint32
	family   uint8
	proto    uint8
	dstIP    netip.Addr
	dstPort  uint16
}
type beaconAggregate struct {
	key                      beaconFlowKey
	comm                     string
	lastSeen                 time.Time
	lastTSNS                 uint64
	samples                  int64
	intervalMean, intervalM2 float64
	txBytes, rxBytes         uint64
	lastDNSSeen              bool
	lastScore                int
	lastSignals, lastRules   []string
	lastEvent, lastCategory  string
	lastDecision             string
}
type kthreadCacheEntry struct {
	isKthread bool
	checkedAt time.Time
}

type StyxBeaconEngine struct {
	mu                                                                      sync.Mutex
	cfg                                                                     StyxBeaconConfig
	story                                                                   StoryIngestor
	sink                                                                    func(state.XDRIncident) error
	flows                                                                   map[beaconFlowKey]*list.Element
	order                                                                   *list.List // front = most recent, back = LRU victim
	perCgroup                                                               map[uint64]int
	dedupe                                                                  map[string]time.Time
	incidents                                                               []time.Time
	localPrefixes                                                           []netip.Prefix
	localPrefixRefreshedAt                                                  time.Time
	kthreadCache                                                            map[int]kthreadCacheEntry
	degraded                                                                bool
	overflowPolls, cleanPolls                                               int
	events, emittedIncidents, suppressed, dropped, overflowRecords, evicted uint64
}
type StyxBeaconFlowSnapshot struct {
	CgroupID uint64   `json:"cgroup_id"`
	PID      int      `json:"pid"`
	Remote   string   `json:"remote"`
	TxBytes  uint64   `json:"tx_bytes"`
	RxBytes  uint64   `json:"rx_bytes"`
	Score    int      `json:"score"`
	Signals  []string `json:"signals,omitempty"`
	Comm     string   `json:"comm,omitempty"`
}
type StyxBeaconSnapshot struct {
	SensorState, DNSObservation                       string
	Flows                                             int
	Top                                               []StyxBeaconFlowSnapshot
	Events, Incidents, Suppressed, Dropped, Overflows uint64
	// RxObservation is the AP-6 ingress RX capability fact ("available" /
	// "unavailable"); it is reporting metadata only and does not change the
	// Phase-1 asymmetry gate.
	RxObservation string
}

func NewStyxBeaconEngine(cfg StyxBeaconConfig, story StoryIngestor, sink func(state.XDRIncident) error) *StyxBeaconEngine {
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	if cfg.PruneInterval <= 0 {
		cfg.PruneInterval = 5 * time.Second
	}
	engine := &StyxBeaconEngine{
		cfg: cfg, story: story, sink: sink,
		flows:        make(map[beaconFlowKey]*list.Element),
		order:        list.New(),
		perCgroup:    make(map[uint64]int),
		dedupe:       make(map[string]time.Time),
		kthreadCache: make(map[int]kthreadCacheEntry),
	}
	if cfg.LocalPrefixSource != nil {
		engine.localPrefixes = cfg.LocalPrefixSource()
		engine.localPrefixRefreshedAt = cfg.Now().UTC()
	}
	return engine
}

func (b *StyxBeaconEngine) SensorState() string {
	if b == nil {
		return "unavailable"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sensorStateLocked()
}

// SetRxObservationCapability records the AP-6 ingress RX capability fact
// (additive, V6.3.0). It is reporting metadata only: the Phase-1
// `RxObservationAvailable` asymmetry gate is intentionally NOT changed by it,
// because the beacon detector still does not pair inbound deltas into its
// egress aggregates. The phase-2 PCR engine is the consumer of real RX data.
func (b *StyxBeaconEngine) SetRxObservationCapability(available bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cfg.RxObservationCapability = available
	b.mu.Unlock()
}

// styxRxObservationText renders the capability fact for incident metadata and
// snapshots.
func styxRxObservationText(available bool) string {
	if available {
		return "available"
	}
	return "unavailable"
}

func (b *StyxBeaconEngine) sensorStateLocked() string {
	if !b.cfg.Enabled || !b.cfg.FlowCapabilityKnown {
		return "unavailable"
	}
	if !(b.cfg.Mode == settings.StyxModeMonitor || b.cfg.Mode == settings.StyxModeEnforce) {
		// §6.1: mode=off short-circuits the kernel hook before flow logging.
		return "off"
	}
	if b.degraded {
		return "degraded"
	}
	return "active"
}

func (b *StyxBeaconEngine) RecordFlows(events []coreipc.CoreStyxFlowEvent) []state.XDRIncident {
	if b == nil || len(events) == 0 {
		return nil
	}
	now := b.cfg.Now().UTC()
	b.mu.Lock()
	if !b.cfg.Enabled || !b.cfg.FlowCapabilityKnown || !(b.cfg.Mode == settings.StyxModeMonitor || b.cfg.Mode == settings.StyxModeEnforce) {
		b.mu.Unlock()
		return nil
	}
	b.refreshLocalPrefixesLocked(now)
	b.events += uint64(len(events))
	incidents := make([]state.XDRIncident, 0, 1)
	for i := range events {
		if incident, ok := b.observeLocked(events[i], now); ok {
			incidents = append(incidents, incident)
		}
	}
	b.pruneLocked(now)
	b.mu.Unlock()
	for _, incident := range incidents {
		if b.sink != nil {
			_ = b.sink(incident)
		}
	}
	return incidents
}
func (b *StyxBeaconEngine) observeLocked(event coreipc.CoreStyxFlowEvent, now time.Time) (state.XDRIncident, bool) {
	address, addressOK := netip.AddrFromSlice(event.DstIP)
	if (event.Family != 4 && event.Family != 6) || (event.Proto != 0 && event.Proto != 6 && event.Proto != 17) ||
		(event.Direction != 1 && event.Direction != 2) || event.Verdict > 5 || event.Packets == 0 || event.PID < 0 {
		b.dropped++
		return state.XDRIncident{}, false
	}
	address = address.Unmap()
	if !addressOK || !address.IsValid() || address.IsUnspecified() || (event.Family == 4) != address.Is4() {
		b.dropped++
		return state.XDRIncident{}, false
	}
	if isIgnoredNonExternalFlow(event, address) ||
		b.isVerifiedSoftirqLocked(event, now) ||
		slices.ContainsFunc(b.cfg.AllowPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
		return state.XDRIncident{}, false
	}
	key := beaconFlowKey{cgroupID: event.CgroupID, pid: event.PID, uid: event.UID,
		family: event.Family, proto: event.Proto, dstIP: address, dstPort: event.DstPort}
	element, exists := b.flows[key]
	if !exists {
		if b.perCgroup[key.cgroupID] >= MaxFlowsPerCgroup {
			b.dropped++
			return state.XDRIncident{}, false
		}
		if b.order.Len() >= MaxTrackedBeaconFlows {
			if victim := b.order.Back(); victim != nil {
				b.removeLocked(victim)
				b.evicted++
			}
		}
		element = b.order.PushFront(&beaconAggregate{key: key, lastSeen: now})
		b.flows[key] = element
		b.perCgroup[key.cgroupID]++
	}
	aggregate := element.Value.(*beaconAggregate)
	b.order.MoveToFront(element)
	b.updateLocked(aggregate, event, now)
	if !b.evaluateLocked(aggregate, now) {
		return state.XDRIncident{}, false
	}
	return b.buildIncidentLocked(aggregate, now), true
}
func (b *StyxBeaconEngine) updateLocked(aggregate *beaconAggregate, event coreipc.CoreStyxFlowEvent, now time.Time) {
	aggregate.lastSeen = now
	if aggregate.comm == "" {
		aggregate.comm = SanitizeBeaconComm(event.Comm)
	}
	if event.TimestampNS > 0 {
		if aggregate.lastTSNS > 0 && event.TimestampNS > aggregate.lastTSNS {
			if deltaNS := event.TimestampNS - aggregate.lastTSNS; deltaNS <= uint64(24*time.Hour) {
				aggregate.addInterval(float64(deltaNS) / float64(time.Second))
			}
		}
		aggregate.lastTSNS = event.TimestampNS
	}
	// The kernel emits WINDOW DELTAS (FLOW_AGG_TX/RX reset after every emit), so
	// the flow volume is the saturating delta sum - never a per-emit maximum.
	aggregate.txBytes = SaturatingAdd(aggregate.txBytes, event.TxBytes)
	aggregate.rxBytes = SaturatingAdd(aggregate.rxBytes, event.RxBytes)
	if b.cfg.DNSObservationAvailable {
		resolverMatch := slices.ContainsFunc(b.cfg.ResolverPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(aggregate.key.dstIP) })
		dnsRecent := b.cfg.DNSAttribution != nil && b.cfg.DNSAttribution(aggregate.key.pid, now.Add(-FlowTTLSeconds*time.Second))
		aggregate.lastDNSSeen = resolverMatch || dnsRecent
	} else {
		aggregate.lastDNSSeen = false
	}
}

// SaturatingAdd adds two uint64 flow deltas and clamps at the u64 ceiling.
// Exported for the phase-2 PCR engine in this package; the temporary S1 root
// wrapper was removed in W4-S2.
func SaturatingAdd(left, right uint64) uint64 {
	if sum := left + right; sum >= left {
		return sum
	}
	return ^uint64(0) // true overflow: the sum wrapped below the left operand
}

func (aggregate *beaconAggregate) addInterval(seconds float64) {
	if seconds <= 0 || math.IsNaN(seconds) || math.IsInf(seconds, 0) {
		return
	}
	aggregate.samples++
	delta := seconds - aggregate.intervalMean
	aggregate.intervalMean += delta / float64(aggregate.samples)
	aggregate.intervalM2 += delta * (seconds - aggregate.intervalMean)
}
func (aggregate *beaconAggregate) cv() float64 {
	if aggregate.samples < 2 || aggregate.intervalMean <= 0 {
		return math.Inf(1)
	}
	variance := aggregate.intervalM2 / float64(aggregate.samples)
	if variance <= 0 {
		return 0
	}
	return math.Sqrt(variance) / aggregate.intervalMean
}

// ------------------------------------------------------- runtime projection API
//
// The root bridge (control/styx_policy.go) owns the *XDREngine state and the
// settings plan; these methods are the only mutators of the detector
// configuration. Each update is atomic under b.mu and never touches the flow
// evidence itself.

// ApplyRuntimeConfig projects one validated operator namespace onto the live
// detector atomically under b.mu. It replaces exactly the projected policy
// fields (Enabled, Mode, ResolverPrefixes, AllowPrefixes, LocalPrefixSource,
// KernelSoftirqCheck, DNSObservationAvailable, RxObservationAvailable) plus the
// pre-resolved local prefixes and their refresh timestamp. Lifecycle-owned
// fields (Now, PruneInterval, FlowCapabilityKnown, RxObservationCapability,
// DNSAttribution, CanaryCorrelation) are preserved.
func (b *StyxBeaconEngine) ApplyRuntimeConfig(cfg StyxBeaconConfig, localPrefixes []netip.Prefix, now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cfg.Enabled = cfg.Enabled
	// The detector must mirror the effective global mode: mode=off means the
	// kernel logs no flows (§6.1), so SensorState has to report "off" instead of
	// claiming an active sensor over empty telemetry.
	b.cfg.Mode = cfg.Mode
	b.cfg.ResolverPrefixes = cfg.ResolverPrefixes
	b.cfg.AllowPrefixes = cfg.AllowPrefixes
	b.cfg.LocalPrefixSource = cfg.LocalPrefixSource
	b.cfg.KernelSoftirqCheck = cfg.KernelSoftirqCheck
	// DNSObservationAvailable mirrors the real runtime DNS_CAPTURE_* channel
	// (false until armed + tracepoints attached, then enables real STYX.EGRESS.DIRECT_IP).
	b.cfg.DNSObservationAvailable = cfg.DNSObservationAvailable
	// Phase 1 keeps the observed-rx gate closed: the beacon detector still does
	// not pair ingress deltas into its egress aggregates.
	b.cfg.RxObservationAvailable = cfg.RxObservationAvailable
	b.localPrefixes = localPrefixes
	b.localPrefixRefreshedAt = now
	b.mu.Unlock()
}

// SetEnabledMode is the defensive failure path of the settings projection: a
// plan that cannot be built keeps the detector passive and mode off instead of
// inventing a policy. Only Enabled and Mode are touched.
func (b *StyxBeaconEngine) SetEnabledMode(enabled bool, mode string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cfg.Enabled = enabled
	b.cfg.Mode = mode
	b.mu.Unlock()
}

// SetDNSObservationAvailable mirrors the real runtime DNS_CAPTURE_* channel
// (dns_tunnel.go). It only updates the DNS capability fact; the Phase-1 rx gate
// and the resolver attribution stay untouched.
func (b *StyxBeaconEngine) SetDNSObservationAvailable(available bool) {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.cfg.DNSObservationAvailable = available
	b.mu.Unlock()
}

// SetFlowCapabilityKnown records the negotiated core capability on the detector
// and returns the previous value, so the root bridge can emit its transition
// event without reaching into the private configuration. A missing capability
// leaves the sensor `unavailable`; it never suppresses events that were already
// recorded.
func (b *StyxBeaconEngine) SetFlowCapabilityKnown(known bool) (before bool) {
	if b == nil {
		return false
	}
	b.mu.Lock()
	before = b.cfg.FlowCapabilityKnown
	b.cfg.FlowCapabilityKnown = known
	b.mu.Unlock()
	return before
}

// FlowPollEnabled reports whether the detector is armed for flow ingestion. It
// is false for the upgrade default and for a disabled operator revision.
func (b *StyxBeaconEngine) FlowPollEnabled() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.Enabled
}

// FlowCapabilityKnown reports whether the core negotiated the StyX flow family.
func (b *StyxBeaconEngine) FlowCapabilityKnown() bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg.FlowCapabilityKnown
}
