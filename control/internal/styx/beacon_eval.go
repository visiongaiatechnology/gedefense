// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// POINT 3 / P3-T2: beacon evaluation, incident construction, bounded snapshot
// and prune/LRU helpers. Welle 4 / S1: moved from control/styx_beacon.go; the
// evaluation order, scoring, dedupe/rate-limit, degraded hysteresis and
// sanitisation rules are 1:1.
import (
	"container/list"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func (b *StyxBeaconEngine) evaluateLocked(aggregate *beaconAggregate, now time.Time) bool {
	signals := make([]string, 0, 3)
	rules := make([]string, 0, 3)
	category, eventType := "COMMAND_AND_CONTROL", ""
	bestScore := 0
	if aggregate.samples >= 12 && aggregate.cv() <= 0.30 && aggregate.intervalMean >= 10 && aggregate.intervalMean <= 3600 {
		signals = append(signals, StyxBeaconEventPeriodicity)
		rules = append(rules, StyxBeaconRulePeriodicity)
		bestScore, eventType = 120, StyxBeaconEventPeriodicity
	}
	// Signal 2 is fail-closed without rx telemetry (Phase 1): a tx/rx ratio is
	// not proveable, so high egress volume only counts WITH a canary correlation.
	asymmetry, asymmetryScore := false, 200
	if b.cfg.RxObservationAvailable {
		if aggregate.txBytes >= 524288 {
			if aggregate.rxBytes == 0 {
				asymmetry = aggregate.samples >= 8 && aggregate.txBytes >= 1<<20
			} else {
				asymmetry = aggregate.txBytes/aggregate.rxBytes >= 8
			}
		}
		if asymmetry && b.cfg.CanaryCorrelation != nil && b.cfg.CanaryCorrelation(aggregate.key.cgroupID, aggregate.key.pid, now.Add(-FlowTTLSeconds*time.Second)) {
			asymmetryScore = 250
		}
	} else if aggregate.txBytes >= 1<<20 && aggregate.samples >= 8 && b.cfg.CanaryCorrelation != nil && b.cfg.CanaryCorrelation(aggregate.key.cgroupID, aggregate.key.pid, now.Add(-FlowTTLSeconds*time.Second)) {
		asymmetry = true
	}
	if asymmetry {
		signals = append(signals, StyxBeaconEventAsymmetry)
		rules = append(rules, StyxBeaconRuleAsymmetry)
		category = "EXFILTRATION"
		if asymmetryScore > bestScore {
			bestScore, eventType = asymmetryScore, StyxBeaconEventAsymmetry
		}
	}
	// Signal 3 is dead in Phase 1: no DNS attribution exists, so it may never fire.
	// Destinations matching a configured DNS resolver or an interface IP bound
	// directly to this host never go through public DNS resolution, so they are
	// exempt from DIRECT_IP_NO_DNS (while keeping periodicity/asymmetry active).
	if b.cfg.DNSObservationAvailable && !aggregate.lastDNSSeen &&
		!slices.ContainsFunc(b.cfg.ResolverPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(aggregate.key.dstIP) }) &&
		!b.isLocalHostAddressLocked(aggregate.key.dstIP) &&
		aggregate.txBytes >= 65536 {
		signals = append(signals, StyxBeaconEventDirectIP)
		rules = append(rules, StyxBeaconRuleDirectIP)
		if 80 > bestScore {
			bestScore, eventType = 80, StyxBeaconEventDirectIP
		}
	}
	aggregate.lastSignals = append(aggregate.lastSignals[:0], signals...)
	aggregate.lastScore = 0
	if len(signals) == 0 {
		return false
	}
	score, decision := bestScore, "alert"
	if len(signals) >= 2 {
		score, decision = 250, "contain"
	}
	aggregate.lastScore, aggregate.lastRules = score, rules
	aggregate.lastEvent, aggregate.lastCategory, aggregate.lastDecision = eventType, category, decision
	if b.degraded {
		b.suppressed++
		return false
	}
	if !b.claimIncidentLocked(now, aggregate.key, rules) {
		b.suppressed++
		return false
	}
	b.emittedIncidents++
	return true
}

func (b *StyxBeaconEngine) claimIncidentLocked(now time.Time, key beaconFlowKey, rules []string) bool {
	fingerprint := fmt.Sprintf("styx-beacon:%d:%d:%d:%d:%s:%d:%s",
		key.cgroupID, key.pid, key.family, key.proto, key.dstIP.String(), key.dstPort, strings.Join(rules, ","))
	if until, exists := b.dedupe[fingerprint]; exists && now.Before(until) {
		return false
	}
	kept := b.incidents[:0]
	for _, stamp := range b.incidents {
		if stamp.After(now.Add(-time.Minute)) {
			kept = append(kept, stamp)
		}
	}
	b.incidents = kept
	if len(b.incidents) >= MaxIncidentsPerMinute {
		return false
	}
	b.incidents = append(b.incidents, now)
	b.dedupe[fingerprint] = now.Add(DedupeSeconds * time.Second)
	return true
}

func (b *StyxBeaconEngine) buildIncidentLocked(aggregate *beaconAggregate, now time.Time) state.XDRIncident {
	key := aggregate.key
	remote := netip.AddrPortFrom(key.dstIP, key.dstPort).String()
	process := aggregate.comm
	if process == "" {
		process = "unknown"
	}
	actor := fmt.Sprintf("PID:%d|%s", key.pid, process)
	severity := "high"
	if aggregate.lastScore >= 250 {
		severity = "critical"
	}
	incidentID := fmt.Sprintf("INC-STYX-BEACON-%d-%d", now.UnixNano(), aggregate.lastScore)
	node := state.AttackStoryNode{
		NodeID: fmt.Sprintf("node-styx-beacon-%d", now.UnixNano()), Timestamp: now,
		Sensor: styxBeaconSensorName, Category: aggregate.lastCategory, EventType: aggregate.lastEvent,
		EntityID: remote, Actor: actor, Severity: severity, Confidence: 90,
		CausalEdge: EdgeEgressAttempted, EventUUID: incidentID,
		Metadata: map[string]string{
			"target_ip": key.dstIP.String(), "cgroup_id": strconv.FormatUint(key.cgroupID, 10),
			"signals":        strings.Join(aggregate.lastSignals, ","),
			"rx_observation": styxRxObservationText(b.cfg.RxObservationCapability),
		},
	}
	var storyNodes []state.AttackStoryNode
	var evidenceRoot string
	if b.story != nil {
		// The StoryIngestor port wraps the root *IncidentCorrelator; ok=false means
		// no graph (correlator error/nil), so the single-node fallback below keeps
		// the historical evidence envelope.
		if nodes, root, ok := b.story.IngestStory(now, actor, styxBeaconSensorName, aggregate.lastCategory, node); ok {
			storyNodes, evidenceRoot = nodes, root
		}
	}
	if len(storyNodes) == 0 {
		storyNodes = []state.AttackStoryNode{node}
		evidenceRoot = node.ComputeNodeDigest()
	}
	summary := fmt.Sprintf("Styx beacon/exfiltration evidence: pid=%d comm=%s remote=%s signals=%s tx=%d rx=%d samples=%d score=%d",
		key.pid, process, remote, strings.Join(aggregate.lastSignals, "+"),
		aggregate.txBytes, aggregate.rxBytes, aggregate.samples, aggregate.lastScore)
	if !b.cfg.RxObservationAvailable && slices.Contains(aggregate.lastRules, StyxBeaconRuleAsymmetry) {
		summary += " (rx telemetry unavailable; volume+canary correlation, no ratio claim)"
	}
	return state.XDRIncident{
		ID: incidentID, Time: now, Severity: severity, Score: aggregate.lastScore, ResponseScore: aggregate.lastScore,
		PID: key.pid, UID: key.uid, CellCgroupID: key.cgroupID, SocketFamily: int32(key.family),
		Process: process, Remote: remote, Summary: summary,
		RuleIDs: aggregate.lastRules, Categories: []string{"command_and_control", "exfiltration"},
		Decision: aggregate.lastDecision, Action: "none",
		Outcome:     "recorded by the StyX beacon detector; no active response from this sensor",
		AttackStory: storyNodes, EvidenceRoot: evidenceRoot,
	}
}

func (b *StyxBeaconEngine) RecordFlowPoll(dropped uint64) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.overflowRecords += dropped
	if dropped == 0 {
		b.overflowPolls = 0
		b.cleanPolls++
		if b.degraded && b.cleanPolls >= 3 {
			b.degraded = false
		}
		return
	}
	b.cleanPolls = 0
	b.overflowPolls++
	if b.overflowPolls >= 3 {
		b.degraded = true
	}
}

func (b *StyxBeaconEngine) Prune(now time.Time) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pruneLocked(now.UTC())
}
func (b *StyxBeaconEngine) pruneLocked(now time.Time) {
	cutoff := now.Add(-FlowTTLSeconds * time.Second)
	for element := b.order.Back(); element != nil; {
		previous := element.Prev()
		if aggregate := element.Value.(*beaconAggregate); aggregate.lastSeen.Before(cutoff) {
			b.removeLocked(element)
		}
		element = previous
	}
	for fingerprint, until := range b.dedupe {
		if !now.Before(until) {
			delete(b.dedupe, fingerprint)
		}
	}
	kept := b.incidents[:0]
	for _, stamp := range b.incidents {
		if stamp.After(now.Add(-time.Minute)) {
			kept = append(kept, stamp)
		}
	}
	b.incidents = kept
}
func (b *StyxBeaconEngine) removeLocked(element *list.Element) {
	aggregate := element.Value.(*beaconAggregate)
	b.order.Remove(element)
	delete(b.flows, aggregate.key)
	if count := b.perCgroup[aggregate.key.cgroupID]; count > 1 {
		b.perCgroup[aggregate.key.cgroupID] = count - 1
	} else {
		delete(b.perCgroup, aggregate.key.cgroupID)
	}
}

func (b *StyxBeaconEngine) Snapshot() StyxBeaconSnapshot {
	if b == nil {
		return StyxBeaconSnapshot{SensorState: "unavailable", DNSObservation: "unknown", RxObservation: "unavailable"}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	snapshot := StyxBeaconSnapshot{
		SensorState: b.sensorStateLocked(), DNSObservation: "unknown",
		RxObservation: styxRxObservationText(b.cfg.RxObservationCapability),
		Flows:         len(b.flows),
		Events:        b.events, Incidents: b.emittedIncidents, Suppressed: b.suppressed, Dropped: b.dropped,
		Overflows: b.overflowRecords,
	}
	if b.cfg.DNSObservationAvailable {
		snapshot.DNSObservation = "known"
	}
	top := make([]StyxBeaconFlowSnapshot, 0, 10)
	for element := b.order.Front(); element != nil; element = element.Next() {
		aggregate := element.Value.(*beaconAggregate)
		if aggregate.lastScore <= 0 {
			continue
		}
		top = append(top, StyxBeaconFlowSnapshot{
			CgroupID: aggregate.key.cgroupID, PID: aggregate.key.pid,
			Remote:  netip.AddrPortFrom(aggregate.key.dstIP, aggregate.key.dstPort).String(),
			TxBytes: aggregate.txBytes, RxBytes: aggregate.rxBytes, Score: aggregate.lastScore,
			Signals: append([]string(nil), aggregate.lastSignals...), Comm: SanitizeBeaconComm(aggregate.comm),
		})
	}
	sort.SliceStable(top, func(i, j int) bool {
		if top[i].Score != top[j].Score {
			return top[i].Score > top[j].Score
		}
		return top[i].TxBytes > top[j].TxBytes
	})
	if len(top) > 10 {
		top = top[:10]
	}
	snapshot.Top = top
	return snapshot
}

// isIgnoredNonExternalFlow suppresses local IPC (loopback), link-local/multicast,
// and unattributable kernel softirq/timer retransmits (`pid=0` / `swapper/*` / port 0)
// that otherwise aggregate unrelated timer packets into false BEACON_PERIODICITY hits.
func isIgnoredNonExternalFlow(event coreipc.CoreStyxFlowEvent, address netip.Addr) bool {
	if address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsLinkLocalMulticast() || address.IsMulticast() {
		return true
	}
	if event.PID == 0 || event.Proto == 0 || event.DstPort == 0 {
		return true
	}
	return strings.HasPrefix(SanitizeBeaconComm(event.Comm), "swapper/")
}

// SanitizeBeaconComm returns a bounded, printable process name (empty when the
// kernel-provided comm is empty, oversized, or contains control/space bytes).
// Exported for the phase-2 PCR engine in this package; the temporary S1 root
// wrapper was removed in W4-S2.
func SanitizeBeaconComm(comm string) string {
	if comm == "" || len(comm) > 16 || strings.IndexFunc(comm, func(character rune) bool {
		return character < 0x20 || character == 0x7f || character == ' '
	}) >= 0 {
		return ""
	}
	return comm
}

func (b *StyxBeaconEngine) refreshLocalPrefixesLocked(now time.Time) {
	if b.cfg.LocalPrefixSource == nil {
		return
	}
	if !b.localPrefixRefreshedAt.IsZero() && now.Sub(b.localPrefixRefreshedAt) < localPrefixRefreshInterval {
		return
	}
	b.localPrefixes = b.cfg.LocalPrefixSource()
	b.localPrefixRefreshedAt = now
}

func (b *StyxBeaconEngine) isLocalHostAddressLocked(address netip.Addr) bool {
	if slices.ContainsFunc(b.cfg.LocalPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) }) {
		return true
	}
	return slices.ContainsFunc(b.localPrefixes, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

func (b *StyxBeaconEngine) isVerifiedSoftirqLocked(event coreipc.CoreStyxFlowEvent, now time.Time) bool {
	if b.cfg.KernelSoftirqCheck == nil || event.UID != 0 || event.PID <= 0 {
		return false
	}
	if !strings.HasPrefix(SanitizeBeaconComm(event.Comm), "ksoftirqd/") {
		return false
	}
	if b.kthreadCache != nil {
		if cached, ok := b.kthreadCache[event.PID]; ok && now.Sub(cached.checkedAt) < kernelThreadCacheTTL {
			return cached.isKthread
		}
	}
	verified := b.cfg.KernelSoftirqCheck(event.PID)
	if b.kthreadCache == nil {
		b.kthreadCache = make(map[int]kthreadCacheEntry)
	}
	if len(b.kthreadCache) >= kernelThreadCacheLimit {
		clear(b.kthreadCache)
	}
	b.kthreadCache[event.PID] = kthreadCacheEntry{isKthread: verified, checkedAt: now}
	return verified
}
