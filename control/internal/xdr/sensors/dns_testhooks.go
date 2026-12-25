// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package sensors

import "time"

// Test hooks for root dns_tunnel_test.go white-box checks (never called by
// production code).

type DnsDomainAggregate = dnsDomainAggregate

func NewDnsDomainAggregateForTest(subdomains []string, queries, txtNull int, longFQDN bool) *DnsDomainAggregate {
	agg := &dnsDomainAggregate{
		subdomains: make(map[string]struct{}, len(subdomains)),
		queries:    queries,
		txtNull:    txtNull,
		longFQDN:   longFQDN,
	}
	for _, s := range subdomains {
		agg.subdomains[s] = struct{}{}
	}
	return agg
}

func DnsHash64(text string) uint64            { return dnsHash64(text) }
func DnsZipfExpectedDistinct(obs int) float64 { return dnsZipfExpectedDistinct(obs) }
func DnsQTypeIsTXTOrNull(qtype uint16) bool   { return dnsQTypeIsTXTOrNull(qtype) }

func (t *DNSTunnelEngine) EvaluateDomainForTest(domain string, agg *DnsDomainAggregate, now time.Time) DnsTunnelSignals {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.domains == nil {
		t.domains = map[string]*dnsDomainState{}
	}
	if _, ok := t.domains[domain]; !ok {
		t.domains[domain] = &dnsDomainState{lastSeen: now, hourDistinct: map[uint64]time.Time{}}
	}
	return t.evaluateDomainLocked(domain, agg, now)
}

func (t *DNSTunnelEngine) SetHourDistinctForTest(domain string, now time.Time, entries map[uint64]time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.domains == nil {
		t.domains = map[string]*dnsDomainState{}
	}
	st, ok := t.domains[domain]
	if !ok {
		st = &dnsDomainState{lastSeen: now, hourDistinct: make(map[uint64]time.Time, dnsMaxHourDistinct)}
		t.domains[domain] = st
	}
	st.hourDistinct = entries
}

func (t *DNSTunnelEngine) AddHourDistinctForTest(domain string, key uint64, expiry time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.domains[domain].hourDistinct[key] = expiry
}

func (t *DNSTunnelEngine) SuppressedForTest() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.suppressed
}

func (t *DNSTunnelEngine) DroppedTotalForTest() uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.droppedTotal
}

func (t *DNSTunnelEngine) BoundsForTest() (observationCount, trackedDomains int, windowEvictions, queries uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.observationCount, len(t.domains), t.windowEvictions, t.queries
}

func (s DnsTunnelSignals) HourlyHit() bool   { return s.hourlyHit }
func (s DnsTunnelSignals) TXTShareHit() bool { return s.txtShareHit }
func (s DnsTunnelSignals) EntropyHit() bool  { return s.entropyHit }
func (s DnsTunnelSignals) ZipfHit() bool     { return s.zipfHit }
func (a *DnsDomainAggregate) SetLongFQDN(v bool) { a.longFQDN = v }
