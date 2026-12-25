// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// ConfigForTest returns a value copy of the detector configuration for the
// root integration tests that still assert on the projected capabilities (the
// settings projection keeps the Phase-1 rx/dns gates off). The value copy
// protects the scalar limits; nested slices must be treated as read-only.
// Production readers use the exported projection methods (FlowPollEnabled,
// FlowCapabilityKnown, Snapshot); this hook is not exposed over HTTP.
func (b *StyxBeaconEngine) ConfigForTest() StyxBeaconConfig {
	if b == nil {
		return StyxBeaconConfig{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.cfg
}

// SetRxStatusQueryForTest installs the STYX_INGRESS_STATUS seam used by the
// root bridge tests and the internal RX tests. Production leaves it nil and
// reads the authenticated *CoreClient through the root bridge. The hook is not
// exposed over HTTP.
func (p *StyxPhase2Engine) SetRxStatusQueryForTest(query func() (coreipc.CoreStyxIngressStatus, error)) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.rxStatusQuery = query
	p.mu.Unlock()
}

// RxStatusQueryForTest returns the installed ingress-status seam (nil in
// production). The root bridge consults it before falling back to *CoreClient;
// the name preserves the historical test-owned seam contract.
func (p *StyxPhase2Engine) RxStatusQueryForTest() func() (coreipc.CoreStyxIngressStatus, error) {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rxStatusQuery
}

// EnableRXForTest sets the ingress RX capability/observation facts for the
// pure phase-2 tests without synthesising a kernel status wire. It is not
// exposed over HTTP; a nil receiver is a no-op.
func (p *StyxPhase2Engine) EnableRXForTest(known, available bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.rxCapabilityKnown = known
	p.rxObservationAvailable = known && available
	p.rxAttached = known && available
	p.mu.Unlock()
}

// SetResolverForTest replaces the CgroupResolver used by Sync. Production uses
// the default SystemCgroupResolver (the local unified hierarchy); the root
// identity tests install a fake to simulate drift, stopped units and inspection
// defects without a privileged host. A nil resolver restores the default on the
// next sync (ResolveIdentities falls back to NewSystemCgroupResolver). The hook
// is not exposed over HTTP.
func (s *PolicySyncer) SetResolverForTest(resolver CgroupResolver) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.resolver = resolver
	s.mu.Unlock()
}

// SetNowForTest replaces the clock used for retry/backoff and status timestamps.
// The root syncer tests freeze it to assert retry gating; production uses UTC
// time.Now. A nil clock restores the default UTC clock. The hook is not exposed
// over HTTP.
func (s *PolicySyncer) SetNowForTest(now func() time.Time) {
	if s == nil {
		return
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	s.mu.Lock()
	s.now = now
	s.mu.Unlock()
}
