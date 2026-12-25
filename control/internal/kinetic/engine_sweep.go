// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package kinetic

import (
	"net"
	"strings"
	"time"
)

// Sweep cleans up inactive buckets and syncs telemetry (Rule 3).
func (e *KineticEngine) Sweep(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()

	// 1. Sweep inactive IP tracking buckets (> 1h idle; bounded MaxTrackingIPs still caps cardinality)
	for k, b := range e.ipBuckets {
		if now.Sub(b.LastSeen) > time.Hour {
			delete(e.ipBuckets, k)
			e.trackingEvictionsTotal++
		}
	}

	// 1b. Sweep stale L7 HTTP block windows (> 5 min idle)
	for k, stamps := range e.l7BlockWindows {
		kept := stamps[:0]
		for _, ts := range stamps {
			if now.Sub(ts) <= l7HTTPBlockWindow {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(e.l7BlockWindows, k)
		} else {
			e.l7BlockWindows[k] = kept
		}
	}

	// 2. Sweep inactive subnets (> 300s idle)
	for k, sb := range e.subnetV4Buckets {
		if now.Sub(sb.LastSeen) > 300*time.Second {
			delete(e.subnetV4Buckets, k)
		}
	}
	for k, sb := range e.subnetV6Buckets {
		if now.Sub(sb.LastSeen) > 300*time.Second {
			delete(e.subnetV6Buckets, k)
		}
	}
	for k, wb := range e.wideV4Buckets {
		if now.Sub(wb.LastSeen) > 300*time.Second {
			delete(e.wideV4Buckets, k)
		}
	}

	// 3. Reset token bucket tokens (Point 15)
	sec := now.Unix()
	if sec != e.tokenBucketLastSec {
		e.tokenBucketLastSec = sec
		e.tokenBucketAvailable = e.cfg.MaxStrikesPerSec
	}

	e.syncTelemetryStateLocked()
}

// ResetTargetTracking clears in-memory Kinetic sliding-window history for an
// operator-unbanned IP or CIDR so a single benign follow-up request does not
// immediately re-trigger a ban from pre-unban counters (BUG-01 / v6.4.5).
// Fresh hostile behaviour after the reset is still detected and enforced normally.
func (e *KineticEngine) ResetTargetTracking(target string, now time.Time) bool {
	if e == nil {
		return false
	}
	raw := strings.TrimSpace(target)
	if raw == "" {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	cleared := false
	if ip := net.ParseIP(raw); ip != nil {
		key := ip.String()
		if _, ok := e.ipBuckets[key]; ok {
			delete(e.ipBuckets, key)
			cleared = true
		}
		if _, ok := e.l7BlockWindows[key]; ok {
			delete(e.l7BlockWindows, key)
			cleared = true
		}
	} else if ip, ipNet, err := net.ParseCIDR(raw); err == nil && ipNet != nil {
		ones, bits := ipNet.Mask.Size()
		if ones == bits {
			key := ip.String()
			if _, ok := e.ipBuckets[key]; ok {
				delete(e.ipBuckets, key)
				cleared = true
			}
			if _, ok := e.l7BlockWindows[key]; ok {
				delete(e.l7BlockWindows, key)
				cleared = true
			}
		} else {
			cidrKey := ipNet.String()
			if _, ok := e.subnetV4Buckets[cidrKey]; ok {
				delete(e.subnetV4Buckets, cidrKey)
				cleared = true
			}
			if _, ok := e.subnetV6Buckets[cidrKey]; ok {
				delete(e.subnetV6Buckets, cidrKey)
				cleared = true
			}
			if _, ok := e.wideV4Buckets[cidrKey]; ok {
				delete(e.wideV4Buckets, cidrKey)
				cleared = true
			}
			for k := range e.ipBuckets {
				if member := net.ParseIP(k); member != nil && ipNet.Contains(member) {
					delete(e.ipBuckets, k)
					cleared = true
				}
			}
			for k := range e.l7BlockWindows {
				if member := net.ParseIP(k); member != nil && ipNet.Contains(member) {
					delete(e.l7BlockWindows, k)
					cleared = true
				}
			}
		}
	}
	if cleared {
		e.syncTelemetryStateLocked()
	}
	return cleared
}

func (e *KineticEngine) syncTelemetryStateLocked() {
	if e.state == nil {
		return
	}

	e.state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
		t.HitsTotal = e.hitsTotal
		t.VelocityBurstsTotal = e.velocityBurstsTotal
		t.PortscansTotal = e.portscansTotal
		t.SubnetStrikesTotal = e.subnetStrikesTotal
		t.L7StrikesTotal = e.l7StrikesTotal
		t.TrackingDropsTotal = e.trackingDropsTotal
		t.TrackingEvictionsTotal = e.trackingEvictionsTotal
		t.AggregateEvictionsTotal = e.aggregateEvictionsTotal
		t.ActiveTrackingIPs = len(e.ipBuckets)
		t.ActiveSubnetsV4 = len(e.subnetV4Buckets)
		t.ActiveSubnetsV6 = len(e.subnetV6Buckets)
		t.ActiveWideV4 = len(e.wideV4Buckets)
		t.TrackingCapacity = e.cfg.MaxTrackingIPs
	})
}

// SnapshotTelemetry returns a copy of current metrics.
func (e *KineticEngine) SnapshotTelemetry() KineticTelemetry {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// Start from the shared State snapshot so sensor coverage and layer health set
	// by the production runtime are preserved. Recreating DefaultKineticTelemetry
	// here would incorrectly report the verified XDP channel as OFFLINE.
	base := DefaultKineticTelemetry()
	if e.state != nil {
		base = e.state.KineticTelemetry()
	}
	base.HitsTotal = e.hitsTotal
	base.VelocityBurstsTotal = e.velocityBurstsTotal
	base.PortscansTotal = e.portscansTotal
	base.SubnetStrikesTotal = e.subnetStrikesTotal
	base.L7StrikesTotal = e.l7StrikesTotal
	base.TrackingDropsTotal = e.trackingDropsTotal
	base.TrackingEvictionsTotal = e.trackingEvictionsTotal
	base.AggregateEvictionsTotal = e.aggregateEvictionsTotal
	base.ActiveTrackingIPs = len(e.ipBuckets)
	base.ActiveSubnetsV4 = len(e.subnetV4Buckets)
	base.ActiveSubnetsV6 = len(e.subnetV6Buckets)
	base.ActiveWideV4 = len(e.wideV4Buckets)
	base.TrackingCapacity = e.cfg.MaxTrackingIPs
	return base
}

// RecentEvents returns the snapshot of events from the bounded event queue.
func (e *KineticEngine) RecentEvents() ([]KineticEvent, uint64) {
	return e.eventQueue.Snapshot()
}
