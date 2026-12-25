// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// The two B14 stress gates moved from control/kinetic_soak_test.go (Welle 4 /
// K1); assertions are unchanged. They stay white-box on the bounded maps.

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// B14 deterministic stress gate. This is not a substitute for the mandatory
// target-host 24h soak, but it proves hostile network-prefix cardinality cannot
// grow the in-memory aggregation maps without a hard bound between sweeps.
func TestB14AggregateMapsBoundedUnderAdversarialCardinality(t *testing.T) {
	t.Parallel()
	cfg := testKineticConfig()
	cfg.MaxTrackingIPs = 32
	cfg.IPThreshold = 1 << 20
	cfg.RangeThreshold = 1 << 20
	cfg.IPv6SubThreshold = 1 << 20
	cfg.WideRangeThreshold = 1 << 20

	eng := NewKineticEngine(cfg, nil, NewKineticRuleRegistry(), nil)
	now := time.Now().UTC()

	// More unique IPv4 /24s and /16s than their internal capacities.
	for i := 0; i < 1200; i++ {
		ip := net.IPv4(23, byte(i%250), byte((i/250)%250), byte((i%200)+1))
		eng.IngestPacket(IngressPacket{
			Family: 4, Protocol: 6, SrcIP: ip, DstIP: net.ParseIP("192.0.2.10"),
			DstPort: 443, TCPFlags: 0x02, Bytes: 1200,
			Timestamp: now.Add(time.Duration(i) * time.Millisecond),
		})
	}

	// More unique IPv6 /64s than their internal capacity.
	for i := 0; i < 600; i++ {
		ip := net.ParseIP(fmt.Sprintf("2001:db8:%x:%x::1", i/256, i%256))
		if ip == nil {
			t.Fatalf("failed to construct IPv6 test address %d", i)
		}
		eng.IngestPacket(IngressPacket{
			Family: 6, Protocol: 6, SrcIP: ip, DstIP: net.ParseIP("2001:db8:ffff::10"),
			DstPort: 443, TCPFlags: 0x02, Bytes: 1200,
			Timestamp: now.Add(2*time.Second + time.Duration(i)*time.Millisecond),
		})
	}

	if got := len(eng.ipBuckets); got > cfg.MaxTrackingIPs {
		t.Fatalf("IP tracker exceeded bound: got=%d max=%d", got, cfg.MaxTrackingIPs)
	}
	if got := len(eng.subnetV4Buckets); got > eng.maxSubnetBuckets {
		t.Fatalf("IPv4 subnet tracker exceeded bound: got=%d max=%d", got, eng.maxSubnetBuckets)
	}
	if got := len(eng.subnetV6Buckets); got > eng.maxSubnetBuckets {
		t.Fatalf("IPv6 subnet tracker exceeded bound: got=%d max=%d", got, eng.maxSubnetBuckets)
	}
	if got := len(eng.wideV4Buckets); got > eng.maxWideBuckets {
		t.Fatalf("wide IPv4 tracker exceeded bound: got=%d max=%d", got, eng.maxWideBuckets)
	}

	telemetry := eng.SnapshotTelemetry()
	if telemetry.AggregateEvictionsTotal == 0 {
		t.Fatal("expected aggregate eviction telemetry under adversarial prefix cardinality")
	}
	if telemetry.TrackingEvictionsTotal == 0 {
		t.Fatal("expected source eviction telemetry under adversarial source cardinality")
	}
}

func TestB14TrafficHistoryAgesOutBeyond24Hours(t *testing.T) {
	t.Parallel()
	cfg := testKineticConfig()
	cfg.IPThreshold = 1 << 20
	eng := NewKineticEngine(cfg, nil, NewKineticRuleRegistry(), nil)

	base := time.Now().UTC().Truncate(time.Minute)
	source := net.ParseIP("198.51.100.77")
	for hour := 0; hour < 30; hour++ {
		eng.IngestPacket(IngressPacket{
			Family: 4, Protocol: 6, SrcIP: source, DstIP: net.ParseIP("192.0.2.10"),
			DstPort: 443, TCPFlags: 0x10, Packets: 1, Bytes: 500,
			Timestamp: base.Add(time.Duration(hour) * time.Hour),
		})
	}

	now := base.Add(30 * time.Hour)
	spec, ok := ParseKineticWindow("24h")
	if !ok {
		t.Fatal("24h window parser unavailable")
	}
	window := eng.TrafficWindow(spec, now)
	if window.Hits > 24 {
		t.Fatalf("24h bounded history retained stale samples: hits=%d", window.Hits)
	}
}
