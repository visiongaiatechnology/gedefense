// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Traffic window test moved from control/kinetic_live_test.go (Welle 4 / K1).
// It is white-box on purpose: startedAt is the server-side runtime anchor, and
// the six sub-window cases are asserted unchanged.

import (
	"net"
	"testing"
	"time"
)

func ingestWindowSample(t *testing.T, eng *KineticEngine, ip string, at time.Time, port uint16) {
	t.Helper()
	parsed := net.ParseIP(ip)
	if parsed == nil {
		t.Fatalf("invalid test IP %q", ip)
	}
	eng.IngestPacket(IngressPacket{
		Family: 4, Protocol: 17, SrcIP: parsed, DstIP: net.ParseIP("198.51.100.1"),
		DstPort: port, Bytes: 64, Timestamp: at,
	})
}

func TestKineticTrafficWindowsAreServerSideAndBounded(t *testing.T) {
	t.Parallel()
	eng := NewKineticEngine(testKineticConfig(), nil, NewKineticRuleRegistry(), []string{"192.0.2.10/32", "198.51.100.0/24"})
	now := time.Now().UTC().Truncate(time.Second)
	eng.startedAt = now.Add(-25 * time.Hour)

	for _, at := range []time.Time{
		now.Add(-20 * time.Minute),
		now.Add(-10 * time.Minute),
		now.Add(-3 * time.Minute),
		now.Add(-30 * time.Second),
	} {
		ingestWindowSample(t, eng, "203.0.113.91", at, 443)
	}

	cases := []struct {
		name string
		want uint64
	}{
		{"live", 1},
		{"1m", 1},
		{"5m", 2},
		{"15m", 3},
		{"1h", 4},
		{"24h", 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec, ok := ParseKineticWindow(tc.name)
			if !ok {
				t.Fatalf("window %s unexpectedly rejected", tc.name)
			}
			got := eng.TrafficWindow(spec, now)
			if got.Hits != tc.want {
				t.Fatalf("window %s hits=%d want=%d", tc.name, got.Hits, tc.want)
			}
			if !got.HistoryComplete {
				t.Fatalf("window %s should have complete global history after 25h runtime", tc.name)
			}
		})
	}
}
