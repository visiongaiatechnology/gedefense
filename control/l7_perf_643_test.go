// STATUS: DIAMANT VGT SUPREME
package main

// AP5 (6.4.3): overhead checks for the 6.4.2 additions that are not on the L7
// inspection hot path. These benchmarks prove the panel preflight is bounded and
// that the upstream watchdog's in-process state transition is cheap; they do not
// claim a live-host measurement.

import (
	"testing"
	"time"
)

func BenchmarkPanelPreflightReadOnly(b *testing.B) {
	root := b.TempDir()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = panelPreflightAtMode(root, TitanExecModeUntrusted)
	}
}

func BenchmarkL7UpstreamWatchdogObserve(b *testing.B) {
	cfg := l7TestConfig()
	state := NewState("bench", Config{L7: cfg, XDR: defaultConfig().XDR, Release: defaultConfig().Release})
	service := newL7EdgeServiceForTest(cfg, state)
	now := time.Unix(1_800_000_000, 0).UTC()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		service.ObserveInlineUpstreamProbeForTest(nil, now)
	}
}

func BenchmarkL7UpstreamWatchdogProbeStateLock(b *testing.B) {
	cfg := l7TestConfig()
	state := NewState("bench", Config{L7: cfg, XDR: defaultConfig().XDR, Release: defaultConfig().Release})
	service := newL7EdgeServiceForTest(cfg, state)
	now := time.Unix(1_800_000_000, 0).UTC()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			service.ObserveInlineUpstreamProbeForTest(nil, now)
		}
	})
}
