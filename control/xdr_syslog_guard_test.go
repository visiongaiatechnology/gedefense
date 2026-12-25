// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func syslogTestLine(tag string, seq int, stamp string) string {
	return fmt.Sprintf("Dec 18 12:00:00 host %s[%d]: VGT_HARDRED_S20_STRESS seq=%d ts=%s", tag, 1000+seq, seq, stamp)
}

func TestSyslogGuardBurstAndSkewDetection(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	detector := newSyslogGuardDetector()
	var hit *syslogGuardHit
	for i := 0; i < syslogGuardBurstLimit-1; i++ {
		if got := detector.Observe(syslogTestLine("hardred-s20-stress", i, now.Format(time.RFC3339Nano)), now); got != nil {
			t.Fatalf("burst fired below threshold at line %d: %+v", i, got)
		}
	}
	for i := syslogGuardBurstLimit - 1; i < syslogGuardBurstLimit+5; i++ {
		if got := detector.Observe(syslogTestLine("hardred-s20-stress", i, now.Format(time.RFC3339Nano)), now); got != nil {
			hit = got
			break
		}
	}
	if hit == nil || hit.Tag != "hardred-s20-stress" || hit.Lines < syslogGuardBurstLimit {
		t.Fatalf("syslog burst was not detected: %+v", hit)
	}
	if again := detector.Observe(syslogTestLine("hardred-s20-stress", 9999, now.Format(time.RFC3339Nano)), now.Add(time.Second)); again != nil {
		t.Fatalf("burst detector fired again inside cooldown: %+v", again)
	}

	skewDetector := newSyslogGuardDetector()
	var skewHit *syslogGuardHit
	for i := 0; i < syslogGuardSkewLimit; i++ {
		skewHit = skewDetector.Observe(syslogTestLine("hardred-s20-stress", i, now.Add(30*time.Second).Format(time.RFC3339Nano)), now)
	}
	if skewHit == nil || skewHit.Skew < syslogGuardSkewLimit {
		t.Fatalf("timestamp skew burst was not detected: %+v", skewHit)
	}

	// Ubuntu 24.04 rsyslog default ISO-8601 line prefix must also match.
	isoDetector := newSyslogGuardDetector()
	var isoHit *syslogGuardHit
	for i := 0; i < syslogGuardSkewLimit; i++ {
		isoLine := fmt.Sprintf(
			"2026-12-18T11:00:00.123456+00:00 host hardred-s20-stress[%d]: VGT_HARDRED_S20_STRESS seq=%d ts=%s",
			2000+i, i, now.Add(-25*time.Second).Format(time.RFC3339Nano),
		)
		isoHit = isoDetector.Observe(isoLine, now)
	}
	if isoHit == nil || isoHit.Tag != "hardred-s20-stress" || isoHit.Skew < syslogGuardSkewLimit {
		t.Fatalf("ISO-8601 rsyslog timestamp skew burst was not detected: %+v", isoHit)
	}
}

func TestSyslogGuardIgnoresNormalTimestampsAndMalformedLines(t *testing.T) {
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	detector := newSyslogGuardDetector()
	for i := 0; i < syslogGuardSkewLimit*2; i++ {
		if got := detector.Observe(syslogTestLine("normal", i, now.Add(time.Duration(i%3)*time.Second).Format(time.RFC3339Nano)), now); got != nil {
			t.Fatalf("normal timestamps produced a hit: %+v", got)
		}
	}
	for i := 0; i < 50; i++ {
		if got := detector.Observe("not a syslog line", now); got != nil {
			t.Fatalf("malformed line produced a hit: %+v", got)
		}
	}
}

func TestRecordSyslogGuardHitCreatesBoundedIncident(t *testing.T) {
	engine := lowSlowTestEngine()
	now := time.Date(2026, 12, 18, 11, 0, 0, 0, time.UTC)
	engine.recordSyslogGuardHit(syslogGuardHit{Tag: "hardred-s20-stress", Lines: 300, Skew: 12}, now)
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || len(incidents[0].RuleIDs) != 1 || incidents[0].RuleIDs[0] != syslogGuardRuleID {
		t.Fatalf("expected one %s incident, got %+v", syslogGuardRuleID, incidents)
	}
	found := false
	for _, ev := range engine.state.Snapshot().Events {
		if ev.Kind == syslogGuardEventKind {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("syslog incident did not emit its status event")
	}
}

func TestRunSyslogGuardDetectsAppendedBurst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "syslog")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	engine := lowSlowTestEngine()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go engine.runSyslogGuard(ctx, path)
	// Let the first poll establish the initial offset at the empty file.
	time.Sleep(500 * time.Millisecond)
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Now().UTC().Format(time.RFC3339Nano)
	for i := 0; i < syslogGuardBurstLimit+25; i++ {
		if _, err := fmt.Fprintf(file, "Dec 18 12:00:00 host hardred-s20-stress[42]: VGT_HARDRED_S20_STRESS seq=%d ts=%s\n", i, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if len(engine.state.Snapshot().Incidents) > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("appended syslog burst was not observed; incidents=%d", len(engine.state.Snapshot().Incidents))
}
