// STATUS: DIAMANT VGT SUPREME
package main

import (
	"testing"
	"time"
)

func testAttackGeoLookup(ip string) (string, string) {
	switch ip {
	case "198.51.100.4", "198.51.100.8":
		return "RU", "Russia"
	case "203.0.113.5", "203.0.113.10", "203.0.113.11":
		return "CN", "China"
	case "192.0.2.20", "192.0.2.44":
		return "US", "United States"
	default:
		return "", ""
	}
}

func TestBuildOverviewAttackTelemetryClassifiesAndFindsTopCountryPerType(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()

	kinetic := []KineticSourceSnapshot{
		{SourceIP: "203.0.113.10", LastRule: "NET.INGRESS.PORT_SCAN", Hits: 42, Blocked: true, Score: 95, LastSeen: now.Add(-10 * time.Minute)},
		{SourceIP: "203.0.113.11", LastRule: "NET.INGRESS.PORT_SCAN", Hits: 19, Blocked: true, Score: 95, LastSeen: now.Add(-8 * time.Minute)},
		{SourceIP: "192.0.2.20", LastRule: "NET.INGRESS.SYN_FLOOD", Hits: 5000, Blocked: true, Score: 115, LastSeen: now.Add(-5 * time.Minute)},
	}

	incidents := []XDRIncident{
		{
			ID: "inc-sqli-1", Time: now.Add(-15 * time.Minute), Severity: "high", Score: 95,
			Remote: "198.51.100.4:41000", RequestID: "req-1",
			RuleIDs: []string{"L7.SQLI.UNION_SELECT"}, Categories: []string{"sqli"},
			Decision: "deny-http", Action: "deny-request",
		},
		{
			ID: "inc-sqli-2", Time: now.Add(-12 * time.Minute), Severity: "high", Score: 90,
			Remote: "198.51.100.8:41002", RequestID: "req-2",
			RuleIDs: []string{"L7.SQLI.SCHEMA_PROBE"}, Categories: []string{"sqli"},
			Decision: "deny-http", Action: "deny-request",
		},
		{
			ID: "inc-sqli-3", Time: now.Add(-9 * time.Minute), Severity: "high", Score: 90,
			Remote: "192.0.2.44:51002", RequestID: "req-3",
			RuleIDs: []string{"L7.SQLI.STACKED_QUERY"}, Categories: []string{"sqli"},
			Decision: "observe",
		},
		{
			ID: "inc-ransom-1", Time: now.Add(-4 * time.Minute), Severity: "critical", Score: 150,
			RuleIDs: []string{"XDR.RANSOM_RENAME_STORM"}, Categories: []string{"impact", "ransomware"},
			Decision: "kill", Action: "kill-tree", Process: "cryptor",
		},
		{
			ID: "inc-spyware-1", Time: now.Add(-3 * time.Minute), Severity: "critical", Score: 140,
			RuleIDs: []string{"XDR.HIDDEN_BPF_PROG"}, Categories: []string{"kernel", "defense-evasion"},
			Decision: "alert",
		},
	}

	extSources := []OverviewThreatMapSource{
		// Benign TLS handshake must not pollute attack stats.
		{IP: "192.0.2.5", Area: "tls", Severity: "low", Score: 20, Hits: 1, LastSeen: now.Add(-2 * time.Minute), Rules: []string{"TLS.CLIENT_HELLO"}},
	}

	res := buildOverviewAttackTelemetry(kinetic, incidents, extSources, nil, testAttackGeoLookup, now)
	if res == nil {
		t.Fatal("expected non-nil telemetry")
	}
	if res.WindowMode != "24h" || res.WindowHours != 24 {
		t.Fatalf("unexpected window: mode=%s hours=%d", res.WindowMode, res.WindowHours)
	}
	if res.Counters.TotalEvents != 8 {
		t.Fatalf("expected 8 total classified events (excluding benign TLS handshake), got %d", res.Counters.TotalEvents)
	}
	if res.Counters.BlockedEvents != 6 {
		t.Fatalf("expected 6 blocked events, got %d", res.Counters.BlockedEvents)
	}
	if res.Counters.RansomwareEvents != 1 || res.Counters.WebEvents != 3 || res.Counters.NetworkEvents != 3 || res.Counters.HostEvents != 2 {
		t.Fatalf("unexpected counters: %+v", res.Counters)
	}

	byID := make(map[string]OverviewAttackTypeStat)
	for _, entry := range res.TopAttackTypes {
		byID[entry.ID] = entry
	}

	sqli, ok := byID["sqli"]
	if !ok {
		t.Fatalf("expected sqli attack entry in %+v", res.TopAttackTypes)
	}
	if sqli.Events != 3 || sqli.Sources != 3 || sqli.Blocked != 2 {
		t.Fatalf("unexpected sqli counters: %+v", sqli)
	}
	if sqli.TopCountry == nil || sqli.TopCountry.CountryCode != "RU" || sqli.TopCountry.Events != 2 || sqli.TopCountry.Sources != 2 {
		t.Fatalf("expected RU as top country for SQLi, got %+v", sqli.TopCountry)
	}

	ransom, ok := byID["ransomware"]
	if !ok {
		t.Fatalf("expected ransomware attack entry")
	}
	if ransom.LocalOnly != 1 || ransom.TopCountry != nil || ransom.Blocked != 1 {
		t.Fatalf("local ransomware must stay honest without guessed country: %+v", ransom)
	}

	portScan, ok := byID["port_scan"]
	if !ok || portScan.TopCountry == nil || portScan.TopCountry.CountryCode != "CN" {
		t.Fatalf("expected port_scan with top country CN, got %+v", portScan)
	}
}

func TestBuildOverviewAttackTelemetryFallsBackToHistoryOutside24h(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	old := []XDRIncident{
		{
			ID: "old-1", Time: now.Add(-72 * time.Hour), Severity: "high",
			Remote: "203.0.113.5", RuleIDs: []string{"L7.XSS.SCRIPT_TAG"}, Decision: "deny-http",
		},
	}

	res := buildOverviewAttackTelemetry(nil, old, nil, nil, testAttackGeoLookup, now)
	if res.WindowMode != "history" || res.Counters.TotalEvents != 1 {
		t.Fatalf("expected history fallback with 1 event, got mode=%s total=%d", res.WindowMode, res.Counters.TotalEvents)
	}
	if len(res.TopAttackTypes) != 1 || res.TopAttackTypes[0].ID != "xss" || res.TopAttackTypes[0].TopCountry.CountryCode != "CN" {
		t.Fatalf("unexpected history breakdown: %+v", res.TopAttackTypes)
	}
}

func TestBuildOverviewAttackTelemetryExtractsBatchTargetsCountry(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	incidents := []XDRIncident{
		{
			ID: "batch-1", Time: now.Add(-1 * time.Minute), Severity: "high",
			RuleIDs:  []string{"NET.INGRESS.PORT_SCAN"},
			Decision: "block",
			Summary:  "Kinetic ingress block batch applied: count=2 rules=NET.INGRESS.PORT_SCAN,NET.INGRESS.SUBNET_V4 targets=203.0.113.10/32,203.0.113.0/24; MITRE T1046",
		},
	}

	res := buildOverviewAttackTelemetry(nil, incidents, nil, nil, testAttackGeoLookup, now)
	if len(res.TopAttackTypes) != 1 {
		t.Fatalf("expected 1 attack type, got %+v", res.TopAttackTypes)
	}
	ps := res.TopAttackTypes[0]
	if ps.ID != "port_scan" || ps.Sources != 1 || ps.TopCountry == nil || ps.TopCountry.CountryCode != "CN" {
		t.Fatalf("expected port_scan resolved via targets= to CN, got %+v", ps)
	}
}

func TestBuildOverviewAttackTelemetrySeparatesThreatIntelNetworkClass(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	incidents := []XDRIncident{
		{
			ID: "ti-1", Time: now.Add(-2 * time.Minute), Severity: "high",
			Remote: "192.0.2.20", RuleIDs: []string{"NET.INGRESS.THREAT_INTEL_MATCH"}, Decision: "block",
		},
	}

	res := buildOverviewAttackTelemetry(nil, incidents, nil, nil, testAttackGeoLookup, now)
	if res.Counters.NetworkEvents != 1 || res.Counters.HostEvents != 0 {
		t.Fatalf("NET.INGRESS.THREAT_INTEL_MATCH must classify under network, got counters=%+v", res.Counters)
	}
	if len(res.TopAttackTypes) != 1 || res.TopAttackTypes[0].ID != "threat_intel" || res.TopAttackTypes[0].Domain != "network" {
		t.Fatalf("expected threat_intel network category, got %+v", res.TopAttackTypes)
	}
}

func TestBuildOverviewAttackTelemetrySkipsBenignTLSAndSplitsWatchlist(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	ext := []OverviewThreatMapSource{
		{IP: "192.0.2.20", Area: "tls", Severity: "medium", Score: 80, Hits: 5, LastSeen: now, Rules: []string{"TLS.FLOW_OK"}},
	}
	kinetic := []KineticSourceSnapshot{
		{SourceIP: "192.0.2.20", LastRule: "NET.INGRESS.THREAT_INTEL_MATCH", Blocked: true, Score: 100, LastSeen: now},
		{SourceIP: "192.0.2.44", LastRule: "NET.INGRESS.THREAT_INTEL_MATCH", Blocked: false, Score: 80, LastSeen: now},
	}

	res := buildOverviewAttackTelemetry(kinetic, nil, ext, nil, testAttackGeoLookup, now)
	if res.Counters.TotalEvents != 2 || res.Counters.BlockedEvents != 1 || res.Counters.WatchlistEvents != 1 || res.Counters.BlockedRatePct != 100 {
		t.Fatalf("expected benign TLS skipped and watchlist separated, got counters=%+v", res.Counters)
	}
	if len(res.TopAttackTypes) != 1 || res.TopAttackTypes[0].ObserveOnly != 1 || res.TopAttackTypes[0].Blocked != 1 {
		t.Fatalf("unexpected threat_intel breakdown: %+v", res.TopAttackTypes)
	}
}

func TestBuildOverviewAttackTelemetrySeparatesMultiLayerAndStyxPcrAlerts(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC()
	ext := []OverviewThreatMapSource{
		{IP: "198.51.100.10", Area: "l7", Severity: "high", Score: 60, Hits: 2, Blocked: false, LastSeen: now, Rules: []string{"L7.ENCODING.MULTI_LAYER"}},
	}
	incidents := []XDRIncident{
		{
			ID: "styx-ti-1", Time: now.Add(-1 * time.Minute), Severity: "critical", Score: 240,
			Remote: "198.51.100.20", RuleIDs: []string{"STYX.EGRESS.THREAT_INTEL"}, Decision: "drop", Action: "block-egress",
		},
		{
			ID: "styx-pcr-1", Time: now.Add(-30 * time.Second), Severity: "high", Score: 100,
			Remote: "198.51.100.21", RuleIDs: []string{"XDR.STYX_PCR_EXFIL"}, Decision: "alert",
		},
		{
			ID: "titan-audit-1", Time: now.Add(-15 * time.Second), Severity: "medium", Score: 40,
			RuleIDs: []string{"TITAN.EXEC_AUDIT"}, Decision: "audit", Action: "none",
		},
	}

	res := buildOverviewAttackTelemetry(nil, incidents, ext, nil, testAttackGeoLookup, now)
	if res.Counters.TotalEvents != 4 || res.Counters.BlockedEvents != 1 || res.Counters.WatchlistEvents != 3 || res.Counters.BlockedRatePct != 100 {
		t.Fatalf("expected multi-layer, styx_pcr_exfil and titan_exec_audit separated as watchlist, got counters=%+v", res.Counters)
	}
	byID := make(map[string]OverviewAttackTypeStat, len(res.TopAttackTypes))
	for _, entry := range res.TopAttackTypes {
		byID[entry.ID] = entry
	}
	if byID["ssrf_protocol"].ObserveOnly != 1 || byID["ssrf_protocol"].Blocked != 0 {
		t.Fatalf("expected ssrf_protocol observe_only=1 blocked=0, got %+v", byID["ssrf_protocol"])
	}
	if byID["shell_c2"].Blocked != 1 || byID["shell_c2"].ObserveOnly != 1 {
		t.Fatalf("expected shell_c2 blocked=1 observe_only=1, got %+v", byID["shell_c2"])
	}
	if byID["host_execution"].Blocked != 0 || byID["host_execution"].ObserveOnly != 1 {
		t.Fatalf("expected host_execution blocked=0 observe_only=1, got %+v", byID["host_execution"])
	}
}
