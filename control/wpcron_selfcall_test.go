// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7) regression tests for the WordPress self-cron L7 calibration.
//
// The tests that pin the host address source through withSelfIPAddrsForTest do
// not call t.Parallel(): the address source is process-wide and restoring it on
// cleanup is only race-free while no other test is executing.
package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type wpCronHarness struct {
	engine  *L7Engine
	kinetic *KineticEngine
	state   *State
	core    *mockNetworkBlockCore
	events  []KineticEvent
}

func newWPCronHarness(t *testing.T) *wpCronHarness {
	t.Helper()
	cfg := defaultConfig()
	cfg.Defense.Allowlist = []string{"192.0.2.10/32"}
	cfg.Kinetic.Enabled = true
	cfg.Kinetic.EnforcementMode = "block"
	cfg.L7.Enabled = true
	cfg.L7.Mode = "block"
	cfg.L7.AlertScore = 30
	cfg.L7.BlockScore = 70
	cfg.Release.EmergencyStopFile = filepath.Join(t.TempDir(), "EMERGENCY_STOP")

	state := NewState("6.4.5-test", cfg)
	armKineticResponseState(state)
	policyDir := t.TempDir()
	policyCfg := cfg.Policy
	policyCfg.StorageKeyFile = ""
	policyCfg.StateFile = filepath.Join(policyDir, "policy.json")
	policyCfg.SigningKeyFile = filepath.Join(policyDir, "policy.key")
	policyCfg.PublicKeyFile = filepath.Join(policyDir, "policy.pub")
	policyStore, err := NewPolicyStore(policyCfg)
	if err != nil {
		t.Fatalf("NewPolicyStore: %v", err)
	}
	state.SetPolicyStatus(policyStore.Status())
	kinetic := NewKineticEngine(cfg.Kinetic, state, NewKineticRuleRegistry(), cfg.Defense.Allowlist)
	core := &mockNetworkBlockCore{blocked: make(map[string]bool)}
	responseEngine := NewKineticResponseEngine(cfg, state, core)
	server := &APIServer{cfg: cfg, state: state, policy: policyStore, kinetic: kinetic, kineticResponse: responseEngine}

	l7cfg := l7TestConfig()
	l7cfg.Mode = "block"
	l7cfg.AlertScore = 30
	l7cfg.BlockScore = 70
	engine, err := NewL7Engine(l7cfg, nil, nil)
	if err != nil {
		t.Fatalf("NewL7Engine: %v", err)
	}
	engine.SetCanBlockForTest(func() bool { return true })

	h := &wpCronHarness{engine: engine, kinetic: kinetic, state: state, core: core}
	engine.SetHTTPBlockSink(func(clientIP, method, path string, score int, findings []L7Finding, now time.Time) {
		generated := kinetic.IngestL7HTTPBlock(clientIP, method, path, score, kineticSignalFindings(findings), now)
		h.events = append(h.events, generated...)
		// Mirror the production wiring in main_runtime.go so this test proves
		// the absence of a ban, not only the absence of an event.
		server.handleKineticDecisions(generated)
	})
	return h
}

func (h *wpCronHarness) inspect(t *testing.T, req L7InspectionRequest) L7InspectionResponse {
	t.Helper()
	response, err := h.engine.Inspect(context.Background(), req)
	if err != nil {
		t.Fatalf("inspect %s %s from %s: %v", req.Method, req.URI, req.RemoteIP, err)
	}
	return response
}

func wpCronTestRequest(remote, host, userAgent string) L7InspectionRequest {
	req := l7Request("/wp-cron.php?doing_wp_cron=1766520000.4242")
	req.Method = "POST"
	req.Host = host
	req.RemoteIP = remote
	req.Headers = []L7Header{{Name: "User-Agent", Value: userAgent}}
	return req
}

func wpCronFindingAt(findings []L7Finding, ruleID, location string) bool {
	for _, finding := range findings {
		if finding.RuleID == ruleID && finding.Location == location {
			return true
		}
	}
	return false
}

// TestWPCronSelfCallFromLocalHostIsCalibrated is the GF-004 regression: five
// legitimate WordPress self-cron POSTs from the host's own interface address or
// loopback (IPv4 + IPv6) must neither be blocked nor feed the Kinetic repeated-
// block counter that used to ban the server's own address.
func TestWPCronSelfCallFromLocalHostIsCalibrated(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfHealTestAddr("192.168.56.102"),
		selfHealTestAddr("fd00:77::7"),
	}, nil)

	cases := []struct {
		name   string
		remote string
		host   string
	}{
		{name: "own-ipv4", remote: "192.168.56.102", host: "192.168.56.102"},
		{name: "loopback-ipv4", remote: "127.0.0.1", host: "127.0.0.1"},
		{name: "own-ipv6", remote: "fd00:77::7", host: "[fd00:77::7]"},
		{name: "loopback-ipv6", remote: "::1", host: "[::1]"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newWPCronHarness(t)
			userAgent := "WordPress/7.2; https://" + tc.host
			for attempt := 0; attempt < 5; attempt++ {
				response := h.inspect(t, wpCronTestRequest(tc.remote, tc.host, userAgent))
				if response.Decision == "block" || response.Enforced {
					t.Fatalf("attempt %d: local WordPress self-cron was blocked: %+v", attempt+1, response)
				}
				if len(response.Findings) != 0 || response.Score != 0 {
					t.Fatalf("attempt %d: calibration left findings on the self-cron request: %+v", attempt+1, response)
				}
			}
			if len(h.events) != 0 {
				t.Fatalf("local self-cron reached the Kinetic L7 HTTP block tracker: %+v", h.events)
			}
			if got := h.kinetic.SnapshotTelemetry().L7StrikesTotal; got != 0 {
				t.Fatalf("l7_strikes_total=%d, want 0 for reconciled self-cron calls", got)
			}
			windows := h.kinetic.TrackedL7BlockWindows()
			if windows != 0 {
				t.Fatalf("Kinetic tracked %d repeated-block window(s) for local self-cron", windows)
			}
			if blocks := h.state.Snapshot().Blocks; len(blocks) != 0 {
				t.Fatalf("local self-cron produced block entries: %+v", blocks)
			}
			if len(h.core.blocked) != 0 {
				t.Fatalf("local self-cron reached kernel containment: %+v", h.core.blocked)
			}
		})
	}
}

// TestWPCronExternalPostWithFindingsStillBlocksAndEscalates proves that the
// calibration is not a WordPress path allowlist: an external POST to
// /wp-cron.php keeps its SSRF finding (the WordPress UA still carries an
// internal URL), is blocked, and the fifth block still escalates to
// L7.HTTP.REPEATED_BLOCK with action=block.
func TestWPCronExternalPostWithFindingsStillBlocksAndEscalates(t *testing.T) {
	h := newWPCronHarness(t)
	userAgent := "WordPress/7.2; https://192.168.56.102"
	for attempt := 0; attempt < 5; attempt++ {
		response := h.inspect(t, wpCronTestRequest("203.0.113.77", "192.168.56.102", userAgent))
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("attempt %d: external wp-cron POST was not blocked: %+v", attempt+1, response)
		}
		if !wpCronFindingAt(response.Findings, "L7.SSRF.INTERNAL_TARGET", "header.user-agent") {
			t.Fatalf("attempt %d: external WordPress-UA SSRF finding vanished: %+v", attempt+1, response.Findings)
		}
	}
	if len(h.events) != 5 {
		t.Fatalf("expected 5 Kinetic L7 events, got %d: %+v", len(h.events), h.events)
	}
	if h.events[0].RuleID != "L7.HTTP.WAF_BLOCK" || h.events[0].Action == "block" {
		t.Fatalf("first external block must be tracked as WAF_BLOCK without immediate ban: %+v", h.events[0])
	}
	if h.events[4].RuleID != "L7.HTTP.REPEATED_BLOCK" || h.events[4].Action != "block" {
		t.Fatalf("fifth external block must escalate to L7.HTTP.REPEATED_BLOCK/block: %+v", h.events[4])
	}
	if got := h.kinetic.SnapshotTelemetry().L7StrikesTotal; got != 5 {
		t.Fatalf("l7_strikes_total=%d, want 5", got)
	}
	// The escalation is enforced end to end: the fifth block reaches the
	// Kinetic response engine and bans the external source in state and kernel.
	block, exists := h.state.BlockByTarget("203.0.113.77/32")
	if !exists || !block.Enforced || block.Source != "kinetic" {
		t.Fatalf("external repeated wp-cron attacker was not banned: %+v (exists=%t)", block, exists)
	}
	if !h.core.blocked["203.0.113.77/32"] {
		t.Fatalf("external wp-cron attacker did not reach kernel containment: %+v", h.core.blocked)
	}
	if !strings.Contains(block.Reason, "POST /wp-cron.php") || !strings.Contains(block.Reason, "5 block(s) in 5m") {
		t.Fatalf("external escalation reason does not match the L7 repeated-block path: %q", block.Reason)
	}
}

// TestWPCronSelfCallWithAttackFindingsStillBlocks verifies every escape hatch
// of the calibration: only the WordPress self-cron User-Agent SSRF finding is
// skipped. A local self-cron that also carries an attack finding, a matching
// WP UA with a non-local Referer, a non-WP UA with an internal URL, a WP UA for
// a different host, or a GET on the path all remain blockable.
func TestWPCronSelfCallWithAttackFindingsStillBlocks(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfHealTestAddr("192.168.56.102"),
		selfHealTestAddr("fd00:77::7"),
	}, nil)

	t.Run("local-self-cron-with-sqli-body", func(t *testing.T) {
		h := newWPCronHarness(t)
		req := wpCronTestRequest("192.168.56.102", "192.168.56.102", "WordPress/7.2; https://192.168.56.102")
		req.Headers = append(req.Headers, L7Header{Name: "Content-Type", Value: "application/x-www-form-urlencoded"})
		req.BodyBase64 = base64.StdEncoding.EncodeToString([]byte(url.Values{"q": {"' OR 1=1 --"}}.Encode()))
		response := h.inspect(t, req)
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("local self-cron with an SQLi body was not blocked: %+v", response)
		}
		if len(response.Findings) == 0 {
			t.Fatal("SQLi body produced no finding")
		}
		for _, finding := range response.Findings {
			if finding.RuleID == "L7.SSRF.INTERNAL_TARGET" && finding.Location == "header.user-agent" {
				t.Fatalf("the calibrated WP self-cron UA finding was not removed: %+v", response.Findings)
			}
		}
		if len(h.events) != 1 {
			t.Fatalf("blocked local attack must still reach Kinetic L7 tracking: %+v", h.events)
		}
	})

	t.Run("local-self-cron-with-internal-referer", func(t *testing.T) {
		h := newWPCronHarness(t)
		req := wpCronTestRequest("192.168.56.102", "192.168.56.102", "WordPress/7.2; https://192.168.56.102")
		req.Headers = append(req.Headers, L7Header{Name: "Referer", Value: "https://192.168.56.102/wp-admin/"})
		response := h.inspect(t, req)
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("local self-cron with an internal Referer was not blocked: %+v", response)
		}
		if !wpCronFindingAt(response.Findings, "L7.SSRF.INTERNAL_TARGET", "header.referer") {
			t.Fatalf("SSRF finding from Referer was suppressed: %+v", response.Findings)
		}
	})

	t.Run("local-non-wordpress-ua", func(t *testing.T) {
		h := newWPCronHarness(t)
		req := wpCronTestRequest("192.168.56.102", "192.168.56.102", "curl/8.8.8 (https://192.168.56.102/)")
		response := h.inspect(t, req)
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("local self-cron with a non-WordPress UA carrying an internal URL was not blocked: %+v", response)
		}
		if !wpCronFindingAt(response.Findings, "L7.SSRF.INTERNAL_TARGET", "header.user-agent") {
			t.Fatalf("non-WordPress UA SSRF finding was suppressed: %+v", response.Findings)
		}
	})

	t.Run("local-wp-ua-for-other-host", func(t *testing.T) {
		h := newWPCronHarness(t)
		req := wpCronTestRequest("192.168.56.102", "example.test", "WordPress/7.2; https://192.168.56.102")
		response := h.inspect(t, req)
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("WP UA whose site URL does not match the request host was not blocked: %+v", response)
		}
		if !wpCronFindingAt(response.Findings, "L7.SSRF.INTERNAL_TARGET", "header.user-agent") {
			t.Fatalf("mismatched-host WP UA SSRF finding was suppressed: %+v", response.Findings)
		}
	})

	t.Run("local-get-with-wp-ua", func(t *testing.T) {
		h := newWPCronHarness(t)
		req := wpCronTestRequest("192.168.56.102", "192.168.56.102", "WordPress/7.2; https://192.168.56.102")
		req.Method = "GET"
		response := h.inspect(t, req)
		if response.Decision != "block" || !response.Enforced {
			t.Fatalf("GET /wp-cron.php with an internal WordPress UA was not blocked: %+v", response)
		}
		if !wpCronFindingAt(response.Findings, "L7.SSRF.INTERNAL_TARGET", "header.user-agent") {
			t.Fatalf("GET WordPress-UA SSRF finding was suppressed: %+v", response.Findings)
		}
	})
}

func TestWPCronSelfCronCalibrationRequiresExactHostAndSingleUA(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	cases := []struct {
		name string
		host string
		ua   []L7Header
	}{
		{name: "non-wordpress-ua", host: "192.168.56.102", ua: []L7Header{{Name: "User-Agent", Value: "Mozilla/5.0 (https://192.168.56.102/)"}}},
		{name: "missing-version", host: "192.168.56.102", ua: []L7Header{{Name: "User-Agent", Value: "WordPress/; https://192.168.56.102"}}},
		{name: "non-http-site", host: "192.168.56.102", ua: []L7Header{{Name: "User-Agent", Value: "WordPress/7.2; ftp://192.168.56.102/site"}}},
		{name: "crafted-version", host: "192.168.56.102", ua: []L7Header{{Name: "User-Agent", Value: "WordPress/7.2/**/OR/**/1=1; https://192.168.56.102"}}},
		{name: "duplicate-ua", host: "192.168.56.102", ua: []L7Header{
			{Name: "User-Agent", Value: "WordPress/7.2; https://192.168.56.102"},
			{Name: "User-Agent", Value: "curl/8.8.8 http://192.168.56.102/"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newWPCronHarness(t)
			req := wpCronTestRequest("192.168.56.102", tc.host, "")
			req.Headers = tc.ua
			response := h.inspect(t, req)
			if response.Decision != "block" || !response.Enforced {
				t.Fatalf("malformed/non-WordPress UA case was calibrated away: %+v", response)
			}
			matched := false
			for _, finding := range response.Findings {
				if strings.HasPrefix(finding.RuleID, "L7.SSRF.") && strings.Contains(finding.Location, "header.user-agent") {
					matched = true
				}
			}
			if !matched {
				t.Fatalf("expected an SSRF finding from the User-Agent, got %+v", response.Findings)
			}
		})
	}
}
