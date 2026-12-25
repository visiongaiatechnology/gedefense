package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testModeFixtureSettings(now time.Time, cidrs []string, kinetic, xdr bool, ttl time.Duration) *TestModeSettings {
	return &TestModeSettings{
		Enabled: true, AllowedCIDRs: append([]string(nil), cidrs...),
		SuppressKineticBans: kinetic, SuppressXDRIPBans: xdr,
		ExpiresAt: now.Add(ttl).UTC().Format(time.RFC3339), Reason: "unit test",
	}
}

func testModeStoreSeed(t *testing.T, cfg Config, tm *TestModeSettings) (*SettingsStore, RuntimeSettings) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.StorageKeyFile = ""
	store, err := NewSettingsStore(filepath.Join(dir, "runtime.json"), keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if tm == nil {
		return store, store.Get()
	}
	next := store.Get()
	next.TestMode = tm
	updated, err := store.Update(next)
	if err != nil {
		t.Fatalf("seed test mode in settings store: %v", err)
	}
	return store, updated
}

func testModeKineticFixture(t *testing.T, tm *TestModeSettings) (*KineticResponseEngine, *State, *mockNetworkBlockCore, *EvidenceLedger) {
	t.Helper()
	cfg := defaultConfig()
	cfg.Release.EmergencyStopFile = filepath.Join(t.TempDir(), "EMERGENCY_STOP")
	cfg.Kinetic.EnforcementMode = "block"
	cfg.Defense.Allowlist = []string{"192.0.2.50"}
	state := NewState("6.4.5-test", cfg)
	armKineticResponseState(state)
	settings := defaultRuntimeSettings(cfg)
	settings.TestMode = tm
	state.SetSettings(settings)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	core := &mockNetworkBlockCore{blocked: make(map[string]bool)}
	return NewKineticResponseEngine(cfg, state, core), state, core, ledger
}

func testModeDecision(target string, now time.Time) NetworkDecision {
	return NetworkDecision{
		Target: target, RuleIDs: []string{"NET.INGRESS.PORT_SCAN"}, Score: 90, Confidence: 1.0,
		SuggestedAction: "block", Reason: "test mode unit test", BaseTTL: 60 * time.Second, Timestamp: now,
	}
}

func TestTestModeDefaultIsInactive(t *testing.T) {
	now := time.Now().UTC()
	if defaultRuntimeSettings(defaultConfig()).TestMode != nil {
		t.Fatal("default runtime settings must have nil test_mode")
	}
	if ok, _ := testModeSuppressesIPBan(RuntimeSettings{}, "192.168.56.101/32", "kinetic", now); ok {
		t.Fatal("default settings suppressed an IP ban")
	}
	if suffix := testModeProtectionSuffix(RuntimeSettings{}, now); suffix != "" {
		t.Fatalf("default settings produced a test-mode suffix: %q", suffix)
	}
}

func TestTestModeValidationRejectsUnsafeConfigurations(t *testing.T) {
	now := time.Now().UTC()
	valid := testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	if err := validateTestModeSettings(valid, now, false); err != nil {
		t.Fatalf("valid test mode rejected: %v", err)
	}
	invalid := map[string]func(*TestModeSettings){
		"no cidr":        func(tm *TestModeSettings) { tm.AllowedCIDRs = nil },
		"ipv4 default":   func(tm *TestModeSettings) { tm.AllowedCIDRs = []string{"0.0.0.0/0"} },
		"ipv6 default":   func(tm *TestModeSettings) { tm.AllowedCIDRs = []string{"::/0"} },
		"ipv4 broad /23": func(tm *TestModeSettings) { tm.AllowedCIDRs = []string{"192.168.56.0/23"} },
		"ipv6 broad /63": func(tm *TestModeSettings) { tm.AllowedCIDRs = []string{"2001:db8::/63"} },
		"no expiry":      func(tm *TestModeSettings) { tm.ExpiresAt = "" },
		"bad expiry":     func(tm *TestModeSettings) { tm.ExpiresAt = "tomorrow" },
		"past expiry":    func(tm *TestModeSettings) { tm.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339) },
		"over 24h":       func(tm *TestModeSettings) { tm.ExpiresAt = now.Add(24*time.Hour + time.Second).Format(time.RFC3339) },
		"no scope":       func(tm *TestModeSettings) { tm.SuppressKineticBans, tm.SuppressXDRIPBans = false, false },
		"empty cidr":     func(tm *TestModeSettings) { tm.AllowedCIDRs = []string{"  "} },
	}
	for name, mutate := range invalid {
		tm := *valid
		tm.AllowedCIDRs = append([]string(nil), valid.AllowedCIDRs...)
		mutate(&tm)
		if err := validateTestModeSettings(&tm, now, false); err == nil {
			t.Errorf("%s: invalid test mode accepted: %+v", name, tm)
		}
	}
	// An already-persisted expired window stays loadable and simply becomes inactive.
	expired := *valid
	expired.ExpiresAt = now.Add(-time.Minute).Format(time.RFC3339)
	if err := validateTestModeSettings(&expired, now, true); err != nil {
		t.Fatalf("expired persisted test mode rejected on load: %v", err)
	}
	settings := defaultRuntimeSettings(defaultConfig())
	settings.TestMode = &expired
	if err := validateRuntimeSettings(&settings); err != nil {
		t.Fatalf("runtime settings with expired test mode must load: %v", err)
	}
}

func TestTestModeSuppressionDecision(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"192.168.56.101/32", "2001:db8::1/128"}, true, false, time.Hour)
	settings := RuntimeSettings{TestMode: tm}
	if ok, _ := testModeSuppressesIPBan(settings, "192.168.56.101/32", "kinetic", now); !ok {
		t.Fatal("listed kinetic target was not suppressed")
	}
	if ok, _ := testModeSuppressesIPBan(settings, "192.168.56.200/32", "kinetic", now); ok {
		t.Fatal("unlisted target was suppressed")
	}
	if ok, _ := testModeSuppressesIPBan(settings, "192.168.56.101/32", "xdr", now); ok {
		t.Fatal("xdr was suppressed although only kinetic scope is enabled")
	}
	if ok, _ := testModeSuppressesIPBan(settings, "2001:db8::1/128", "kinetic", now); !ok {
		t.Fatal("listed IPv6 target was not suppressed")
	}
	// A broad target cannot inherit permission from a narrower allow entry.
	if ok, _ := testModeSuppressesIPBan(settings, "192.168.56.0/24", "kinetic", now); ok {
		t.Fatal("broad target inherited permission from a /32 entry")
	}
	if ok, _ := testModeSuppressesIPBan(settings, "192.168.56.101/32", "kinetic", now.Add(2*time.Hour)); ok {
		t.Fatal("expired test mode still suppressed")
	}
}

func TestTestModeSuppressesKineticBanButKeepsIncidentAndEvidence(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	resp, state, core, ledger := testModeKineticFixture(t, tm)
	_, err := resp.ExecuteDecision(testModeDecision("192.168.56.101/32", now))
	if !errors.Is(err, ErrSuppressedByTestMode) {
		t.Fatalf("expected ErrSuppressedByTestMode, got %v", err)
	}
	if got := state.BlocksSnapshot(); len(got) != 0 {
		t.Fatalf("suppressed kinetic ban wrote state blocks: %+v", got)
	}
	if core.blocked["192.168.56.101/32"] {
		t.Fatal("suppressed kinetic ban reached coreAddContainment")
	}
	if st := state.testModeStatus(now); st.SuppressedBansTotal != 1 || st.LastSuppressedTarget != "192.168.56.101/32" {
		t.Fatalf("unexpected suppression counter/status: %+v", st)
	}
	foundIncident, foundEvent := false, false
	for _, inc := range state.Snapshot().Incidents {
		if inc.Action == testModeActionKinetic && inc.Remote == "192.168.56.101/32" {
			foundIncident = true
		}
	}
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == testModeEventSuppressed && ev.Target == "192.168.56.101/32" {
			foundEvent = true
		}
	}
	if !foundIncident || !foundEvent {
		t.Fatalf("incident=%t event=%t missing for suppressed kinetic ban", foundIncident, foundEvent)
	}
	foundEvidence := false
	for _, rec := range ledger.Recent(500) {
		if rec.Kind == testModeEventSuppressed && rec.Action == testModeActionKinetic && rec.TestMode &&
			rec.WouldTTLSeconds == 60 && rec.RuleID == "NET.INGRESS.PORT_SCAN" {
			foundEvidence = true
		}
	}
	if !foundEvidence {
		t.Fatal("evidence record with action/test_mode/would_ttl_seconds missing")
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("evidence chain with new optional fields failed verification: %v", err)
	}
}

func TestTestModeUnlistedTargetStillBansAndExpiryFallsBack(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	resp, state, core, _ := testModeKineticFixture(t, tm)
	if _, err := resp.ExecuteDecision(testModeDecision("192.168.56.200/32", now)); err != nil {
		t.Fatalf("unlisted target must be banned normally, got %v", err)
	}
	if len(state.BlocksSnapshot()) != 1 || !core.blocked["192.168.56.200/32"] {
		t.Fatalf("unlisted target did not produce a real block: blocks=%+v core=%+v", state.BlocksSnapshot(), core.blocked)
	}
	if st := state.testModeStatus(now); st.SuppressedBansTotal != 0 {
		t.Fatalf("unlisted target incremented suppressed counter: %+v", st)
	}
	// Expired window: the very same listed target is banned normally again.
	expired := testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	resp2, state2, core2, _ := testModeKineticFixture(t, expired)
	later := now.Add(2 * time.Hour)
	if _, err := resp2.ExecuteDecision(testModeDecision("192.168.56.101/32", later)); err != nil {
		t.Fatalf("expired test mode still suppressed the ban: %v", err)
	}
	if len(state2.BlocksSnapshot()) != 1 || !core2.blocked["192.168.56.101/32"] {
		t.Fatal("expired test mode did not fall back to normal banning")
	}
	if st := state2.testModeStatus(later); st.Active {
		t.Fatalf("expired test mode reported active: %+v", st)
	}
}

func TestTestModeSafetyGateAllowlistStillWins(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"192.0.2.50/32"}, true, true, time.Hour)
	resp, state, core, _ := testModeKineticFixture(t, tm)
	_, err := resp.ExecuteDecision(testModeDecision("192.0.2.50/32", now))
	if !errors.Is(err, ErrAllowlistProtected) {
		t.Fatalf("allowlist gate must still win before test mode, got %v", err)
	}
	if len(state.BlocksSnapshot()) != 0 || len(core.blocked) != 0 || state.testModeStatus(now).SuppressedBansTotal != 0 {
		t.Fatal("allowlist-protected target must not be counted as test-mode suppression")
	}
}

func TestTestModeSuppressesXDRContainmentAndLeavesManualBlocksAlone(t *testing.T) {
	now := time.Now().UTC()
	tm := testModeFixtureSettings(now, []string{"198.51.100.77/32"}, false, true, time.Hour)
	cfg := defaultConfig()
	store, updated := testModeStoreSeed(t, cfg, tm)
	state := NewState("6.4.5-test", cfg)
	state.SetAllowlistReady(true)
	state.SetSettings(updated)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{
		cfg: cfg, state: state, settings: store, selfPID: -1,
		protected: map[string]protectedObject{}, degradeCauses: map[string]string{}, tamperSeen: map[string]string{},
	}
	incident := XDRIncident{RuleIDs: []string{"XDR.THREAT_INTEL_C2"}, Remote: "198.51.100.77"}
	err := engine.quarantineRemote(incident.Remote, incident)
	if !errors.Is(err, ErrSuppressedByTestMode) {
		t.Fatalf("expected XDR quarantine suppression sentinel, got %v", err)
	}
	if len(state.BlocksSnapshot()) != 0 {
		t.Fatal("suppressed XDR quarantine still wrote a block")
	}
	if st := state.testModeStatus(now); st.SuppressedBansTotal != 1 {
		t.Fatalf("XDR suppression counter=%d, want 1", st.SuppressedBansTotal)
	}
	foundEvidence := false
	for _, rec := range ledger.Recent(500) {
		if rec.Kind == testModeEventSuppressed && rec.Action == testModeActionXDR && rec.TestMode && rec.Target == "198.51.100.77/32" {
			foundEvidence = true
		}
	}
	if !foundEvidence {
		t.Fatal("XDR suppression evidence with would_contain_ip_suppressed missing")
	}
	// Manual operator blocks do not go through the automatic suppression path.
	if _, err := state.AddBlock("198.51.100.77/32", "manual operator block", "manual", time.Minute, false, 100); err != nil {
		t.Fatalf("manual block failed while test mode active: %v", err)
	}
	if len(state.BlocksSnapshot()) != 1 {
		t.Fatal("manual block was suppressed by test mode")
	}
}

func TestTestModeExpiryAuditOnceAndProtectionGap(t *testing.T) {
	now := time.Now().UTC()
	cfg := defaultConfig()
	state := NewState("6.4.5-test", cfg)
	settings := defaultRuntimeSettings(cfg)
	settings.TestMode = testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, -time.Minute)
	state.SetSettings(settings)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	state.reconcileTestModeExpiry(now)
	state.reconcileTestModeExpiry(now.Add(time.Second))
	expiredEvents := 0
	for _, ev := range state.Snapshot().Events {
		if ev.Kind == testModeEventExpired {
			expiredEvents++
		}
	}
	if expiredEvents != 1 {
		t.Fatalf("expiry events=%d, want exactly 1", expiredEvents)
	}
	if state.testModeStatus(now).Active {
		t.Fatal("expired test mode reported active")
	}

	snap := Snapshot{Settings: defaultRuntimeSettings(cfg)}
	active := testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)
	snap.Settings.TestMode = active
	status := deriveProtectionStatus(snap, "enforce")
	foundGap := false
	for _, gap := range status.Gaps {
		if gap == "test_mode_no_ip_ban" {
			foundGap = true
		}
	}
	if !foundGap || !strings.Contains(status.Summary, "test-mode: no IP bans for 192.168.56.101/32 until") {
		t.Fatalf("protection status does not expose test mode honestly: gaps=%v summary=%q", status.Gaps, status.Summary)
	}
	snap.Settings.TestMode = testModeFixtureSettings(now, []string{"192.168.56.101/32"}, true, true, -time.Minute)
	status = deriveProtectionStatus(snap, "enforce")
	for _, gap := range status.Gaps {
		if gap == "test_mode_no_ip_ban" {
			t.Fatal("expired test mode still produced the protection gap")
		}
	}
}

func TestLegacyRuntimeSettingsWithoutTestModeAuthenticateByteIdentically(t *testing.T) {
	dir := t.TempDir()
	key := []byte("0123456789abcdef0123456789abcdef")
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	cfg.Runtime.StorageKeyFile = ""
	legacy := defaultRuntimeSettings(cfg)
	legacy.TestMode = nil
	legacy.UpdatedAt = time.Date(2026, time.December, 1, 10, 0, 0, 0, time.UTC)
	canonical, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(canonical), "test_mode") {
		t.Fatalf("legacy canonical JSON grew a test_mode field: %s", canonical)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(runtimeSettingsSchema))
	mac.Write([]byte{0})
	mac.Write(canonical)
	historyMAC, err := (newSettingsStoreWithKey(key)).MACHistory(nil)
	if err != nil {
		t.Fatal(err)
	}
	document := runtimeSettingsEnvelope{
		Schema: runtimeSettingsSchema, Settings: legacy, MAC: hex.EncodeToString(mac.Sum(nil)),
		HistoryMAC: hex.EncodeToString(historyMAC),
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "runtime.json")
	if err := os.WriteFile(path, append(encoded, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := NewSettingsStore(path, keyPath, cfg)
	if err != nil {
		t.Fatalf("legacy runtime document without test_mode was rejected: %v", err)
	}
	if store.Get().TestMode != nil {
		t.Fatal("legacy document unexpectedly got a non-nil test mode")
	}
}

func testModeHTTP(t *testing.T, server *APIServer, method, path, body string, auth bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:40505"
	if auth {
		req.Header.Set("Authorization", "Bearer "+server.token)
	}
	req.Header.Set("Content-Type", "application/json")
	if method != http.MethodGet {
		req.Header.Set("X-VGT-Request-ID", randomID()+randomID())
	}
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	return rec
}

func TestTestModeAdminAPI(t *testing.T) {
	server, settings, _ := settingsAPIFixture(t)
	now := time.Now().UTC()
	valid := fmt.Sprintf(`{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"suppress_kinetic_bans":true,"suppress_xdr_ip_bans":true,"expires_at":%q,"reason":"RedHard lab"}`, now.Add(time.Hour).Format(time.RFC3339))
	for name, body := range map[string]string{
		"no cidr":      fmt.Sprintf(`{"enabled":true,"suppress_kinetic_bans":true,"expires_at":%q}`, now.Add(time.Hour).Format(time.RFC3339)),
		"default cidr": fmt.Sprintf(`{"enabled":true,"allowed_cidrs":["0.0.0.0/0"],"suppress_kinetic_bans":true,"expires_at":%q}`, now.Add(time.Hour).Format(time.RFC3339)),
		"no expiry":    `{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"suppress_kinetic_bans":true}`,
		"past expiry":  fmt.Sprintf(`{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"suppress_kinetic_bans":true,"expires_at":%q}`, now.Add(-time.Minute).Format(time.RFC3339)),
		"over 24h":     fmt.Sprintf(`{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"suppress_kinetic_bans":true,"expires_at":%q}`, now.Add(25*time.Hour).Format(time.RFC3339)),
		"no scope":     fmt.Sprintf(`{"enabled":true,"allowed_cidrs":["192.168.56.101/32"],"expires_at":%q}`, now.Add(time.Hour).Format(time.RFC3339)),
	} {
		if rec := testModeHTTP(t, server, http.MethodPost, "/api/v1/test-mode", body, true); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d body=%s, want 400", name, rec.Code, rec.Body.String())
		}
	}
	if rec := testModeHTTP(t, server, http.MethodGet, "/api/v1/test-mode", "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET /api/v1/test-mode status=%d, want 401", rec.Code)
	}
	if rec := testModeHTTP(t, server, http.MethodGet, "/api/v1/test-mode", "", true); rec.Code != http.StatusOK {
		t.Fatalf("initial GET /api/v1/test-mode status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := testModeHTTP(t, server, http.MethodPost, "/api/v1/test-mode", valid, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/test-mode status=%d body=%s", rec.Code, rec.Body.String())
	}
	var created TestModeStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if !created.Active || created.SuppressedBansTotal != 0 || len(created.AllowedCIDRs) != 1 || created.AllowedCIDRs[0] != "192.168.56.101/32" {
		t.Fatalf("unexpected POST status body: %+v", created)
	}
	if tm := settings.Get().TestMode; tm == nil || !tm.Enabled || !tm.SuppressKineticBans || !tm.SuppressXDRIPBans {
		t.Fatalf("test mode was not persisted: %+v", tm)
	}
	statusRec := testModeHTTP(t, server, http.MethodGet, "/api/v1/status", "", true)
	if statusRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/status status=%d body=%s", statusRec.Code, statusRec.Body.String())
	}
	var statusBody map[string]any
	if err := json.Unmarshal(statusRec.Body.Bytes(), &statusBody); err != nil {
		t.Fatal(err)
	}
	tmField, ok := statusBody["test_mode"].(map[string]any)
	if !ok || tmField["active"] != true {
		t.Fatalf("status JSON lacks active top-level test_mode: %s", statusRec.Body.String())
	}
	enabledEvents := 0
	for _, ev := range server.state.Snapshot().Events {
		if ev.Kind == testModeEventEnabled {
			enabledEvents++
		}
	}
	if enabledEvents == 0 {
		t.Fatal("activation did not emit MODE.TEST_MODE_ENABLED")
	}
	rec = testModeHTTP(t, server, http.MethodDelete, "/api/v1/test-mode", "", true)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/v1/test-mode status=%d body=%s", rec.Code, rec.Body.String())
	}
	if settings.Get().TestMode != nil {
		t.Fatal("DELETE did not clear test_mode")
	}
	var deleted TestModeStatusView
	if err := json.Unmarshal(rec.Body.Bytes(), &deleted); err != nil || deleted.Active {
		t.Fatalf("DELETE response not inactive: %s", rec.Body.String())
	}
	disabledEvents := 0
	for _, ev := range server.state.Snapshot().Events {
		if ev.Kind == testModeEventDisabled {
			disabledEvents++
		}
	}
	if disabledEvents == 0 {
		t.Fatal("deactivation did not emit MODE.TEST_MODE_DISABLED")
	}
}
