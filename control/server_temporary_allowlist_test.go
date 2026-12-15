// STATUS: DIAMANT VGT SUPREME
package main

// Security regression for the benchmark-only temporary allowlist: in the
// enforcing phase an ordinary management allowlist removal is still rejected,
// but an exact TTL-bounded entry added through the temporary API can be removed
// without changing the release phase or the ordinary allowlist guard.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func temporaryAllowlistHTTP(t *testing.T, server *APIServer, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, bytes.NewBufferString(body))
	req.Host = "127.0.0.1"
	req.RemoteAddr = "127.0.0.1:40505"
	req.Header.Set("Authorization", "Bearer "+server.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VGT-Request-ID", randomID()+randomID())
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	return rec
}

func TestTemporaryAllowlistRemovalWorksInEnforceWithoutOpeningOrdinaryGuard(t *testing.T) {
	t.Parallel()
	server, settings, release := settingsAPIFixture(t)
	release.mu.Lock()
	release.status.Phase = ReleasePhaseEnforce
	release.status.Ready = true
	release.mu.Unlock()

	target := "192.0.2.50/32"
	added := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary",
		`{"target":"`+target+`","ttl_seconds":300,"reason":"HardRed WAF measurement"}`)
	if added.Code != http.StatusCreated {
		t.Fatalf("temporary allowlist add status=%d body=%s", added.Code, added.Body.String())
	}
	found := false
	for _, entry := range settings.Get().ManagementAllowlist {
		if entry == target {
			found = true
		}
	}
	if !found {
		t.Fatalf("temporary target was not added: %v", settings.Get().ManagementAllowlist)
	}

	// Ordinary removal remains blocked in enforce: the temporary API must not
	// become a generic bypass for management allowlist deletion.
	ordinary := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/remove",
		`{"target":"`+target+`","confirmation":"REMOVE ALLOWLIST `+target+`","reason":"must stay blocked"}`)
	if ordinary.Code != http.StatusConflict {
		t.Fatalf("ordinary allowlist removal in enforce status=%d body=%s", ordinary.Code, ordinary.Body.String())
	}

	removed := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary/remove",
		`{"target":"`+target+`","reason":"measurement complete"}`)
	if removed.Code != http.StatusOK {
		t.Fatalf("temporary allowlist remove status=%d body=%s", removed.Code, removed.Body.String())
	}
	for _, entry := range settings.Get().ManagementAllowlist {
		if entry == target {
			t.Fatalf("temporary target survived its removal: %v", settings.Get().ManagementAllowlist)
		}
	}

	// A target that was not recorded as temporary can never be removed through
	// this endpoint, even in enforce.
	untracked := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary/remove",
		`{"target":"198.51.100.200/32"}`)
	if untracked.Code != http.StatusNotFound {
		t.Fatalf("untracked temporary removal status=%d body=%s", untracked.Code, untracked.Body.String())
	}
}

func TestTemporaryAllowlistTTLAndDuplicateAreBounded(t *testing.T) {
	t.Parallel()
	server, _, release := settingsAPIFixture(t)
	release.mu.Lock()
	release.status.Phase = ReleasePhaseEnforce
	release.status.Ready = true
	release.mu.Unlock()
	target := "192.0.2.51/32"
	for _, body := range []string{
		`{"target":"` + target + `","ttl_seconds":0}`,
		`{"target":"` + target + `","ttl_seconds":3601}`,
		`{"target":"not-a-cidr","ttl_seconds":300}`,
	} {
		if rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary", body); rec.Code != http.StatusBadRequest {
			t.Fatalf("invalid temporary allowlist request accepted: status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
	first := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary", `{"target":"`+target+`","ttl_seconds":300}`)
	if first.Code != http.StatusCreated {
		t.Fatalf("first add status=%d body=%s", first.Code, first.Body.String())
	}
	second := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary", `{"target":"`+target+`","ttl_seconds":300}`)
	if second.Code != http.StatusOK {
		t.Fatalf("idempotent add status=%d body=%s", second.Code, second.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(second.Body.Bytes(), &payload); err != nil || payload["added"] != false {
		t.Fatalf("duplicate temporary add not reported idempotently: %s", second.Body.String())
	}
}

func TestTemporaryAllowlistRejectsWideCIDRsAndAcceptsExactHosts(t *testing.T) {
	t.Parallel()
	server, _, release := settingsAPIFixture(t)
	release.mu.Lock()
	release.status.Phase = ReleasePhaseEnforce
	release.status.Ready = true
	release.mu.Unlock()

	for _, bad := range []string{"192.0.2.0/24", "198.51.100.0/25", "10.0.0.0/8", "2001:db8::/64", "2001:db8::/120"} {
		rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary", `{"target":"`+bad+`","ttl_seconds":300}`)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("wide CIDR %q accepted: status=%d body=%s", bad, rec.Code, rec.Body.String())
		}
	}
	for _, good := range []string{"192.0.2.55", "192.0.2.56/32", "2001:db8::55", "2001:db8::56/128"} {
		rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary", `{"target":"`+good+`","ttl_seconds":300}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("exact host %q rejected: status=%d body=%s", good, rec.Code, rec.Body.String())
		}
	}
	server.stopTemporaryAllowlistTimers()
}

func TestTemporaryAllowlistRestartPersistenceAndStartupPurge(t *testing.T) {
	t.Parallel()
	cfg, state, policy, release := betaReleaseFixture(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.StorageKeyFile = ""
	settingsPath := filepath.Join(dir, "runtime.json")
	settings1, err := NewSettingsStore(settingsPath, keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	release.settings = settings1
	server1 := NewAPIServer(cfg, state, nil, nil, policy, nil, release, settings1, "0123456789abcdef0123456789abcdef")

	expiredTarget := "192.0.2.71/32"
	activeTarget := "192.0.2.72/32"
	for _, target := range []string{expiredTarget, activeTarget} {
		rec := temporaryAllowlistHTTP(t, server1, "/api/v1/allowlist/temporary",
			`{"target":"`+target+`","ttl_seconds":300,"reason":"restart persistence test"}`)
		if rec.Code != http.StatusCreated {
			t.Fatalf("add %s: status=%d body=%s", target, rec.Code, rec.Body.String())
		}
	}
	server1.stopTemporaryAllowlistTimers()

	// Simulate elapsed time across restart by persisting an already-expired
	// timestamp for expiredTarget while keeping activeTarget in the future.
	persisted, err := settings1.LoadTemporaryAllowlist()
	if err != nil || len(persisted) != 2 {
		t.Fatalf("persisted entries=%+v err=%v", persisted, err)
	}
	for i := range persisted {
		if persisted[i].Target == expiredTarget {
			persisted[i].ExpiresAt = time.Now().UTC().Add(-10 * time.Second)
		}
		if persisted[i].Provenance == "" {
			t.Fatalf("missing provenance on persisted entry: %+v", persisted[i])
		}
	}
	if err := settings1.SaveTemporaryAllowlist(persisted); err != nil {
		t.Fatal(err)
	}

	// Simulate daemon restart: fresh SettingsStore + fresh APIServer.
	settings2, err := NewSettingsStore(settingsPath, keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	state2 := NewState("test", cfg)
	release2 := NewReleaseController(cfg, state2, nil, policy, settings2)
	server2 := NewAPIServer(cfg, state2, nil, nil, policy, nil, release2, settings2, "0123456789abcdef0123456789abcdef")
	t.Cleanup(server2.stopTemporaryAllowlistTimers)

	// Expired temporary entry must have been purged BEFORE serving HTTP.
	for _, entry := range settings2.Get().ManagementAllowlist {
		if entry == expiredTarget {
			t.Fatalf("expired temporary entry %s survived startup reconciliation: %v", expiredTarget, settings2.Get().ManagementAllowlist)
		}
	}
	// Active temporary entry must still be removable via /allowlist/temporary/remove after restart.
	removeActive := temporaryAllowlistHTTP(t, server2, "/api/v1/allowlist/temporary/remove",
		`{"target":"`+activeTarget+`"}`)
	if removeActive.Code != http.StatusOK {
		t.Fatalf("post-restart temporary remove failed: status=%d body=%s", removeActive.Code, removeActive.Body.String())
	}
	for _, entry := range settings2.Get().ManagementAllowlist {
		if entry == activeTarget {
			t.Fatalf("active temporary entry %s survived post-restart removal", activeTarget)
		}
	}
}

func TestTemporaryAllowlistStaleTimerCannotDeleteReaddedPermanentEntry(t *testing.T) {
	t.Parallel()
	server, settings, _ := settingsAPIFixture(t)
	t.Cleanup(server.stopTemporaryAllowlistTimers)

	target := "192.0.2.88/32"
	added := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary",
		`{"target":"`+target+`","ttl_seconds":300,"reason":"stale timer test"}`)
	if added.Code != http.StatusCreated {
		t.Fatalf("add temporary: status=%d body=%s", added.Code, added.Body.String())
	}

	server.temporaryAllowlistMu.Lock()
	oldGen := server.temporaryAllowlist[target].Generation
	server.temporaryAllowlistMu.Unlock()
	if oldGen == 0 {
		t.Fatal("expected non-zero generation on temporary allowlist entry")
	}

	// Remove manually via ordinary allowlist removal (Observe phase), then re-add permanently.
	removed := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/remove",
		`{"target":"`+target+`","confirmation":"REMOVE ALLOWLIST `+target+`","reason":"manual remove before permanent re-add"}`)
	if removed.Code != http.StatusOK {
		t.Fatalf("manual remove: status=%d body=%s", removed.Code, removed.Body.String())
	}
	readded := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist", `{"target":"`+target+`"}`)
	if readded.Code != http.StatusCreated {
		t.Fatalf("permanent re-add: status=%d body=%s", readded.Code, readded.Body.String())
	}

	// Fire a stale timer with oldGen: it MUST NOT delete the re-added permanent entry.
	if _, err := server.removeTemporaryAllowlistTarget(target, true, oldGen); err != nil {
		t.Fatalf("stale timer returned unexpected error: %v", err)
	}
	stillPresent := false
	for _, entry := range settings.Get().ManagementAllowlist {
		if entry == target {
			stillPresent = true
			break
		}
	}
	if !stillPresent {
		t.Fatalf("stale timer deleted re-added permanent entry %s: %v", target, settings.Get().ManagementAllowlist)
	}

	// Even if a new temporary cycle is later added (new generation), an old generation timer
	// must still be ignored.
	target2 := "192.0.2.89/32"
	if rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary",
		`{"target":"`+target2+`","ttl_seconds":300,"reason":"cycle 1"}`); rec.Code != http.StatusCreated {
		t.Fatalf("cycle 1 add: status=%d", rec.Code)
	}
	server.temporaryAllowlistMu.Lock()
	gen1 := server.temporaryAllowlist[target2].Generation
	server.temporaryAllowlistMu.Unlock()
	if rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary/remove",
		`{"target":"`+target2+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("cycle 1 remove: status=%d", rec.Code)
	}
	if rec := temporaryAllowlistHTTP(t, server, "/api/v1/allowlist/temporary",
		`{"target":"`+target2+`","ttl_seconds":300,"reason":"cycle 2"}`); rec.Code != http.StatusCreated {
		t.Fatalf("cycle 2 add: status=%d", rec.Code)
	}
	if _, err := server.removeTemporaryAllowlistTarget(target2, true, gen1); err != nil {
		t.Fatalf("stale cycle-1 timer error: %v", err)
	}
	found2 := false
	for _, entry := range settings.Get().ManagementAllowlist {
		if entry == target2 {
			found2 = true
			break
		}
	}
	if !found2 {
		t.Fatalf("stale cycle-1 timer deleted cycle-2 entry %s", target2)
	}
}
