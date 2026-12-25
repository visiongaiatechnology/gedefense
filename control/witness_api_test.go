package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/witness"
)

// POINT 4 / P4-T2: the operator API of the Out-of-Band Witness
// (docs/POINT4-WITNESS.md §7).
//
// Welle 3D-2 (S4c): the three Mode-B export/import unit tests moved to
// control/internal/witness/export_import_test.go together with the engine
// white-box tests. The five HTTP handler tests below stay root and exercise the
// real production wiring: *State with a real *EvidenceLedger, the real
// SettingsStore and a test transport on the witness engine.

type witnessAPIFixture struct {
	server    *APIServer
	engine    *witness.WitnessEngine
	state     *State
	store     *SettingsStore
	transport *fakeWitnessTransport
}

func newWitnessAPIFixture(t *testing.T, mutate func(*WitnessFabricSettings), transport *fakeWitnessTransport) *witnessAPIFixture {
	t.Helper()
	store, _, _ := witnessStoreFixture(t)
	cfg := defaultConfig()
	state := NewState("test", cfg)
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	witnessSettings := defaultWitnessFabricSettings()
	if mutate != nil {
		mutate(&witnessSettings)
	}
	current := store.Get()
	current.Witness = &witnessSettings
	if _, err := store.Update(current); err != nil {
		t.Fatalf("enable witness settings: %v", err)
	}
	dir := t.TempDir()
	engine, err := witness.NewWitnessEngine(witness.WitnessEngineConfig{
		NodeID: "test-node", Ledger: ledger, Settings: store, State: state,
		Storage: witnessTestStorageCipher(t), OutboxPath: filepath.Join(dir, "witness", "outbox.enc"),
		AckPath:   filepath.Join(dir, "witness", "ack.enc"),
		Transport: transport,
		Now:       func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("witness engine: %v", err)
	}
	server := NewAPIServer(cfg, state, nil, nil, nil, nil, nil, store, fabricTestToken)
	server.AttachWitness(engine)
	return &witnessAPIFixture{server: server, engine: engine, state: state, store: store, transport: transport}
}

func witnessAPIRequest(t *testing.T, server *APIServer, method, path string, body []byte, requestID string, authenticated bool) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(string(body)))
	req.Host = "127.0.0.1"
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+fabricTestToken)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if requestID != "" {
		req.Header.Set("X-VGT-Request-ID", requestID)
	}
	rec := httptest.NewRecorder()
	server.http.Handler.ServeHTTP(rec, req)
	return rec
}

func witnessEnabledHTTP(witness *WitnessFabricSettings) {
	witness.Enabled = true
	witness.Mode = witnessModeHTTP
	witness.Endpoint = "https://witness.example"
	witness.PinnedServerSPKI = repeatHex("ab", 32)
}

func TestWitnessAPIDefaultOffIsInert(t *testing.T) {
	transport := &fakeWitnessTransport{}
	fixture := newWitnessAPIFixture(t, nil, transport)
	before := len(fixture.state.Snapshot().Events)

	status := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/status", nil, "", true)
	if status.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", status.Code, status.Body.String())
	}
	var view WitnessStatus
	if err := json.Unmarshal(status.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.Enabled || view.Mode != witnessModeOff {
		t.Fatalf("the default-off status does not report inert: %+v", view)
	}
	if rec := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/checkpoint", []byte(`{}`), randomID(), true); rec.Code != http.StatusConflict {
		t.Fatalf("checkpoint on a disabled witness answered %d: %s", rec.Code, rec.Body.String())
	}
	if rec := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/push", []byte(`{"confirmation":"PUSH WITNESS"}`), randomID(), true); rec.Code != http.StatusConflict {
		t.Fatalf("push on a disabled witness answered %d: %s", rec.Code, rec.Body.String())
	}
	if rec := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/export", nil, "", true); rec.Code != http.StatusConflict {
		t.Fatalf("export on a disabled witness answered %d", rec.Code)
	}
	if challenges, pushes := transport.snapshot(); challenges != 0 || pushes != 0 {
		t.Fatalf("the disabled API contacted the witness: %d/%d", challenges, pushes)
	}
	if after := len(fixture.state.Snapshot().Events); after != before {
		t.Fatalf("the disabled API wrote events: %d -> %d", before, after)
	}
}

func TestWitnessAPICheckpointPushConfirmationReplayAndLimits(t *testing.T) {
	transport := &fakeWitnessTransport{}
	fixture := newWitnessAPIFixture(t, witnessEnabledHTTP, transport)

	if rec := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/status", nil, "", false); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status answered %d", rec.Code)
	}
	created := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/checkpoint", []byte(`{}`), "witness-checkpoint-0001", true)
	if created.Code != http.StatusOK {
		t.Fatalf("checkpoint status=%d body=%s", created.Code, created.Body.String())
	}
	// The creation route is replay-protected like every other operator mutation.
	replayed := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/checkpoint", []byte(`{}`), "witness-checkpoint-0001", true)
	if replayed.Code != http.StatusConflict {
		t.Fatalf("a replayed request id was accepted: %d", replayed.Code)
	}
	// The push phrase proves intent: a wrong one is refused before any request.
	wrong := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/push", []byte(`{"confirmation":"push witness"}`), "witness-push-wrong-0001", true)
	if wrong.Code != http.StatusForbidden {
		t.Fatalf("a wrong confirmation answered %d", wrong.Code)
	}
	if _, pushes := transport.snapshot(); pushes != 0 {
		t.Fatalf("a wrong confirmation still pushed: %d", pushes)
	}
	pushed := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/push", []byte(`{"confirmation":"PUSH WITNESS"}`), "witness-push-0001", true)
	if pushed.Code != http.StatusOK {
		t.Fatalf("push status=%d body=%s", pushed.Code, pushed.Body.String())
	}
	if _, pushes := transport.snapshot(); pushes != 1 {
		t.Fatalf("the push did not reach the witness transport: %d", pushes)
	}
	// A replayed push identifier is refused even though the operation would succeed.
	replayedPush := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/push", []byte(`{"confirmation":"PUSH WITNESS"}`), "witness-push-0001", true)
	if replayedPush.Code != http.StatusConflict {
		t.Fatalf("a replayed push was accepted: %d", replayedPush.Code)
	}
	// Status is bounded and carries no path, endpoint or key.
	status := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/status", nil, "", true)
	for _, secret := range []string{"/tmp/", "outbox.enc", "ack.enc", "witness.example", "PinnedServer", fabricTestToken} {
		if strings.Contains(status.Body.String(), secret) {
			t.Fatalf("the status leaked %q: %s", secret, status.Body.String())
		}
	}
}

func TestWitnessAPIPushRateLimitAndChallenge(t *testing.T) {
	transport := &fakeWitnessTransport{}
	fixture := newWitnessAPIFixture(t, witnessEnabledHTTP, transport)
	challenge := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/challenge", []byte(`{}`), "witness-challenge-0001", true)
	if challenge.Code != http.StatusOK || !strings.Contains(challenge.Body.String(), "challenge") {
		t.Fatalf("challenge status=%d body=%s", challenge.Code, challenge.Body.String())
	}
	limited := false
	for attempt := 0; attempt < 6; attempt++ {
		rec := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/push",
			[]byte(`{"confirmation":"PUSH WITNESS"}`), randomID(), true)
		if rec.Code == http.StatusTooManyRequests {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("the dedicated push budget never engaged")
	}
}

func TestWitnessAPIRespectsTheEvidenceGate(t *testing.T) {
	fixture := newWitnessAPIFixture(t, func(witness *WitnessFabricSettings) {
		witness.Enabled = true
		witness.Mode = witnessModeExport
	}, nil)
	fixture.state.mu.Lock()
	fixture.state.evidenceErr = errors.New("evidence chain verification failed")
	fixture.state.mu.Unlock()
	rec := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/checkpoint", []byte(`{}`), randomID(), true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("a gated witness mutation answered %d: %s", rec.Code, rec.Body.String())
	}
	if fixture.engine.StatusView().Checkpoint != nil {
		t.Fatal("a gated mutation still created a checkpoint")
	}
	// Read-only surfaces stay reachable while the gate is closed.
	if status := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/status", nil, "", true); status.Code != http.StatusOK {
		t.Fatalf("status was gated: %d", status.Code)
	}
}

func TestWitnessAPIImportAcceptsAndRejectsReceipts(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pinPath := witnessKeyFile(t, publicKey)
	fixture := newWitnessAPIFixture(t, func(witness *WitnessFabricSettings) {
		witness.Enabled = true
		witness.Mode = witnessModeExport
		witness.PinnedServerKeyFile = pinPath
	}, nil)
	fixture.state.EvidenceLedger().Append(EvidenceRecord{Severity: "info", Kind: "test.one", Source: "test", Message: "first"})
	export := witnessAPIRequest(t, fixture.server, http.MethodGet, "/api/v1/witness/export", nil, "", true)
	if export.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", export.Code, export.Body.String())
	}
	var document witnessExportDocument
	if err := json.Unmarshal(export.Body.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"receipt": witnessReceiptFor(t, privateKey, document.Checkpoint.CheckpointID, 3)})
	accepted := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/import", body, "witness-import-0001", true)
	if accepted.Code != http.StatusOK {
		t.Fatalf("import status=%d body=%s", accepted.Code, accepted.Body.String())
	}
	bad := witnessAPIRequest(t, fixture.server, http.MethodPost, "/api/v1/witness/import", []byte(`{"receipt":{"witness_id":"x"}}`), randomID(), true)
	if bad.Code == http.StatusOK {
		t.Fatalf("a malformed import was accepted: %s", bad.Body.String())
	}
	if !witnessStateHasEvent(fixture.state, "witness.import_rejected") {
		t.Fatal("the rejected import was not recorded")
	}
}
