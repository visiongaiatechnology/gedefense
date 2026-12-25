// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): white-box test fakes for the moved witness suite. The real
// evidence ledger and State live in Layer 1/2 and are exercised by the root
// integration tests; these fakes implement exactly the narrowed ports
// (state.CheckpointSource, StatePort, settings store, secguard cipher) with the
// same externally visible semantics.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// TestMain installs the two deterministic settings validators the default
// runtime document needs (feed source URL, extra advisories). The root
// composition layer registers the real engine callbacks in settings_adapter.go;
// Layer-3 tests must not import the root, so they register minimal equivalents
// exactly like internal/settings' own test fixture.
func TestMain(m *testing.M) {
	settings.RegisterRuntimeHooks(settings.RuntimeHooks{
		ValidateFeedSourceURL: func(raw string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			if u.Scheme != "https" || u.Host == "" {
				return errors.New("unit hook: https feed URL required")
			}
			return nil
		},
		ValidateExtraAdvisories: func(raw json.RawMessage) error {
			var items []json.RawMessage
			return json.Unmarshal(raw, &items)
		},
	})
	os.Exit(m.Run())
}

// Compile-time port satisfaction of the internal fakes and the production client.
var (
	_ state.CheckpointSource = (*fakeCheckpointSource)(nil)
	_ StatePort              = (*fakeWitnessState)(nil)
	_ state.EventSink        = (*fakeWitnessState)(nil)
	_ state.IncidentSink     = (*fakeWitnessState)(nil)
	_ state.EvidenceRecorder = (*fakeWitnessState)(nil)
	_ Transport              = (*witnessHTTPClient)(nil)
)

// fakeCheckpointSource is the Ed25519-backed CheckpointSource the engine sees
// where the root passes *EvidenceLedger. Sequence, records and head stay
// coherent: an append advances the sequence and replaces the head hash; a
// rotation starts a fresh epoch with an empty chain, like evidence.Ledger.
type fakeCheckpointSource struct {
	mu         sync.Mutex
	publicKey  ed25519.PublicKey
	privateKey ed25519.PrivateKey
	epoch      uint64
	sequence   uint64
	headHash   string
}

func newFakeCheckpointSource(t *testing.T) *fakeCheckpointSource {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeCheckpointSource{publicKey: publicKey, privateKey: privateKey}
}

func (s *fakeCheckpointSource) Append(record evidence.Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sequence++
	digest := sha256.Sum256([]byte(fmt.Sprintf("%d|%d|%s|%s|%s", s.epoch, s.sequence, s.headHash, record.Kind, record.Message)))
	s.headHash = hex.EncodeToString(digest[:])
}

func (s *fakeCheckpointSource) Rotate(_ context.Context, _ string) (struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	s.sequence = 0
	s.headHash = ""
	return struct{}{}, nil
}

func (s *fakeCheckpointSource) Checkpoint() (evidence.CheckpointView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fingerprint := sha256.Sum256(s.publicKey)
	return evidence.CheckpointView{
		LedgerEpoch: s.epoch, Sequence: s.sequence, Records: s.sequence, HeadHash: s.headHash,
		PublicKeyFingerprint: hex.EncodeToString(fingerprint[:]),
	}, nil
}

func (s *fakeCheckpointSource) WitnessCheckpointSigner() func([]byte) ([]byte, error) {
	privateKey := s.privateKey
	return func(digest []byte) ([]byte, error) { return ed25519.Sign(privateKey, digest), nil }
}

func (s *fakeCheckpointSource) PublicKey() ed25519.PublicKey {
	return s.publicKey
}

// appendEvidenceRecords is the internal sibling of the root evidence fixture: it
// appends count coherent records to the fake CheckpointSource.
func appendEvidenceRecords(t *testing.T, ledger *fakeCheckpointSource, count int) {
	t.Helper()
	for i := 0; i < count; i++ {
		ledger.Append(evidence.Record{
			Time:     time.Date(2026, 10, 9, 12, 0, 0, i, time.UTC),
			Severity: "high", Kind: "test.verification", Source: "test",
			Message: "verification fixture record",
		})
	}
}

// fakeWitnessState implements the composite StatePort. Events, incidents and
// evidence records are kept in order; Snapshot mirrors the two State views the
// moved tests read. The optional onEvent hook lets the FIND-007 cooldown test
// model the ledger-backed event path (root State.AddEvent records evidence
// first, so every event advances the authenticated ledger head).
type fakeWitnessState struct {
	mu          sync.Mutex
	events      []state.Event
	incidents   []state.XDRIncident
	evidence    []evidence.Record
	evidenceErr error
	onEvent     func()
}

type fakeWitnessSnapshot struct {
	Events    []state.Event
	Incidents []state.XDRIncident
}

func (s *fakeWitnessState) Snapshot() fakeWitnessSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return fakeWitnessSnapshot{
		Events:    append([]state.Event(nil), s.events...),
		Incidents: append([]state.XDRIncident(nil), s.incidents...),
	}
}

func (s *fakeWitnessState) AddEvent(event state.Event) {
	s.mu.Lock()
	s.events = append(s.events, event)
	hook := s.onEvent
	s.mu.Unlock()
	if hook != nil {
		hook()
	}
}

func (s *fakeWitnessState) AddIncident(incident state.XDRIncident) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.incidents = append(s.incidents, incident)
}

func (s *fakeWitnessState) RecordEvidence(record evidence.Record) error {
	s.mu.Lock()
	err := s.evidenceErr
	if err == nil {
		s.evidence = append(s.evidence, record)
	}
	hook := s.onEvent
	s.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}

func (s *fakeWitnessState) evidenceRecords() []evidence.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]evidence.Record(nil), s.evidence...)
}

func witnessStateHasEvent(state *fakeWitnessState, kind string) bool {
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

// witnessStoreFixture mirrors the root settings fixture on the internal
// SettingsStore (L2b) plus config.DefaultConfig (L1).
func witnessStoreFixture(t *testing.T) (*SettingsStore, config.Config, string) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Runtime.StorageKeyFile = ""
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := settings.NewSettingsStore(filepath.Join(dir, "runtime.json"), keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return store, cfg, keyPath
}

// witnessTestStorageCipher builds the L1 StorageCipher used by the outbox and
// the ack baseline exactly as the root production wiring does.
func witnessTestStorageCipher(t *testing.T) *StorageCipher {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cipher, err := secguard.NewStorageCipher(keyPath, "test-node")
	if err != nil {
		t.Fatal(err)
	}
	return cipher
}

type witnessEngineFixture struct {
	engine   *WitnessEngine
	state    *fakeWitnessState
	ledger   *fakeCheckpointSource
	store    *SettingsStore
	settings WitnessFabricSettings
}

func newWitnessEngineFixture(t *testing.T, mutate func(*WitnessFabricSettings), transport Transport, lockdown WitnessLockdownTrigger) *witnessEngineFixture {
	t.Helper()
	store, _, _ := witnessStoreFixture(t)
	state := &fakeWitnessState{}
	ledger := newFakeCheckpointSource(t)
	witness := defaultWitnessFabricSettings()
	if mutate != nil {
		mutate(&witness)
	}
	current := store.Get()
	current.Witness = &witness
	if _, err := store.Update(current); err != nil {
		t.Fatalf("enable witness settings: %v", err)
	}
	dir := t.TempDir()
	engine, err := NewWitnessEngine(WitnessEngineConfig{
		NodeID: "test-node", Ledger: ledger, Settings: store, State: state,
		Storage: witnessTestStorageCipher(t), OutboxPath: filepath.Join(dir, "witness", "outbox.enc"),
		AckPath:   filepath.Join(dir, "witness", "ack.enc"),
		Transport: transport, Lockdown: lockdown,
		Now: func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("witness engine: %v", err)
	}
	return &witnessEngineFixture{engine: engine, state: state, ledger: ledger, store: store, settings: witness}
}

// ------------------------------------------------------------ TLS stub server

// witnessStubServer is the in-process TLS witness used by the client tests. It
// signs valid receipts with a fresh Ed25519 key and can script errors, redirects,
// slow answers and tampered receipts.
type witnessStubServer struct {
	t                *testing.T
	server           *httptest.Server
	privateKey       ed25519.PrivateKey
	publicKey        ed25519.PublicKey
	mu               sync.Mutex
	challengeCount   int
	checkpointCount  int
	sequence         uint64
	fixedNonce       string
	challengeStatus  int
	checkpointStatus int
	redirect         bool
	slow             time.Duration
	responseSize     int
	receiptMutate    func(*WitnessReceipt)
	receiptTamper    func(*WitnessReceipt)
}

func newWitnessStubServer(t *testing.T) *witnessStubServer {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	stub := &witnessStubServer{t: t, privateKey: privateKey, publicKey: publicKey}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/challenge", stub.handleChallenge)
	mux.HandleFunc("/v1/checkpoint", stub.handleCheckpoint)
	stub.server = httptest.NewTLSServer(mux)
	t.Cleanup(stub.server.Close)
	return stub
}

func (s *witnessStubServer) handleChallenge(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	s.challengeCount++
	status := s.challengeStatus
	if s.redirect {
		status = http.StatusFound
	}
	if s.slow > 0 {
		time.Sleep(s.slow)
	}
	if s.responseSize > 0 {
		_, _ = w.Write([]byte(strings.Repeat("a", s.responseSize)))
		s.mu.Unlock()
		return
	}
	if s.redirect {
		s.mu.Unlock()
		w.Header().Set("Location", "/v1/challenge-again")
		w.WriteHeader(http.StatusFound)
		return
	}
	if status != 0 {
		s.mu.Unlock()
		w.WriteHeader(status)
		return
	}
	nonce := s.fixedNonce
	if nonce == "" {
		nonce = fmt.Sprintf("%032x", s.challengeCount)
	}
	s.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]string{"challenge": nonce})
}

func (s *witnessStubServer) handleCheckpoint(w http.ResponseWriter, r *http.Request) {
	if s.redirect {
		w.Header().Set("Location", "/v1/checkpoint")
		w.WriteHeader(http.StatusFound)
		return
	}
	s.mu.Lock()
	s.checkpointCount++
	status := s.checkpointStatus
	s.mu.Unlock()
	if status != 0 {
		w.WriteHeader(status)
		return
	}
	var checkpoint WitnessCheckpoint
	if err := json.NewDecoder(r.Body).Decode(&checkpoint); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.sequence++
	receipt := WitnessReceipt{
		WitnessID: "witness-1", WitnessSeq: s.sequence, CheckpointID: checkpoint.CheckpointID,
		AcceptedAt: "2026-11-15T12:00:00Z",
	}
	mutate := s.receiptMutate
	tamper := s.receiptTamper
	s.mu.Unlock()
	if mutate != nil {
		mutate(&receipt)
	}
	payload, err := witnessReceiptCanonicalPayload(receipt)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	receipt.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.privateKey, witnessReceiptDigest(payload)))
	if tamper != nil {
		tamper(&receipt)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"receipt": receipt})
}

func (s *witnessStubServer) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.challengeCount, s.checkpointCount
}

// testCertificateSPKI returns the SHA-256 SPKI pin of the stub TLS certificate.
func (s *witnessStubServer) testCertificateSPKI() string {
	sum := sha256.Sum256(s.server.Certificate().RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}
