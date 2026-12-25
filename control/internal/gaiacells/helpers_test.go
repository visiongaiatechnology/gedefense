// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package gaiacells

// Local test harness for the moved Gaia Cells tests. Layer 3 must not import
// the root package, so the old root newTestTransactionEngine helper is rebuilt
// here from internal/secguard, internal/policy and internal/evidence. The port
// fakes pin the exact guard contract without a State, a runtime or a network.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func newTestTransactionEngine(
	t *testing.T,
	applier policy.TransactionApplier,
	evidenceSink func(evidence.Record) error,
) (*policy.TransactionEngine, string, *secguard.StorageCipher) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	storage, err := secguard.NewStorageCipher(keyPath, "transaction-test")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "transactions.enc")
	engine, err := policy.NewTransactionEngine(path, storage, evidenceSink, applier)
	if err != nil {
		t.Fatal(err)
	}
	return engine, path, storage
}

// Compile-time port contract for the local fakes.
var (
	_ state.CellsSource          = (*fakeCells)(nil)
	_ state.CellsStatusSource    = (*fakeCells)(nil)
	_ state.IncidentWindowSource = (*fakeIncidents)(nil)
	_ TransactionPort            = (*fakeTransactions)(nil)
	_ ParserCellsBurner          = (*fakeBurner)(nil)
	_ state.EventSink            = (*fakeEvents)(nil)
)

type fakeCells struct {
	mu          sync.Mutex
	status      GaiaCellsStatus
	list        []GaiaCell
	listErr     error
	statusCalls int
	listCalls   int
}

func (f *fakeCells) Status(refresh bool) GaiaCellsStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusCalls++
	_ = refresh
	status := f.status
	status.Cells = append([]GaiaCell(nil), status.Cells...)
	return status
}

func (f *fakeCells) List() ([]GaiaCell, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}
	return append([]GaiaCell(nil), f.list...), nil
}

type fakeIncidents struct {
	mu        sync.Mutex
	incidents []state.XDRIncident
	calls     int
}

func (f *fakeIncidents) Incidents() []state.XDRIncident {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return append([]state.XDRIncident(nil), f.incidents...)
}

type fakeTransactions struct {
	mu                sync.Mutex
	previewCalls      int
	applyCalls        int
	previewKind       string
	previewSummary    string
	previewReason     string
	previewPayload    json.RawMessage
	applyID           string
	applyConfirmation string
	previewResult     policy.TransactionView
	applyResult       policy.TransactionView
	previewErr        error
	applyErr          error
}

func (f *fakeTransactions) Preview(
	kind, summary, reason string,
	payload json.RawMessage,
) (policy.TransactionView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.previewCalls++
	f.previewKind, f.previewSummary, f.previewReason = kind, summary, reason
	f.previewPayload = append(json.RawMessage(nil), payload...)
	if f.previewErr != nil {
		return policy.TransactionView{}, f.previewErr
	}
	result := f.previewResult
	if result.ID == "" {
		result = policy.TransactionView{
			ID: "tx-cell-1", Type: kind, Summary: summary, Reason: reason,
			Status: "previewed", Plan: append(json.RawMessage(nil), payload...),
		}
	}
	return result, nil
}

func (f *fakeTransactions) Apply(id, confirmation string) (policy.TransactionView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	f.applyID, f.applyConfirmation = id, confirmation
	if f.applyErr != nil {
		return policy.TransactionView{}, f.applyErr
	}
	result := f.applyResult
	if result.ID == "" {
		result = policy.TransactionView{ID: id, Status: "applied"}
	}
	return result, nil
}

type fakeBurner struct {
	mu         sync.Mutex
	handled    bool
	err        error
	calls      int
	cgroupID   uint64
	score      int
	incidentID string
	reason     string
}

func (f *fakeBurner) BurnForIncident(
	cgroupID uint64,
	score int,
	incidentID, reason string,
) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.cgroupID, f.score, f.incidentID, f.reason = cgroupID, score, incidentID, reason
	return f.handled, f.err
}

type fakeEvents struct {
	mu     sync.Mutex
	events []state.Event
}

func (f *fakeEvents) AddEvent(event state.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func (f *fakeEvents) snapshot() []state.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]state.Event(nil), f.events...)
}

// testCell builds a contract-valid Gaia Cell for guard tests.
func testCell(cgroupID uint64) GaiaCell {
	return GaiaCell{
		Version: 1, UUID: "01234567-89ab-cdef-0123-456789abcdef",
		Label: "Browser", Profile: "browser", Class: "application",
		CgroupPath: "/sys/fs/cgroup/gaia-cells/browser", CgroupID: cgroupID,
		PolicyDigest: strings.Repeat("ab", 32), Generation: 7,
		State: "running", NetworkState: "normal",
		ObservedAt: time.Unix(1_700_000_000, 0).UTC(),
	}
}
