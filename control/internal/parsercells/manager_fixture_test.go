// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): shared fixture for the moved ParserCells manager tests. The
// root *State is replaced by a StatePort fake (events, evidence, gate) and the
// fake VGT5 helper lives in fake_helper_test.go; the test bodies in
// manager_test.go keep their names and assertions.

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

type parserCellEventLog struct {
	mu          sync.Mutex
	evidence    []EvidenceRecord
	events      []Event
	order       []string
	gateErr     error
	evidenceErr error
	gateChecks  int
}

func (l *parserCellEventLog) record(record EvidenceRecord) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evidence = append(l.evidence, record)
	l.order = append(l.order, "evidence:"+record.Kind)
	return l.evidenceErr
}

func (l *parserCellEventLog) event(event Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
	l.order = append(l.order, "event:"+event.Kind)
}

// StatePort implementation: the manager's former *State write surface.
func (l *parserCellEventLog) RecordEvidence(record EvidenceRecord) error { return l.record(record) }
func (l *parserCellEventLog) AddEvent(event Event)                       { l.event(event) }

func (l *parserCellEventLog) EvidenceGateCondition() (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gateChecks++
	if l.gateErr != nil {
		return "evidence gate closed", l.gateErr
	}
	return "", nil
}

func (l *parserCellEventLog) setGateErr(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gateErr = err
}

func (l *parserCellEventLog) setEvidenceErr(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evidenceErr = err
}

func (l *parserCellEventLog) orderIndex(entry string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	for index, value := range l.order {
		if value == entry {
			return index
		}
	}
	return -1
}

func (l *parserCellEventLog) count() (evidence, events int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.evidence), len(l.events)
}

type parserCellFixture struct {
	manager  *ParserCellManager
	helper   *managerFakeHelper
	settings *SettingsStore
	log      *parserCellEventLog
	offset   time.Duration
}

func parserCellTestSettingsStore(t *testing.T, cfg Config, enabled bool) *SettingsStore {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "runtime.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Runtime.StorageKeyFile = ""
	store, err := settings.NewSettingsStore(filepath.Join(dir, "runtime.json"), keyPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !enabled {
		return store
	}
	current := store.Get()
	cells := defaultParserCellsFabricSettings()
	cells.Enabled = true
	current.ParserCells = &cells
	updated, err := store.Update(current)
	if err != nil {
		t.Fatalf("enable parser cells in the test store: %v", err)
	}
	_ = updated
	return store
}

func newParserCellFixture(t *testing.T, enabled bool) *parserCellFixture {
	return newParserCellFixtureWith(t, enabled, nil)
}

// newParserCellFixtureWith allows a test to adjust the bootstrap parser-cell
// configuration (imports directory, Wayland profile declarations) before the
// manager is constructed.
func newParserCellFixtureWith(t *testing.T, enabled bool, mutateConfig func(*ParserCellsConfig)) *parserCellFixture {
	t.Helper()
	cfg := defaultConfig()
	store := parserCellTestSettingsStore(t, cfg, enabled)
	helper := newManagerFakeHelper(t)
	if mutateConfig != nil {
		mutateConfig(&helper.cfg)
	}
	log := &parserCellEventLog{}
	// The StatePort is the only state wiring: evidence/events/gate all come from
	// the port and the manager's historical State-facing behavior is preserved.
	manager := NewParserCellManager(helper.cfg, Ports{State: log, Settings: store, Client: helper.client(t)})
	fixture := &parserCellFixture{manager: manager, helper: helper, settings: store, log: log}
	manager.now = func() time.Time { return time.Now().Add(fixture.offset) }
	helper.set(func(h *managerFakeHelper) {
		h.onCall = func(command string) { log.mu.Lock(); log.order = append(log.order, "helper:"+command); log.mu.Unlock() }
	})
	return fixture
}

func (f *parserCellFixture) advance(duration time.Duration) { f.offset += duration }

func (f *parserCellFixture) updateCells(t *testing.T, mutate func(*ParserCellsFabricSettings)) {
	t.Helper()
	current := f.settings.Get()
	cells := defaultParserCellsFabricSettings()
	if current.ParserCells != nil {
		cells = *current.ParserCells
	}
	mutate(&cells)
	current.ParserCells = &cells
	updated, err := f.settings.Update(current)
	if err != nil {
		t.Fatalf("update parser cell settings: %v", err)
	}
	f.manager.Configure(updated)
}

func (f *parserCellFixture) openCell(t *testing.T, ttlSeconds int) ParserCellRuntime {
	t.Helper()
	input, err := f.manager.StageInput([]byte("parser document"))
	if err != nil {
		t.Fatalf("stage input: %v", err)
	}
	runtime, err := f.manager.Create("pdf-viewer", input.Token, input.SHA256, input.Size, ttlSeconds)
	if err != nil {
		t.Fatalf("open parser cell: %v", err)
	}
	return runtime
}

func (f *parserCellFixture) openCellExpectError(t *testing.T) (ParserCellRuntime, error) {
	t.Helper()
	input, err := f.manager.StageInput([]byte("document"))
	if err != nil {
		return ParserCellRuntime{}, err
	}
	return f.manager.Create("pdf-viewer", input.Token, input.SHA256, input.Size, 30)
}

func (f *parserCellFixture) invalidateCapabilities() {
	f.manager.mu.Lock()
	f.manager.capsKnown = false
	f.manager.mu.Unlock()
}

// enableStyx makes the persisted StyX namespace executable for kernel-layer tests:
// L3 is only attached when the operator enabled StyX (fake-core tests then also
// need a core that answers STYX_VERSION).
func (f *parserCellFixture) enableStyx(t *testing.T) {
	t.Helper()
	current := f.settings.Get()
	styx := defaultStyxFabricSettings()
	styx.Enabled = true
	styx.Mode = StyxModeMonitor
	current.Styx = &styx
	updated, err := f.settings.Update(current)
	if err != nil {
		t.Fatalf("enable StyX for the kernel-layer test: %v", err)
	}
	f.manager.Configure(updated)
}
