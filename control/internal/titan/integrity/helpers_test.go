// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const titanTestVersion = "5.0.0-beta.1-titan-test"

type fakeFIM struct {
	mu         sync.Mutex
	records    map[string]BaselineRecord
	generation uint64
	unhealthy  bool
}

func newFakeFIM() *fakeFIM {
	return &fakeFIM{records: make(map[string]BaselineRecord), generation: 7}
}

func (f *fakeFIM) TitanBaselineRecord(path string) (BaselineRecord, uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unhealthy {
		return BaselineRecord{}, f.generation, false
	}
	record, exists := f.records[filepath.Clean(path)]
	return record, f.generation, exists
}

func (f *fakeFIM) set(path, content string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[filepath.Clean(path)] = BaselineRecord{SHA256: titanSHA256(content), Size: int64(len(content))}
}

type fakePackages struct {
	mu     sync.Mutex
	owners map[string]PackageOwner
	err    error
}

func newFakePackages() *fakePackages {
	return &fakePackages{owners: make(map[string]PackageOwner)}
}

func (f *fakePackages) Owner(_ context.Context, path string) (PackageOwner, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return PackageOwner{}, false, f.err
	}
	owner, exists := f.owners[filepath.Clean(path)]
	return owner, exists, nil
}

func (f *fakePackages) own(path, manager, pkg string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.owners[filepath.Clean(path)] = PackageOwner{Manager: manager, Package: pkg}
}

type fakeContext struct {
	mu    sync.Mutex
	count int
	err   error
}

func (f *fakeContext) RecentIncidents(context.Context, time.Time) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.count, f.err
}

type fakeContainment struct {
	mu            sync.Mutex
	fail          error
	calls         int
	lastPath      string
	lastReason    string
	items         []QuarantineItem
	transactionID string
}

func newFakeContainment() *fakeContainment {
	return &fakeContainment{transactionID: "TX-titan-test-01"}
}

func (f *fakeContainment) RequestContain(_ context.Context, path, reason string) (ContainmentResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.lastPath = path
	f.lastReason = reason
	if f.fail != nil {
		return ContainmentResult{}, f.fail
	}
	return ContainmentResult{TransactionID: f.transactionID, ObjectID: "QV-test", SHA256: titanSHA256("contained")}, nil
}

func (f *fakeContainment) Items() []QuarantineItem {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]QuarantineItem(nil), f.items...)
}

func (f *fakeContainment) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type fakeEvidence struct {
	mu      sync.Mutex
	records []evidence.Record
}

func (f *fakeEvidence) Record(record evidence.Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records = append(f.records, record)
	return nil
}

func (f *fakeEvidence) snapshot() []evidence.Record {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]evidence.Record(nil), f.records...)
}

func (f *fakeEvidence) hasKind(kind string) bool {
	for _, record := range f.snapshot() {
		if record.Kind == kind {
			return true
		}
	}
	return false
}

type testRig struct {
	t           *testing.T
	engine      *Engine
	cfg         config.TitanConfig
	root        string
	stateDir    string
	fim         *fakeFIM
	packages    *fakePackages
	xdrContext  *fakeContext
	containment *fakeContainment
	evidence    *fakeEvidence
	eventsMu    sync.Mutex
	events      []state.Event
	now         time.Time
}

func newTestRig(t *testing.T, mutate func(*testRig)) *testRig {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "roots")
	if strings.HasPrefix(base, "/dev/") {
		var mkErr error
		root, mkErr = os.MkdirTemp("/tmp", "titan-root-")
		if mkErr != nil {
			t.Fatal(mkErr)
		}
		t.Cleanup(func() { _ = os.RemoveAll(root) })
	}
	stateDir := filepath.Join(base, "state")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultTitanConfig()
	cfg.Enabled = true
	cfg.Mode = string(config.TitanModeObserve)
	cfg.Roots = []string{root}
	cfg.MaxFileBytes = 1 << 20
	cfg.MaxEvents = 50
	cfg.JournalMaxBytes = config.TitanMinJournalBytes
	cfg.PolicyFile = filepath.Join(stateDir, "titan-policy.json")
	cfg.JournalFile = filepath.Join(stateDir, "titan-journal.json")
	rig := &testRig{
		t: t, cfg: cfg, root: root, stateDir: stateDir,
		fim: newFakeFIM(), packages: newFakePackages(), xdrContext: &fakeContext{},
		containment: newFakeContainment(), evidence: &fakeEvidence{},
		now: time.Date(2026, 10, 22, 20, 0, 0, 0, time.UTC),
	}
	if mutate != nil {
		mutate(rig)
	}
	var containment Containment
	if rig.containment != nil {
		containment = rig.containment
	}
	deps := Deps{
		Version: titanTestVersion, DataRoot: stateDir,
		FIM: rig.fim, Packages: rig.packages, Context: rig.xdrContext, Containment: containment,
		Evidence: rig.evidence.Record,
		Events: func(event state.Event) {
			rig.eventsMu.Lock()
			defer rig.eventsMu.Unlock()
			rig.events = append(rig.events, event)
		},
		Now: func() time.Time { return rig.now },
	}
	engine, err := NewEngine(rig.cfg, deps)
	if err != nil {
		t.Fatalf("NewEngine() error: %v", err)
	}
	rig.engine = engine
	return rig
}

func (r *testRig) path(relative string) string {
	return filepath.Join(r.root, relative)
}

func (r *testRig) write(relative, content string) string {
	r.t.Helper()
	path := r.path(relative)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
	return path
}

func (r *testRig) observe(path string, change ChangeType) Event {
	r.t.Helper()
	return r.engine.observe(Observation{Path: path, ChangeType: change, ObservedUTC: r.now, Sensor: "test-observer", Live: true})
}

func (r *testRig) lastEvent() Event {
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	if len(r.engine.events) == 0 {
		r.t.Fatal("no Titan event recorded")
	}
	return cloneEvent(r.engine.events[len(r.engine.events)-1])
}

func (r *testRig) eventByID(id string) (Event, bool) {
	r.engine.mu.RLock()
	defer r.engine.mu.RUnlock()
	for index := len(r.engine.events) - 1; index >= 0; index-- {
		if r.engine.events[index].ID == id {
			return cloneEvent(r.engine.events[index]), true
		}
	}
	return Event{}, false
}

func (r *testRig) emittedEvents() []state.Event {
	r.eventsMu.Lock()
	defer r.eventsMu.Unlock()
	return append([]state.Event(nil), r.events...)
}

func titanSHA256(content string) string {
	digest := sha256.Sum256([]byte(content))
	return hex.EncodeToString(digest[:])
}
