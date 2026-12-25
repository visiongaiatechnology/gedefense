// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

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
	digest := sha256.Sum256([]byte(content))
	f.records[filepath.Clean(path)] = BaselineRecord{SHA256: hex.EncodeToString(digest[:]), Size: int64(len(content))}
}

func testReadIdentity(path string, maxBytes int64) FileIdentity {
	identity := FileIdentity{}
	info, err := os.Lstat(path)
	if err != nil {
		identity.Error = err.Error()
		return identity
	}
	identity.Exists = true
	identity.Symlink = info.Mode()&os.ModeSymlink != 0
	if identity.Symlink {
		identity.Error = "symlink"
		return identity
	}
	if !info.Mode().IsRegular() {
		identity.Error = "non-regular"
		return identity
	}
	identity.Regular = true
	if info.Size() > maxBytes {
		identity.Size = info.Size()
		identity.Error = "too large"
		return identity
	}
	raw, err := os.Open(path)
	if err != nil {
		identity.Error = err.Error()
		return identity
	}
	defer raw.Close()
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(raw, maxBytes+1))
	if err != nil || n > maxBytes {
		identity.Error = "read failed"
		return identity
	}
	identity.Size = n
	identity.SHA256 = hex.EncodeToString(digest.Sum(nil))
	return identity
}

type fakeEventSink struct {
	mu     sync.Mutex
	events []state.Event
}

func (s *fakeEventSink) AddEvent(event state.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, event)
}

func (s *fakeEventSink) Events() []state.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]state.Event(nil), s.events...)
}

func hasEventOfKind(events []state.Event, kind string) bool {
	for _, event := range events {
		if event.Kind == kind {
			return true
		}
	}
	return false
}

func countEventsOfKind(events []state.Event, kind string) int {
	count := 0
	for _, event := range events {
		if event.Kind == kind {
			count++
		}
	}
	return count
}

func callIndex(calls []string, want string) int {
	for index, call := range calls {
		if call == want {
			return index
		}
	}
	return -1
}

// ------------------------------------------------------------ fake core

type globalCall struct {
	Mode  uint8
	Flags uint8
}

type fakeCore struct {
	mu sync.Mutex

	calls []string

	version    string
	versionErr error
	epoch      string
	epochErr   error
	status     coreipc.TitanExecCoreStatus
	statusErr  error
	failPrefix string
	failErr    error

	globalCalls []globalCall
	allow       map[string]coreipc.TitanExecAllowIdentity
	scopes      map[uint64][2]uint8
	batches     [][]string
	clears      int
	batchReject int
	nextID      uint32
}

func newFakeCore() *fakeCore {
	return &fakeCore{
		version: coreipc.TitanExecSupportedVersion,
		epoch:   "0123456789abcdef",
		status: coreipc.TitanExecCoreStatus{
			State: "applied", Path: PathBPFLSM, LSM: LSMActive,
			Offsets: OffsetsValid, Epoch: "0123456789abcdef",
		},
		allow:  map[string]coreipc.TitanExecAllowIdentity{},
		scopes: map[uint64][2]uint8{},
	}
}

func (c *fakeCore) record(call string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = append(c.calls, call)
	if c.failPrefix != "" && strings.HasPrefix(call, c.failPrefix) && c.failErr != nil {
		return c.failErr
	}
	return nil
}

func (c *fakeCore) setFailure(prefix string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failPrefix, c.failErr = prefix, err
}

func (c *fakeCore) setEpoch(epoch string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch = epoch
}

func (c *fakeCore) callSequence() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.calls...)
}

func (c *fakeCore) clearCalls() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls = nil
	c.globalCalls = nil
	c.batches = nil
}

func (c *fakeCore) counts() (int, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.allow), len(c.scopes), c.clears
}

func (c *fakeCore) TitanExecVersion() (string, error) {
	if err := c.record("version"); err != nil {
		return "", err
	}
	return c.version, c.versionErr
}

func (c *fakeCore) TitanExecEpoch() (string, error) {
	if err := c.record("epoch"); err != nil {
		return "", err
	}
	return c.epoch, c.epochErr
}

func (c *fakeCore) TitanExecStatus() (coreipc.TitanExecCoreStatus, error) {
	if err := c.record("status"); err != nil {
		return coreipc.TitanExecCoreStatus{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	status := c.status
	status.Epoch = c.epoch
	status.Entries = len(c.allow)
	status.Scopes = len(c.scopes)
	return status, c.statusErr
}

func (c *fakeCore) TitanExecSetGlobal(mode, flags uint8) error {
	call := fmt.Sprintf("global:%d:%d", mode, flags)
	if err := c.record(call); err != nil {
		return err
	}
	c.mu.Lock()
	c.globalCalls = append(c.globalCalls, globalCall{Mode: mode, Flags: flags})
	c.mu.Unlock()
	return nil
}

func (c *fakeCore) TitanExecAllowAdd(path string) (coreipc.TitanExecAllowIdentity, error) {
	if err := c.record("add:" + path); err != nil {
		return coreipc.TitanExecAllowIdentity{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextID++
	identity := coreipc.TitanExecAllowIdentity{State: "added", Dev: 1000 + c.nextID, Ino: 2000 + uint64(c.nextID)}
	c.allow[path] = identity
	return identity, nil
}

func (c *fakeCore) TitanExecAllowAddBatch(paths []string) (coreipc.TitanExecBatchResult, error) {
	call := "batch:" + strings.Join(paths, "|")
	if err := c.record(call); err != nil {
		return coreipc.TitanExecBatchResult{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.batches = append(c.batches, append([]string(nil), paths...))
	for _, path := range paths {
		c.nextID++
		c.allow[path] = coreipc.TitanExecAllowIdentity{State: "added", Dev: 1000 + c.nextID, Ino: 2000 + uint64(c.nextID)}
	}
	if c.batchReject > 0 {
		return coreipc.TitanExecBatchResult{Added: len(paths) - c.batchReject, Rejected: c.batchReject, Error: "symlink rejected"}, nil
	}
	return coreipc.TitanExecBatchResult{Added: len(paths)}, nil
}

func (c *fakeCore) TitanExecAllowDel(dev uint32, ino uint64) error {
	if err := c.record(fmt.Sprintf("del:%d:%d", dev, ino)); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for path, identity := range c.allow {
		if identity.Dev == dev && identity.Ino == ino {
			delete(c.allow, path)
		}
	}
	return nil
}

func (c *fakeCore) TitanExecClear() error {
	if err := c.record("clear"); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.clears++
	c.allow = map[string]coreipc.TitanExecAllowIdentity{}
	return nil
}

func (c *fakeCore) TitanExecScopeSet(cgroupID uint64, mode, flags uint8) error {
	if err := c.record(fmt.Sprintf("scope:%d:%d:%d", cgroupID, mode, flags)); err != nil {
		return err
	}
	c.mu.Lock()
	c.scopes[cgroupID] = [2]uint8{mode, flags}
	c.mu.Unlock()
	return nil
}

func (c *fakeCore) TitanExecScopeDel(cgroupID uint64) error {
	if err := c.record(fmt.Sprintf("scopedel:%d", cgroupID)); err != nil {
		return err
	}
	c.mu.Lock()
	delete(c.scopes, cgroupID)
	c.mu.Unlock()
	return nil
}

func _() {
	_ = testing.Verbose()
}
