// STATUS: DIAMANT VGT SUPREME
package main

// AP 1.2 (FIND-NEW-02) allow-processes sync tests: strict path validation,
// diff add/delete/identity-replace, bounded retries, settings-apply hook and
// path-free status.

import (
	"errors"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeAllowInfo struct {
	mode os.FileMode
	stat syscall.Stat_t
}

func (info fakeAllowInfo) Name() string       { return "fake" }
func (info fakeAllowInfo) Size() int64        { return 1 }
func (info fakeAllowInfo) Mode() os.FileMode  { return info.mode }
func (info fakeAllowInfo) ModTime() time.Time { return time.Time{} }
func (info fakeAllowInfo) IsDir() bool        { return info.mode.IsDir() }
func (info fakeAllowInfo) Sys() any {
	stat := info.stat
	return &stat
}

func allowRootFile(dev uint32, ino uint64) fakeAllowInfo {
	return fakeAllowInfo{mode: 0o755, stat: syscall.Stat_t{Uid: 0, Dev: uint64(dev), Ino: ino}}
}

// installFakeAllowFiles replaces Lstat for the duration of one test.
func installFakeAllowFiles(t *testing.T, files map[string]fakeAllowInfo) {
	t.Helper()
	previous := allowSyncLstat
	allowSyncLstat = func(path string) (os.FileInfo, error) {
		file, ok := files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		return file, nil
	}
	t.Cleanup(func() { allowSyncLstat = previous })
}

type fakeExecCore struct {
	mu      sync.Mutex
	adds    []string
	deletes [][2]uint64
	addErr  func(path string) error
	delErr  func(dev uint32, ino uint64) error
}

func (core *fakeExecCore) ExecInodeAllowAdd(path string, flags uint8) error {
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.addErr != nil {
		if err := core.addErr(path); err != nil {
			return err
		}
	}
	if flags != ExecInodeAllowRansomFull {
		return errors.New("sync must only request the ransom-full exemption")
	}
	core.adds = append(core.adds, path)
	return nil
}

func (core *fakeExecCore) ExecInodeAllowDelete(dev uint32, ino uint64) error {
	core.mu.Lock()
	defer core.mu.Unlock()
	if core.delErr != nil {
		if err := core.delErr(dev, ino); err != nil {
			return err
		}
	}
	core.deletes = append(core.deletes, [2]uint64{uint64(dev), ino})
	return nil
}

func (core *fakeExecCore) snapshot() ([]string, [][2]uint64) {
	core.mu.Lock()
	defer core.mu.Unlock()
	return append([]string(nil), core.adds...), append([][2]uint64(nil), core.deletes...)
}

func newAllowSyncEngine() *XDREngine { return &XDREngine{} }

func TestAllowSyncValidatesStrictly(t *testing.T) {
	files := map[string]fakeAllowInfo{
		"/usr/sbin/dovecot":           allowRootFile(7, 11),
		"/opt/panel/pyenv/bin/python": {mode: 0o750, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 12}},
		"/usr/bin/symlink":            {mode: os.ModeSymlink | 0o777, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 13}},
		"/usr/bin/dir":                {mode: os.ModeDir | 0o755, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 14}},
		"/usr/bin/groupwritable":      {mode: 0o775, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 15}},
		"/usr/bin/worldwritable":      {mode: 0o757, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 16}},
		"/usr/bin/nonexec":            {mode: 0o644, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 17}},
		"/usr/bin/nonroot":            {mode: 0o755, stat: syscall.Stat_t{Uid: 1000, Dev: 7, Ino: 18}},
		"/usr/bin/zero-ino":           {mode: 0o755, stat: syscall.Stat_t{Uid: 0, Dev: 7, Ino: 0}},
	}
	installFakeAllowFiles(t, files)
	core := &fakeExecCore{}
	engine := newAllowSyncEngine()
	paths := []string{
		"/usr/sbin/dovecot",
		"  /opt/panel/pyenv/bin/python  ",
		"relative/tool",
		"/usr/bin/../bin/tool",
		"/usr/bin/symlink",
		"/usr/bin/dir",
		"/usr/bin/groupwritable",
		"/usr/bin/worldwritable",
		"/usr/bin/nonexec",
		"/usr/bin/nonroot",
		"/usr/bin/zero-ino",
		"/usr/bin/missing",
		"",
	}
	status := engine.SyncAllowProcesses(paths, 7, core)
	adds, deletes := core.snapshot()
	if len(adds) != 2 || len(deletes) != 0 {
		t.Fatalf("core calls: adds=%v deletes=%v", adds, deletes)
	}
	for _, added := range adds {
		if added != "/usr/sbin/dovecot" && added != "/opt/panel/pyenv/bin/python" {
			t.Fatalf("expected trimmed canonical path, got %q", added)
		}
	}
	if status.Synced != 2 || status.Skipped != len(paths)-2 {
		t.Fatalf("status: %+v", status)
	}
	for _, reason := range []string{
		"not-absolute", "not-canonical", "symlink", "not-regular", "group-world-writable",
		"not-executable", "not-root-owned", "identity-invalid", "stat-failed", "empty",
	} {
		if status.Reasons[reason] == 0 {
			t.Fatalf("missing rejection reason %q in %+v", reason, status.Reasons)
		}
	}
	if status.LastError != "partial" {
		t.Fatalf("last error: %q", status.LastError)
	}
}

func TestAllowSyncDiffAddDeleteAndUnchanged(t *testing.T) {
	files := map[string]fakeAllowInfo{
		"/usr/sbin/dovecot": allowRootFile(7, 11),
		"/usr/bin/tool-a":   allowRootFile(7, 12),
		"/usr/bin/tool-b":   allowRootFile(7, 13),
		"/usr/bin/tool-c":   allowRootFile(7, 14),
	}
	installFakeAllowFiles(t, files)
	core := &fakeExecCore{}
	engine := newAllowSyncEngine()

	first := engine.SyncAllowProcesses([]string{"/usr/sbin/dovecot", "/usr/bin/tool-a"}, 1, core)
	if first.Synced != 2 || first.Failed != 0 || first.Skipped != 0 {
		t.Fatalf("first sync: %+v", first)
	}
	second := engine.SyncAllowProcesses([]string{"/usr/sbin/dovecot", "/usr/bin/tool-a"}, 2, core)
	if second.Unchanged != 2 || second.Synced != 0 {
		t.Fatalf("unchanged sync: %+v", second)
	}
	third := engine.SyncAllowProcesses([]string{"/usr/bin/tool-b", "/usr/bin/tool-c"}, 3, core)
	if third.Synced != 2 || third.Deleted != 2 {
		t.Fatalf("diff sync: %+v", third)
	}
	adds, deletes := core.snapshot()
	if len(adds) != 4 || len(deletes) != 2 {
		t.Fatalf("core calls: adds=%v deletes=%v", adds, deletes)
	}
}

func TestAllowSyncReplacesChangedIdentity(t *testing.T) {
	files := map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)}
	installFakeAllowFiles(t, files)
	core := &fakeExecCore{}
	engine := newAllowSyncEngine()
	if status := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 1, core); status.Synced != 1 {
		t.Fatalf("initial sync: %+v", status)
	}
	files["/usr/bin/tool"] = allowRootFile(7, 99)
	status := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 2, core)
	if status.Deleted != 1 || status.Synced != 1 {
		t.Fatalf("identity replace: %+v", status)
	}
	_, deletes := core.snapshot()
	if len(deletes) != 1 || deletes[0] != [2]uint64{7, 11} {
		t.Fatalf("old identity not deleted: %v", deletes)
	}
}

func TestAllowSyncBoundedRetry(t *testing.T) {
	installFakeAllowFiles(t, map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)})
	core := &fakeExecCore{addErr: func(string) error { return errors.New("core unavailable") }}
	engine := newAllowSyncEngine()
	for attempt := 1; attempt <= allowSyncMaxAttempts; attempt++ {
		status := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, uint64(attempt), core)
		if status.Failed != 1 || status.Synced != 0 {
			t.Fatalf("attempt %d: %+v", attempt, status)
		}
	}
	core.addErr = nil
	exhausted := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 4, core)
	if exhausted.Failed != 1 || exhausted.Reasons["retry-exhausted"] != 1 {
		t.Fatalf("retry exhaustion: %+v", exhausted)
	}
	// A fresh settings revision still respects the bounded attempt counter.
	if status := engine.AllowSyncSnapshot(); status.Failed != 1 {
		t.Fatalf("snapshot: %+v", status)
	}
}

func TestAllowSyncDeleteFailureRetained(t *testing.T) {
	files := map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)}
	installFakeAllowFiles(t, files)
	failingDelete := true
	core := &fakeExecCore{delErr: func(uint32, uint64) error {
		if failingDelete {
			return errors.New("core delete failed")
		}
		return nil
	}}
	engine := newAllowSyncEngine()
	if status := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 1, core); status.Synced != 1 {
		t.Fatalf("initial sync: %+v", status)
	}
	status := engine.SyncAllowProcesses(nil, 2, core)
	if status.Failed != 1 || status.Reasons["delete-failed"] != 1 {
		t.Fatalf("delete failure: %+v", status)
	}
	failingDelete = false
	status = engine.SyncAllowProcesses(nil, 3, core)
	if status.Deleted != 1 || status.Failed != 0 {
		t.Fatalf("delete retry: %+v", status)
	}
}

func TestAllowSyncNilCoreIsDeferred(t *testing.T) {
	installFakeAllowFiles(t, map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)})
	engine := newAllowSyncEngine()
	status := engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 1, nil)
	if status.Skipped != 1 || status.LastError != "core-unavailable" {
		t.Fatalf("deferred sync: %+v", status)
	}
}

func TestAllowSyncSettingsApplyHook(t *testing.T) {
	installFakeAllowFiles(t, map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)})
	core := &fakeExecCore{}
	engine := newAllowSyncEngine()
	allowSyncCoreForTest = core
	t.Cleanup(func() { allowSyncCoreForTest = nil })
	server := &APIServer{xdr: engine}
	settings := RuntimeSettings{Revision: 5}
	settings.XDRFabric.AllowProcesses = []string{"/usr/bin/tool"}
	status := server.syncAllowProcessesAfterApply(settings)
	if status.Synced != 1 || status.Revision != 5 {
		t.Fatalf("settings apply hook: %+v", status)
	}
	adds, _ := core.snapshot()
	if len(adds) != 1 {
		t.Fatalf("settings hook did not call the core: %v", adds)
	}
}

func TestAllowSyncConcurrentCallsAreSerialized(t *testing.T) {
	files := map[string]fakeAllowInfo{"/usr/bin/tool": allowRootFile(7, 11)}
	installFakeAllowFiles(t, files)
	core := &fakeExecCore{}
	engine := newAllowSyncEngine()
	var wait sync.WaitGroup
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			engine.SyncAllowProcesses([]string{"/usr/bin/tool"}, 1, core)
			_ = engine.AllowSyncSnapshot()
		}()
	}
	wait.Wait()
	adds, _ := core.snapshot()
	if len(adds) != 1 {
		t.Fatalf("concurrent syncs added the identity %d times: %v", len(adds), adds)
	}
}
