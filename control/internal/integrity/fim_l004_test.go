// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Welle 7 / L-004 regression tests: stable FIM roots versus dynamic web/content
// paths, structured traversal errors, transient disappearance of non-root
// entries, and the automatic-preset filter applied before NewFIMEngine.

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func TestFIMRejectsDynamicWebRoots(t *testing.T) {
	t.Parallel()
	dynamic := []struct {
		root   string
		reason string
	}{
		{"/var/www", "web document root"},
		{"/var/www/html", "web document root"},
		{"/usr/share/nginx/html", "web document root"},
		{"/srv/www", "web document root"},
		{"/var/www/html/wp-content", "WordPress content root"},
		{"/var/www/html/wp-content/uploads", "uploads"},
		{"/var/www/html/wp-content/cache", "cache"},
		{"/var/www/html/wp-content/upgrade", "upgrade"},
		{"/var/cache", "var/cache"},
		{"/var/cache/nginx", "var/cache"},
		{"/var/tmp", "var/tmp"},
		{"/var/tmp/session-data", "var/tmp"},
		{"/run", "/run"},
		{"/run/vgt-gedefense", "/run"},
		{"/dev/shm", "/dev/shm"},
		{"/dev/shm/upload", "/dev/shm"},
		{"/var/lib/php/sessions", "sessions"},
		{"/srv/app/sessions", "sessions"},
		{"/var/log", "var/log"},
		{"/var/log/gedefense", "var/log"},
	}
	for _, tc := range dynamic {
		roots, err := normalizeFIMRoots([]string{tc.root})
		if err == nil {
			t.Errorf("dynamic root %q accepted: %v", tc.root, roots)
			continue
		}
		if len(roots) != 0 {
			t.Errorf("dynamic root %q returned partial roots: %v", tc.root, roots)
		}
		msg := err.Error()
		for _, want := range []string{tc.root, tc.reason, "dynamic", "stable", "outside the FIM baseline"} {
			if !strings.Contains(msg, want) {
				t.Errorf("dynamic root %q error missing %q: %v", tc.root, want, err)
			}
		}
	}
	// Cleanup happens before classification: trailing slash and dot segments
	// cannot be used to evade the dynamic-root refusal.
	for _, raw := range []string{"/var/www/", "/var/cache/./nginx", "/var/www/html/../html"} {
		if _, err := normalizeFIMRoots([]string{raw}); err == nil || !strings.Contains(err.Error(), "dynamic") {
			t.Errorf("unclean dynamic root %q was not refused as dynamic: %v", raw, err)
		}
	}
}

func TestFIMAcceptsStableRootsAndTempDir(t *testing.T) {
	t.Parallel()
	temp := t.TempDir()
	stable := []string{
		"/etc", "/usr/bin", "/usr/sbin", "/opt/vgt/gedefense/current",
		"/opt/vgt/gedefense/current/libexec", "/etc/nginx/nginx.conf",
		"/var/www/html/wp-includes", "/var/www/html/wp-content/plugins/example",
		"/srv/app/current/bin", temp, filepath.Join(temp, "stable-code"),
	}
	roots, err := normalizeFIMRoots(stable)
	if err != nil {
		t.Fatalf("stable roots refused: %v", err)
	}
	want := append([]string(nil), stable...)
	sort.Strings(want)
	if !equalStrings(roots, want) {
		t.Fatalf("stable roots normalized to %v, want %v", roots, want)
	}
	// Pin the /tmp requirement independently of the test process TMPDIR: a
	// t.TempDir()-style root below /tmp must be accepted and usable.
	tmpRoot, err := os.MkdirTemp("/tmp", "fim-l004-")
	if err != nil {
		t.Fatalf("create FIM root below /tmp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpRoot) })
	if strings.Contains(fimDynamicRootReason(tmpRoot), "dynamic") {
		t.Fatalf("temp root below /tmp was classified dynamic: %s", tmpRoot)
	}
	if err := os.WriteFile(filepath.Join(tmpRoot, "stable.conf"), []byte("stable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := newTestFIM(t, []string{tmpRoot})
	status, err := engine.CreateBaseline()
	if err != nil || status.BaselineCount != 1 {
		t.Fatalf("baseline below /tmp was not accepted: status=%+v err=%v", status, err)
	}
}

func TestFIMNewEngineRejectsDynamicRoot(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	storage, err := secguard.NewStorageCipher(keyPath, "fim-test")
	if err != nil {
		t.Fatal(err)
	}
	engine, err := NewFIMEngine([]string{"/var/www/html"}, filepath.Join(dir, "fim.enc"), storage)
	if err == nil || engine != nil {
		t.Fatalf("NewFIMEngine accepted a dynamic web document root: engine=%v err=%v", engine, err)
	}
	for _, want := range []string{"/var/www/html", "dynamic", "stable"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("constructor refusal missing %q: %v", want, err)
		}
	}
}

func TestFIMRootLstatErrorCarriesCauseAndQuarantines(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "root-that-does-not-exist")
	engine := newTestFIM(t, []string{missing})
	status, err := engine.CreateBaseline()
	if err == nil {
		t.Fatal("missing protected root was silently accepted")
	}
	for _, want := range []string{"protected root unavailable", missing} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("root Lstat error missing %q: %v", want, err)
		}
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("root Lstat error lost its cause: %v", err)
	}
	if status.Health != FIMHealthQuarantined {
		t.Errorf("missing root left health=%s, want %s", status.Health, FIMHealthQuarantined)
	}
}

func TestFIMLegacyBaselineWithDynamicRootQuarantines(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "stable.conf"), []byte("stable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	engine := newTestFIM(t, []string{root})
	if _, err := engine.CreateBaseline(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(engine.baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := engine.storage.Decrypt(engine.baselinePath, fimPurpose, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	var baseline FIMBaseline
	if err := json.Unmarshal(plain, &baseline); err != nil {
		t.Fatal(err)
	}
	// Simulate a pre-L-004 baseline that still carries an automatically added
	// /var/www root. After root clean-up the stored baseline must fail closed
	// (QUARANTINED), not be silently adopted or rewritten.
	baseline.Roots = append(baseline.Roots, "/var/www")
	sort.Strings(baseline.Roots)
	if plain, err = json.Marshal(baseline); err != nil {
		t.Fatal(err)
	}
	sealed, err := engine.storage.Encrypt(engine.baselinePath, fimPurpose, baseline.Generation, plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(engine.baselinePath, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := NewFIMEngine([]string{root}, engine.baselinePath, engine.storage)
	if err != nil {
		t.Fatalf("reload with a stable configured root must succeed and quarantine the legacy baseline: %v", err)
	}
	if status := reloaded.Status(); status.Health != FIMHealthQuarantined {
		t.Fatalf("legacy baseline with dynamic root left health=%s, want %s", status.Health, FIMHealthQuarantined)
	}
	if _, err := reloaded.Scan(); err == nil || !strings.Contains(err.Error(), "FIM baseline roots are invalid") {
		t.Fatalf("legacy baseline scan error=%v, want invalid-roots refusal", err)
	}
}

func TestFIMWalkErrorClassification(t *testing.T) {
	t.Parallel()
	const root = "/srv/stable"
	gone := &fs.PathError{Op: "lstat", Path: root + "/wp-content/uploads/gone.php", Err: fs.ErrNotExist}
	if err := fimWalkError(root, gone.Path, gone); err != nil {
		t.Fatalf("transient non-root ErrNotExist must be skipped: %v", err)
	}
	deniedPath := root + "/wp-content/cache"
	denied := &fs.PathError{Op: "open", Path: deniedPath, Err: fs.ErrPermission}
	err := fimWalkError(root, deniedPath, denied)
	if err == nil {
		t.Fatal("permission error on a non-root entry must fail closed")
	}
	for _, want := range []string{"protected root traversal failed", root, deniedPath, "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("traversal error missing %q: %v", want, err)
		}
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("permission traversal error lost its cause: %v", err)
	}
	var traversal *fimTraversalFailure
	if !errors.As(err, &traversal) || traversal.Root != root || traversal.Path != deniedPath {
		t.Errorf("traversal error is not structured: %#v", err)
	}
	rootGone := fimWalkError(root, root, &fs.PathError{Op: "lstat", Path: root, Err: fs.ErrNotExist})
	if rootGone == nil || !errors.Is(rootGone, fs.ErrNotExist) {
		t.Fatalf("root ErrNotExist during walk must not be skipped: %v", rootGone)
	}
}

// fimL004Entry is a synthetic DirEntry for deterministic walk-error tests: a
// real directory cannot reliably lose a file at the exact moment Info() runs.
type fimL004Entry struct {
	path string
	info os.FileInfo
	err  error
}

func (e fimL004Entry) Name() string { return filepath.Base(e.path) }
func (e fimL004Entry) IsDir() bool  { return e.info != nil && e.info.IsDir() }
func (e fimL004Entry) Type() os.FileMode {
	if e.info == nil {
		return 0
	}
	return e.info.Mode().Type()
}
func (e fimL004Entry) Info() (os.FileInfo, error) { return e.info, e.err }

func TestFIMCollectSkipsTransientNonRootEntries(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stable := filepath.Join(root, "stable.conf")
	if err := os.WriteFile(stable, []byte("stable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	stableInfo, err := os.Lstat(stable)
	if err != nil {
		t.Fatal(err)
	}
	engine := newTestFIM(t, []string{root})
	engine.walkDir = func(rootPath string, fn fs.WalkDirFunc) error {
		if err := fn(rootPath, fimL004Entry{path: rootPath, info: rootInfo}, nil); err != nil {
			return err
		}
		// Disappeared between ReadDir and Lstat: WalkDir reports it through walkErr.
		gone := filepath.Join(rootPath, "uploads", "gone.php")
		if err := fn(gone, nil, &fs.PathError{Op: "lstat", Path: gone, Err: fs.ErrNotExist}); err != nil {
			return err
		}
		// Disappeared between Lstat and DirEntry.Info.
		vanished := filepath.Join(rootPath, "cache", "vanished.tmp")
		entry := fimL004Entry{path: vanished, err: &fs.PathError{Op: "lstat", Path: vanished, Err: fs.ErrNotExist}}
		if err := fn(vanished, entry, nil); err != nil {
			return err
		}
		return fn(stable, fimL004Entry{path: stable, info: stableInfo}, nil)
	}
	files, err := engine.collect()
	if err != nil {
		t.Fatalf("transient non-root ErrNotExist must be skipped: %v", err)
	}
	if len(files) != 1 || files[0] != stable {
		t.Fatalf("collected=%v, want only %s", files, stable)
	}
}

func TestFIMCollectFailsClosedOnTraversalErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		drive    func(root string, rootInfo os.FileInfo, fn fs.WalkDirFunc) error
		wantPath func(root string) string
		cause    error
	}{
		{
			name: "permission on directory",
			drive: func(root string, rootInfo os.FileInfo, fn fs.WalkDirFunc) error {
				if err := fn(root, fimL004Entry{path: root, info: rootInfo}, nil); err != nil {
					return err
				}
				locked := filepath.Join(root, "locked")
				return fn(locked, nil, &fs.PathError{Op: "open", Path: locked, Err: fs.ErrPermission})
			},
			wantPath: func(root string) string { return filepath.Join(root, "locked") },
			cause:    fs.ErrPermission,
		},
		{
			name: "permission on entry info",
			drive: func(root string, rootInfo os.FileInfo, fn fs.WalkDirFunc) error {
				if err := fn(root, fimL004Entry{path: root, info: rootInfo}, nil); err != nil {
					return err
				}
				secret := filepath.Join(root, "secret.conf")
				entry := fimL004Entry{path: secret, err: &fs.PathError{Op: "lstat", Path: secret, Err: fs.ErrPermission}}
				return fn(secret, entry, nil)
			},
			wantPath: func(root string) string { return filepath.Join(root, "secret.conf") },
			cause:    fs.ErrPermission,
		},
		{
			name: "root disappears during walk",
			drive: func(root string, _ os.FileInfo, fn fs.WalkDirFunc) error {
				return fn(root, nil, &fs.PathError{Op: "lstat", Path: root, Err: fs.ErrNotExist})
			},
			wantPath: func(root string) string { return root },
			cause:    fs.ErrNotExist,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			rootInfo, err := os.Lstat(root)
			if err != nil {
				t.Fatal(err)
			}
			engine := newTestFIM(t, []string{root})
			engine.walkDir = func(rootPath string, fn fs.WalkDirFunc) error {
				return tc.drive(rootPath, rootInfo, fn)
			}
			_, err = engine.collect()
			if err == nil {
				t.Fatal("non-transient traversal error was silently ignored")
			}
			wanted := tc.wantPath(root)
			for _, want := range []string{"protected root traversal failed", root, wanted} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("traversal error missing %q: %v", want, err)
				}
			}
			if !errors.Is(err, tc.cause) {
				t.Errorf("traversal error lost cause %v: %v", tc.cause, err)
			}
		})
	}
}

func TestFIMCollectPermissionDeniedOnFilesystem(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions; the deterministic walk test covers this branch")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.MkdirAll(locked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(locked, "secret.conf"), []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	engine := newTestFIM(t, []string{root})
	status, err := engine.CreateBaseline()
	if err == nil {
		t.Fatal("permission-denied directory was silently skipped")
	}
	for _, want := range []string{"protected root traversal failed", root, locked, "permission denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("traversal error missing %q: %v", want, err)
		}
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Errorf("permission traversal error lost its cause: %v", err)
	}
	if status.Health != FIMHealthQuarantined {
		t.Errorf("permission fault left health=%s, want %s", status.Health, FIMHealthQuarantined)
	}
}

func TestFIMDynamicPresetFilterKeepsExplicitRoots(t *testing.T) {
	t.Parallel()
	const explicitDynamic = "/var/www/html"
	preset := []string{"/var/www", "/srv/www", "/usr/share/nginx/html", "/etc/systemd/system"}
	protected := append([]string{"/etc", "/usr/bin", explicitDynamic}, preset...)
	kept, keptAdded, skipped := filterFIMDynamicPresetRoots(protected, preset)
	wantKept := []string{"/etc", "/usr/bin", explicitDynamic, "/etc/systemd/system"}
	if !equalStrings(kept, wantKept) {
		t.Fatalf("kept=%v, want %v (explicit dynamic root must remain for the hard refusal)", kept, wantKept)
	}
	if len(keptAdded) != 1 || keptAdded[0] != "/etc/systemd/system" {
		t.Fatalf("keptAdded=%v, want only /etc/systemd/system", keptAdded)
	}
	wantSkipped := []string{"/var/www", "/srv/www", "/usr/share/nginx/html"}
	if !equalStrings(skipped, wantSkipped) {
		t.Fatalf("skipped=%v, want %v", skipped, wantSkipped)
	}
	if _, err := normalizeFIMRoots([]string{explicitDynamic}); err == nil {
		t.Fatal("explicit dynamic root must stay a hard refusal, not be filtered")
	}
	msg := FIMDynamicRootSkipMessage("/var/www")
	for _, want := range []string{
		"skipped dynamic web root", "/var/www",
		"stable system/binary roots are monitored instead",
		"configure explicit stable code roots if needed",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("skip message missing %q: %s", want, msg)
		}
	}
}

func TestFIMResolveProtectionRootsFiltersPresetNotExplicit(t *testing.T) {
	// The candidate preset is passed explicitly: the root-mutable
	// candidate-preset global is not visible to Layer 3.
	base := t.TempDir()
	uploads := filepath.Join(base, "uploads")
	stableCandidate := filepath.Join(base, "etc-extra")
	for _, dir := range []string{uploads, stableCandidate} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	candidates := []string{uploads, stableCandidate}

	// Auto-added: the dynamic preset candidate is skipped, the stable one kept.
	roots, added, skipped := ResolveFIMProtectionRoots([]string{"/etc", "/usr/bin"}, true, secguard.SecurityProtectionRootLimit, candidates)
	if !equalStrings(roots, []string{"/etc", "/usr/bin", stableCandidate}) {
		t.Fatalf("resolved roots=%v, want the configured roots plus %s", roots, stableCandidate)
	}
	if !equalStrings(added, []string{stableCandidate}) {
		t.Fatalf("added=%v, want only %s", added, stableCandidate)
	}
	if !equalStrings(skipped, []string{uploads}) {
		t.Fatalf("skipped=%v, want only %s", skipped, uploads)
	}

	// Explicitly configured: the same dynamic root is not the preset's to drop.
	// It stays in the engine root set and normalizeFIMRoots refuses it.
	explicitRoots, explicitAdded, explicitSkipped := ResolveFIMProtectionRoots([]string{uploads}, true, secguard.SecurityProtectionRootLimit, candidates)
	if len(explicitSkipped) != 0 {
		t.Fatalf("explicitly configured dynamic root was silently skipped: %v", explicitSkipped)
	}
	if !equalStrings(explicitAdded, []string{stableCandidate}) {
		t.Fatalf("explicit case added=%v, want only %s", explicitAdded, stableCandidate)
	}
	if _, err := normalizeFIMRoots(explicitRoots); err == nil || !strings.Contains(err.Error(), "dynamic") {
		t.Fatalf("explicit dynamic root did not fail closed through normalizeFIMRoots: roots=%v err=%v", explicitRoots, err)
	}
}
