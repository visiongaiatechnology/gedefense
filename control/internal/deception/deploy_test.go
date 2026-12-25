// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func requireValidationError(t *testing.T, err error) *ValidationException {
	t.Helper()
	if err == nil {
		t.Fatal("expected a validation error, got nil")
	}
	var validation *ValidationException
	if !errors.As(err, &validation) {
		t.Fatalf("error is not *ValidationException: %T (%v)", err, err)
	}
	return validation
}

func requireSecurityError(t *testing.T, err error) *SecurityException {
	t.Helper()
	if err == nil {
		t.Fatal("expected a security error, got nil")
	}
	var security *SecurityException
	if !errors.As(err, &security) {
		t.Fatalf("error is not *SecurityException: %T (%v)", err, err)
	}
	return security
}

func TestDeployCanaryFileTypesIdempotencyAndModes(t *testing.T) {
	tempDir := t.TempDir()
	cases := []struct {
		name       string
		canaryType settings.CanaryType
		relPath    string
		markers    []string
	}{
		{"cloud", settings.CanaryCloudCred, "aws/credentials", []string{"[default]", "aws_access_key_id = AKIA", "VGT Nemesis Deception Grid"}},
		{"shadow", settings.CanaryShadow, "etc/shadow.bak", []string{"root:$6$vgt$", "backup-admin:$6$vgt$", "daemon:*:19700"}},
		{"ssh", settings.CanarySSHKey, "home/user/.ssh/id_ed25519_decoy", []string{"-----BEGIN OPENSSH " + "PRIVATE KEY-----", "-----END OPENSSH " + "PRIVATE KEY-----"}},
		{"dotenv", settings.CanaryDotEnv, "srv/app.env", []string{"# Production Environment Secrets", "DATABASE_URL=", "STRIPE_API_KEY=\"sk_decoy_", "REDIS_PASSWORD="}},
	}
	for _, tc := range cases {
		target := filepath.Join(tempDir, tc.relPath)
		if err := DeployCanaryFile(target, tc.canaryType); err != nil {
			t.Fatalf("%s: deploy: %v", tc.name, err)
		}
		content, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("%s: read: %v", tc.name, err)
		}
		for _, marker := range tc.markers {
			if !strings.Contains(string(content), marker) {
				t.Fatalf("%s: content missing %q: %q", tc.name, marker, content)
			}
		}
		info, err := os.Stat(target)
		if err != nil {
			t.Fatalf("%s: stat: %v", tc.name, err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("%s: mode=%#o, want 0600", tc.name, perm)
		}
		if _, statErr := os.Stat(target + ".tmp"); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s: staging file left behind: %v", tc.name, statErr)
		}

		// A present decoy is left exactly as it is: deployment is idempotent and
		// never overwrites an existing regular file.
		if err := os.WriteFile(target, []byte("operator-preserved"), 0o600); err != nil {
			t.Fatalf("%s: overwrite for idempotency check: %v", tc.name, err)
		}
		if err := DeployCanaryFile(target, tc.canaryType); err != nil {
			t.Fatalf("%s: second deploy: %v", tc.name, err)
		}
		after, err := os.ReadFile(target)
		if err != nil {
			t.Fatalf("%s: read after redeploy: %v", tc.name, err)
		}
		if string(after) != "operator-preserved" {
			t.Fatalf("%s: existing decoy was overwritten: %q", tc.name, after)
		}
	}
}

func TestDeployCanaryFileRejectsInvalidPaths(t *testing.T) {
	for _, invalid := range []string{"", "   ", ".", "/", "//", "/.", "\\"} {
		err := DeployCanaryFile(invalid, settings.CanaryCloudCred)
		validation := requireValidationError(t, err)
		if validation.Message != "invalid empty or root canary deployment path" {
			t.Fatalf("invalid path %q error text=%q", invalid, validation.Message)
		}
	}
}

func TestDeployCanaryFileRefusesSymlinksAndNonRegularTargets(t *testing.T) {
	dir := t.TempDir()

	realTarget := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(realTarget, []byte("real"), 0o600); err != nil {
		t.Fatal(err)
	}
	linkTarget := filepath.Join(dir, "link.env")
	if err := os.Symlink(realTarget, linkTarget); err != nil {
		t.Fatal(err)
	}
	sec := requireSecurityError(t, DeployCanaryFile(linkTarget, settings.CanaryDotEnv))
	if sec.Message != "canary deployment path is a symbolic link" {
		t.Fatalf("symlink target error text=%q", sec.Message)
	}
	if content, _ := os.ReadFile(realTarget); string(content) != "real" {
		t.Fatalf("symlink target was written: %q", content)
	}

	dirTarget := filepath.Join(dir, "subdir")
	if err := os.Mkdir(dirTarget, 0o700); err != nil {
		t.Fatal(err)
	}
	sec = requireSecurityError(t, DeployCanaryFile(dirTarget, settings.CanaryDotEnv))
	if sec.Message != "canary deployment path is not a regular file" {
		t.Fatalf("non-regular target error text=%q", sec.Message)
	}

	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "linked")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	sec = requireSecurityError(t, DeployCanaryFile(filepath.Join(linkDir, "decoy.env"), settings.CanaryDotEnv))
	if sec.Message != "failed to prepare canary directory" {
		t.Fatalf("symlinked ancestor error text=%q", sec.Message)
	}
	if _, err := os.Stat(filepath.Join(realDir, "decoy.env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("decoy landed through a symlinked ancestor: %v", err)
	}
}

func TestDeployCanaryFileStaleStagingRecovery(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "stale.env")
	if err := os.WriteFile(target+".tmp", []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeployCanaryFile(target, settings.CanaryDotEnv); err != nil {
		t.Fatalf("stale staging recovery failed: %v", err)
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read deployed decoy: %v", err)
	}
	if !strings.Contains(string(content), "# Production Environment Secrets") {
		t.Fatalf("unexpected decoy content: %q", content)
	}
	if _, err := os.Stat(target + ".tmp"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staging file still present: %v", err)
	}

	// A stale staging path that is not a regular file is refused, not removed.
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(other, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	symTarget := filepath.Join(dir, "symstale.env")
	if err := os.Symlink(other, symTarget+".tmp"); err != nil {
		t.Fatal(err)
	}
	sec := requireSecurityError(t, DeployCanaryFile(symTarget, settings.CanaryDotEnv))
	if sec.Message != "canary staging file is not a regular file" {
		t.Fatalf("symlink staging error text=%q", sec.Message)
	}
	if _, err := os.Lstat(symTarget); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("decoy was created despite symlink staging: %v", err)
	}
	if content, _ := os.ReadFile(other); string(content) != "other" {
		t.Fatalf("symlink staging target was modified: %q", content)
	}
}

func TestJailedPath(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	valid := []struct{ root, name, want string }{
		{"/home/user", ".ssh/id_rsa_backup", "/home/user/.ssh/id_rsa_backup"},
		{"/home/user/", "file.txt", "/home/user/file.txt"},
		{"/home/user", "./a/b", "/home/user/a/b"},
	}
	for _, tc := range valid {
		got, err := engine.JailedPath(tc.root, tc.name)
		if err != nil {
			t.Fatalf("JailedPath(%q,%q) unexpected error: %v", tc.root, tc.name, err)
		}
		if got != tc.want {
			t.Fatalf("JailedPath(%q,%q)=%q, want %q", tc.root, tc.name, got, tc.want)
		}
	}
	for _, traversal := range []string{"../../../etc/shadow", "sub/../../etc/shadow"} {
		sec := requireSecurityError(t, func() error {
			_, err := engine.JailedPath("/home/user", traversal)
			return err
		}())
		if sec.Message != "path traversal detected in decoy path" {
			t.Fatalf("traversal %q error text=%q", traversal, sec.Message)
		}
	}
	sec := requireSecurityError(t, func() error {
		_, err := engine.JailedPath("/", "etc/passwd")
		return err
	}())
	if sec.Message != "decoy escaped designated root jail" {
		t.Fatalf("escape error text=%q", sec.Message)
	}
}

func TestApplyPolicyPrivilegedTransportReconcileReEnrollRemove(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	transport := &fakeCanaryTransport{}
	engine.SetCanaryDeployer(transport)
	engine.SetCanaryRemover(transport)

	cloud := CanaryRootPath + "/.aws_credentials"
	dotenv := CanaryRootPath + "/app/.env"
	fabric := settings.DeceptionFabricSettings{
		Enabled:             true,
		ContainmentLevel:    settings.DeceptionContainmentContain,
		CorrelateRemoteIP:   false,
		UnauthorizedScore:   210,
		SystemAccessorScore: 150,
		Canaries: []settings.CanarySettings{
			{Path: cloud, Type: string(settings.CanaryCloudCred), Enabled: true, OwnerUID: 0, FileMode: 0o600},
			{Path: dotenv, Type: string(settings.CanaryDotEnv), Enabled: true, OwnerUID: 1000, FileMode: 0o640},
		},
	}
	registered, removed, err := engine.ApplyPolicy(fabric)
	if err != nil || registered != 2 || removed != 0 {
		t.Fatalf("first apply=(%d,%d,%v), want (2,0,nil)", registered, removed, err)
	}
	if transport.deployCalls != 2 || len(transport.deployed) != 2 {
		t.Fatalf("deploy calls=%d deployed=%v", transport.deployCalls, transport.deployed)
	}
	byPath := map[string]settings.CanarySettings{cloud: fabric.Canaries[0], dotenv: fabric.Canaries[1]}
	for i, path := range transport.deployed {
		canary, ok := byPath[path]
		if !ok {
			t.Fatalf("unexpected deployed path %q", path)
		}
		wantContent := engine.CanaryContent(path, settings.CanaryType(canary.Type))
		if string(transport.contents[i]) != string(wantContent) {
			t.Fatalf("deployed content for %s differs from deterministic CanaryContent", path)
		}
		if transport.modes[i] != canary.FileMode || transport.owners[i] != canary.OwnerUID {
			t.Fatalf("deployed mode/owner for %s = %#o/%d, want %#o/%d", path, transport.modes[i], transport.owners[i], canary.FileMode, canary.OwnerUID)
		}
	}
	snap := engine.policySnapshot()
	if snap != (deceptionPolicy{enabled: true, containment: settings.DeceptionContainmentContain, correlateRemoteIP: false, unauthorizedScore: 210, systemAccessorScore: 150}) {
		t.Fatalf("policy snapshot=%+v", snap)
	}
	if list := engine.ListCanaries(); len(list) != 2 {
		t.Fatalf("ListCanaries=%d, want 2", len(list))
	}

	// An unchanged revision re-enrolls nothing and deploys nothing.
	registered, removed, err = engine.ApplyPolicy(fabric)
	if err != nil || registered != 0 || removed != 0 || transport.deployCalls != 2 || transport.removeCalls != 0 {
		t.Fatalf("idempotent apply=(%d,%d,%v) deployCalls=%d removeCalls=%d", registered, removed, err, transport.deployCalls, transport.removeCalls)
	}

	// Changing type/owner/mode re-enrolls exactly that canary.
	fabric.Canaries[1].Type = string(settings.CanaryCloudCred)
	fabric.Canaries[1].OwnerUID = 0
	fabric.Canaries[1].FileMode = 0o600
	registered, removed, err = engine.ApplyPolicy(fabric)
	if err != nil || registered != 1 || removed != 0 || transport.deployCalls != 3 || transport.removeCalls != 0 {
		t.Fatalf("re-enroll apply=(%d,%d,%v) deployCalls=%d removeCalls=%d", registered, removed, err, transport.deployCalls, transport.removeCalls)
	}
	if got := engine.canaries[dotenv].Type; got != settings.CanaryCloudCred {
		t.Fatalf("re-enrolled token type=%q", got)
	}
	if !engine.IsCanaryPath(cloud) || !engine.IsCanaryPath(dotenv) {
		t.Fatal("re-enroll lost a canary")
	}

	// Removing a definition routes through the privileged remover.
	fabric.Canaries = fabric.Canaries[1:]
	registered, removed, err = engine.ApplyPolicy(fabric)
	if err != nil || registered != 0 || removed != 1 || transport.removeCalls != 1 {
		t.Fatalf("remove apply=(%d,%d,%v) removeCalls=%d", registered, removed, err, transport.removeCalls)
	}
	if len(transport.removed) != 1 || transport.removed[0] != cloud {
		t.Fatalf("removed via transport=%v, want [%s]", transport.removed, cloud)
	}
	if engine.IsCanaryPath(cloud) || !engine.IsCanaryPath(dotenv) {
		t.Fatal("removal did not update the registry")
	}

	// Disabling the last definition removes it as well.
	fabric.Canaries[0].Enabled = false
	registered, removed, err = engine.ApplyPolicy(fabric)
	if err != nil || registered != 0 || removed != 1 || transport.removeCalls != 2 {
		t.Fatalf("disable apply=(%d,%d,%v) removeCalls=%d", registered, removed, err, transport.removeCalls)
	}
	if list := engine.ListCanaries(); len(list) != 0 {
		t.Fatalf("ListCanaries after disable=%d, want 0", len(list))
	}
}

func TestApplyPolicyModeValidationKeepsTokenResidue(t *testing.T) {
	for _, mode := range []uint32{0o644, 0o400, 0o777, 0o000} {
		engine := newTestEngine(t, nil, nil, nil)
		transport := &fakeCanaryTransport{}
		engine.SetCanaryDeployer(transport)
		path := CanaryRootPath + "/public.env"
		fabric := settings.DeceptionFabricSettings{
			Enabled: true, ContainmentLevel: settings.DeceptionContainmentObserve,
			CorrelateRemoteIP: true, UnauthorizedScore: 200, SystemAccessorScore: 160,
			Canaries: []settings.CanarySettings{
				{Path: path, Type: string(settings.CanaryDotEnv), Enabled: true, OwnerUID: 0, FileMode: mode},
			},
		}
		registered, removed, err := engine.ApplyPolicy(fabric)
		if registered != 0 || removed != 0 {
			t.Fatalf("mode %#o: apply=(%d,%d), want (0,0)", mode, registered, removed)
		}
		validation := requireValidationError(t, err)
		want := fmt.Sprintf("canary %s file mode must be 0600 or 0640 for the privileged transport", path)
		if validation.Message != want {
			t.Fatalf("mode %#o error text=%q, want %q", mode, validation.Message, want)
		}
		if transport.deployCalls != 0 {
			t.Fatalf("mode %#o: deployer called %d times", mode, transport.deployCalls)
		}
		// Pinned historical order: RegisterCanary runs before the mode check, so
		// the token stays in the grid after the validation failure (not "fixed").
		if !engine.IsCanaryPath(path) {
			t.Fatalf("mode %#o: token residue no longer present", mode)
		}
		// The failed apply must not publish the new policy.
		if snap := engine.policySnapshot(); snap.containment != settings.DeceptionContainmentContainAndBlock {
			t.Fatalf("mode %#o: failed apply published policy: %+v", mode, snap)
		}
	}
}

func TestApplyPolicyOutsideRootSkipsDefinition(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	good := CanaryRootPath + "/good.env"
	bad := "/etc/shadow.bak"
	transport := &fakeCanaryTransport{deployErrFor: map[string]error{
		bad: fmt.Errorf("%w: %s", ErrCanaryOutsideRoot, bad),
	}}
	engine.SetCanaryDeployer(transport)
	fabric := settings.DeceptionFabricSettings{
		Enabled: true, ContainmentLevel: settings.DeceptionContainmentContainAndBlock,
		CorrelateRemoteIP: true, UnauthorizedScore: 200, SystemAccessorScore: 160,
		Canaries: []settings.CanarySettings{
			{Path: bad, Type: string(settings.CanaryShadow), Enabled: true, OwnerUID: 0, FileMode: 0o600},
			{Path: good, Type: string(settings.CanaryDotEnv), Enabled: true, OwnerUID: 0, FileMode: 0o600},
		},
	}
	registered, removed, err := engine.ApplyPolicy(fabric)
	if err != nil || registered != 1 || removed != 0 {
		t.Fatalf("outside-root apply=(%d,%d,%v), want (1,0,nil)", registered, removed, err)
	}
	if transport.deployCalls != 2 {
		t.Fatalf("deployCalls=%d, want 2", transport.deployCalls)
	}
	if engine.IsCanaryPath(bad) {
		t.Fatal("outside-root definition remained in the grid (fake enrollment)")
	}
	if !engine.IsCanaryPath(good) {
		t.Fatal("good definition was not enrolled")
	}
	if list := engine.ListCanaries(); len(list) != 1 || list[0].Path != good {
		t.Fatalf("ListCanaries=%+v, want only %s", list, good)
	}
}

func TestApplyPolicyDeployErrorAborts(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	transport := &fakeCanaryTransport{deployErr: errors.New("broker down")}
	engine.SetCanaryDeployer(transport)
	path := CanaryRootPath + "/x.env"
	fabric := settings.DeceptionFabricSettings{
		Enabled: true, ContainmentLevel: settings.DeceptionContainmentContainAndBlock,
		CorrelateRemoteIP: true, UnauthorizedScore: 200, SystemAccessorScore: 160,
		Canaries: []settings.CanarySettings{{Path: path, Type: string(settings.CanaryDotEnv), Enabled: true, OwnerUID: 0, FileMode: 0o600}},
	}
	registered, removed, err := engine.ApplyPolicy(fabric)
	if registered != 0 || removed != 0 || !errors.Is(err, transport.deployErr) {
		t.Fatalf("deploy error apply=(%d,%d,%v), want (0,0,err)", registered, removed, err)
	}
	if !engine.IsCanaryPath(path) {
		t.Fatal("token residue after deploy error changed (historical RegisterCanary-before-deploy order)")
	}
}

func TestApplyPolicyRemovalErrorsAreLoggedNotFatal(t *testing.T) {
	path := CanaryRootPath + "/gone.env"
	cases := []struct {
		name      string
		removeErr error
	}{
		{"outside-root", fmt.Errorf("%w: %s", ErrCanaryOutsideRoot, path)},
		{"generic", errors.New("remove failed")},
	}
	for _, tc := range cases {
		engine := newTestEngine(t, nil, nil, nil)
		transport := &fakeCanaryTransport{removeErr: tc.removeErr}
		engine.SetCanaryRemover(transport)
		if _, err := engine.RegisterCanary(path, settings.CanaryDotEnv, 0, 0o600); err != nil {
			t.Fatalf("%s: register: %v", tc.name, err)
		}
		fabric := settings.DeceptionFabricSettings{
			Enabled: true, ContainmentLevel: settings.DeceptionContainmentContainAndBlock,
			CorrelateRemoteIP: true, UnauthorizedScore: 200, SystemAccessorScore: 160,
		}
		registered, removed, err := engine.ApplyPolicy(fabric)
		if err != nil || registered != 0 || removed != 1 {
			t.Fatalf("%s: removal apply=(%d,%d,%v), want (0,1,nil)", tc.name, registered, removed, err)
		}
		if transport.removeCalls != 1 || len(transport.removed) != 0 {
			t.Fatalf("%s: removeCalls=%d removed=%v", tc.name, transport.removeCalls, transport.removed)
		}
		if engine.IsCanaryPath(path) {
			t.Fatalf("%s: token was not unregistered after remover error", tc.name)
		}
	}
}

func TestApplyPolicyLocalFallback(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	dir := t.TempDir()
	path := filepath.Join(dir, "app", ".env")
	fabric := settings.DeceptionFabricSettings{
		Enabled: true, ContainmentLevel: settings.DeceptionContainmentObserve,
		CorrelateRemoteIP: true, UnauthorizedScore: 200, SystemAccessorScore: 160,
		Canaries: []settings.CanarySettings{
			// The local fallback never applies the privileged-transport mode gate.
			{Path: path, Type: string(settings.CanaryDotEnv), Enabled: true, OwnerUID: 0, FileMode: 0o644},
		},
	}
	registered, removed, err := engine.ApplyPolicy(fabric)
	if err != nil || registered != 1 || removed != 0 {
		t.Fatalf("local fallback apply=(%d,%d,%v), want (1,0,nil)", registered, removed, err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read local fallback decoy: %v", err)
	}
	if !strings.Contains(string(content), "# Production Environment Secrets") {
		t.Fatalf("unexpected local decoy content: %q", content)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("local decoy stat=%v err=%v, want mode 0600", info, err)
	}
	snap := engine.policySnapshot()
	if snap != (deceptionPolicy{enabled: true, containment: settings.DeceptionContainmentObserve, correlateRemoteIP: true, unauthorizedScore: 200, systemAccessorScore: 160}) {
		t.Fatalf("policy snapshot=%+v", snap)
	}

	// An unchanged revision does not rewrite the local file either.
	if err := os.WriteFile(path, []byte("tampered-by-operator"), 0o600); err != nil {
		t.Fatal(err)
	}
	if registered, removed, err = engine.ApplyPolicy(fabric); err != nil || registered != 0 || removed != 0 {
		t.Fatalf("local idempotent apply=(%d,%d,%v)", registered, removed, err)
	}
	if after, _ := os.ReadFile(path); string(after) != "tampered-by-operator" {
		t.Fatalf("unchanged revision rewrote the decoy: %q", after)
	}

	// Unregister never removes the decoy file: it is forensic evidence.
	fabric.Canaries = nil
	registered, removed, err = engine.ApplyPolicy(fabric)
	if err != nil || registered != 0 || removed != 1 {
		t.Fatalf("local removal apply=(%d,%d,%v), want (0,1,nil)", registered, removed, err)
	}
	if engine.IsCanaryPath(path) {
		t.Fatal("local removal left token enrolled")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("unregister deleted the decoy file: %v", err)
	}
}
