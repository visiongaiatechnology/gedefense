// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T2 tests: the pure Titan exec-gate plan compiler. The walk rules
// (symlink/hardlink/non-executable), the documented evidence ladder, the caps, the
// strict lockout refusal and the deterministic fingerprint are pinned here.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func planWrite(t *testing.T, path string, mode os.FileMode, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
}

func planSettings(roots ...string) settings.TitanExecFabricSettings {
	return settings.TitanExecFabricSettings{
		Enabled: true, Mode: settings.TitanExecModeObserve, ExecRoots: roots,
		MaxEntries: 64, MaxScopes: 16,
	}
}

func planPackages(owned ...string) PlanDeps {
	packages := newFakePackages()
	for _, path := range owned {
		packages.own(path, "dpkg", "coreutils")
	}
	return PlanDeps{Packages: packages, ReadIdentity: testReadIdentity}
}

func TestTitanExecPlanWalksRootsWithBoundedRules(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	tool := filepath.Join(root, "bin", "tool")
	planWrite(t, tool, 0o755, "#!/bin/sh\necho tool\n")
	nonExecutable := filepath.Join(root, "bin", "notes.txt")
	planWrite(t, nonExecutable, 0o644, "not executable")
	link := filepath.Join(root, "bin", "tool-link")
	if err := os.Symlink(tool, link); err != nil {
		t.Fatal(err)
	}
	plan, err := CompilePolicyPlan(context.Background(), planSettings(root), planPackages(tool))
	if err != nil {
		t.Fatalf("plan compile failed: %v", err)
	}
	if len(plan.Entries) != 1 || plan.Entries[0].Path != tool {
		t.Fatalf("walk did not resolve exactly the executable regular file: %+v", plan.Entries)
	}
	if plan.Entries[0].Action != settings.TitanExecActionAllow || plan.Entries[0].ObservedIno == 0 || plan.Entries[0].ObservedDev == 0 {
		t.Fatalf("entry shape is wrong: %+v", plan.Entries[0])
	}
	if plan.Rejected != 2 || plan.Unverified != 0 {
		t.Fatalf("rejected/unverified counters are wrong: rejected=%d unverified=%d", plan.Rejected, plan.Unverified)
	}
	if plan.WalkVisited < 3 {
		t.Fatalf("walk did not visit the files: %d", plan.WalkVisited)
	}
}

func TestTitanExecPlanDedupesHardLinksByInode(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	first := filepath.Join(root, "a-tool")
	planWrite(t, first, 0o755, "#!/bin/sh\n")
	second := filepath.Join(root, "b-tool")
	if err := os.Link(first, second); err != nil {
		t.Fatal(err)
	}
	plan, err := CompilePolicyPlan(context.Background(), planSettings(root), planPackages(first))
	if err != nil {
		t.Fatalf("plan compile failed: %v", err)
	}
	if len(plan.Entries) != 1 {
		t.Fatalf("hard links produced %d entries, want one per kernel inode: %+v", len(plan.Entries), plan.Entries)
	}
	// Evidence may be recorded under either hard link; the kernel policy is per inode.
	if plan.Entries[0].Path != first && plan.Entries[0].Path != second {
		t.Fatalf("hard link entry path is wrong: %+v", plan.Entries[0])
	}
	if plan.Entries[0].ObservedIno == 0 || plan.Unverified != 0 {
		t.Fatalf("hard link evidence was lost: %+v", plan)
	}
}

func TestTitanExecPlanRequiresDocumentedEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	tool := filepath.Join(root, "bin", "tool")
	planWrite(t, tool, 0o755, "#!/bin/sh\necho evidence\n")

	// No verifier at all is missing evidence, never implicit trust.
	unverified, err := CompilePolicyPlan(context.Background(), planSettings(root), PlanDeps{})
	if err != nil {
		t.Fatalf("plan compile failed: %v", err)
	}
	if len(unverified.Entries) != 0 || unverified.Unverified != 1 {
		t.Fatalf("a file without evidence became an allowlist entry: %+v", unverified)
	}

	// A matching FIM baseline digest is evidence.
	fim := newFakeFIM()
	fim.set(tool, "#!/bin/sh\necho evidence\n")
	backed, err := CompilePolicyPlan(context.Background(), planSettings(root), PlanDeps{FIM: fim, ReadIdentity: testReadIdentity})
	if err != nil {
		t.Fatalf("FIM evidence compile failed: %v", err)
	}
	if len(backed.Entries) != 1 || backed.Unverified != 0 {
		t.Fatalf("a verified FIM baseline was not accepted: %+v", backed)
	}

	// A changed file no longer matches the baseline.
	planWrite(t, tool, 0o755, "#!/bin/sh\necho tampered\n")
	mismatched, err := CompilePolicyPlan(context.Background(), planSettings(root), PlanDeps{FIM: fim, ReadIdentity: testReadIdentity})
	if err != nil {
		t.Fatalf("mismatched FIM compile failed: %v", err)
	}
	if len(mismatched.Entries) != 0 || mismatched.Unverified != 1 {
		t.Fatalf("a modified file kept its baseline authorization: %+v", mismatched)
	}

	// An unavailable package database lowers trust.
	broken := newFakePackages()
	broken.err = errors.New("package database unavailable")
	bundled, err := CompilePolicyPlan(context.Background(), planSettings(root), PlanDeps{Packages: broken})
	if err != nil {
		t.Fatalf("unavailable package evidence must not fail the plan: %v", err)
	}
	if len(bundled.Entries) != 0 || bundled.Unverified != 1 {
		t.Fatalf("unavailable package evidence raised trust: %+v", bundled)
	}
}

func TestTitanExecPlanExplicitAllowPathsSkipEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	explicitFile := filepath.Join(root, "helpers", "explicit-tool")
	planWrite(t, explicitFile, 0o755, "#!/bin/sh\n")
	tree := filepath.Join(root, "tree")
	treeTool := filepath.Join(tree, "sub", "tree-tool")
	planWrite(t, treeTool, 0o755, "#!/bin/sh\n")
	planWrite(t, filepath.Join(tree, "sub", "readme"), 0o644, "text")
	cfg := settings.TitanExecFabricSettings{
		Enabled: true, Mode: settings.TitanExecModeObserve,
		AllowPaths: []string{tree, explicitFile},
		MaxEntries: 32, MaxScopes: 8,
	}
	plan, err := CompilePolicyPlan(context.Background(), cfg, PlanDeps{})
	if err != nil {
		t.Fatalf("explicit allow path compile failed: %v", err)
	}
	if len(plan.Entries) != 2 || plan.Unverified != 0 {
		t.Fatalf("explicit allow paths were not trusted: %+v", plan)
	}
	paths := map[string]bool{plan.Entries[0].Path: true, plan.Entries[1].Path: true}
	if !paths[explicitFile] || !paths[treeTool] {
		t.Fatalf("explicit allow path entries are wrong: %+v", plan.Entries)
	}

	// An explicitly named non-executable file is refused instead of silently ignored.
	nonExecutable := filepath.Join(root, "helpers", "data.txt")
	planWrite(t, nonExecutable, 0o644, "data")
	cfg.AllowPaths = []string{nonExecutable}
	if _, err := CompilePolicyPlan(context.Background(), cfg, PlanDeps{}); err == nil {
		t.Fatal("an explicit non-executable allow path was accepted")
	}
}

func TestTitanExecPlanRejectsSymlinkedConfiguredPaths(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	target := filepath.Join(root, "real-bin")
	planWrite(t, filepath.Join(target, "tool"), 0o755, "#!/bin/sh\n")
	link := filepath.Join(root, "linked-bin")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg := planSettings(link)
	if _, err := CompilePolicyPlan(context.Background(), cfg, PlanDeps{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked exec root was not refused visibly: %v", err)
	}
	fileLink := filepath.Join(root, "tool-link")
	if err := os.Symlink(filepath.Join(target, "tool"), fileLink); err != nil {
		t.Fatal(err)
	}
	cfg = settings.TitanExecFabricSettings{Enabled: true, Mode: settings.TitanExecModeObserve, AllowPaths: []string{fileLink}, MaxEntries: 8, MaxScopes: 8}
	if _, err := CompilePolicyPlan(context.Background(), cfg, PlanDeps{}); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked allow path was not refused visibly: %v", err)
	}
}

// STRICT denies everything that is not allowlisted, so an incomplete plan must be a
// plan error instead of a system lockout (§8).
func TestTitanExecPlanRefusesIncompleteStrictPolicy(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	unverifiedTool := filepath.Join(root, "bin", "unverified")
	planWrite(t, unverifiedTool, 0o755, "#!/bin/sh\n")
	strict := planSettings(root)
	strict.Mode = settings.TitanExecModeStrict
	if _, err := CompilePolicyPlan(context.Background(), strict, PlanDeps{}); err == nil || !strings.Contains(err.Error(), "without package/FIM evidence") {
		t.Fatalf("strict plan with unverified candidates was accepted: %v", err)
	}
	empty := filepath.Join(root, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	strict = planSettings(empty)
	strict.Mode = settings.TitanExecModeStrict
	if _, err := CompilePolicyPlan(context.Background(), strict, PlanDeps{}); err == nil || !strings.Contains(err.Error(), "deny every exec") {
		t.Fatalf("empty strict plan was accepted: %v", err)
	}
	// The same tree is a valid observe plan: no lockout risk without strict.
	observe := planSettings(empty)
	if _, err := CompilePolicyPlan(context.Background(), observe, PlanDeps{}); err != nil {
		t.Fatalf("empty observe plan was rejected: %v", err)
	}
}

func TestTitanExecPlanEnforcesEntryCap(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	first := filepath.Join(root, "a-tool")
	second := filepath.Join(root, "b-tool")
	planWrite(t, first, 0o755, "#!/bin/sh\n")
	planWrite(t, second, 0o755, "#!/bin/sh\n")
	cfg := planSettings(root)
	cfg.MaxEntries = 1
	if _, err := CompilePolicyPlan(context.Background(), cfg, planPackages(first, second)); err == nil || !strings.Contains(err.Error(), "max_entries") {
		t.Fatalf("entry cap was not enforced: %v", err)
	}
}

func TestTitanExecPlanDevRootsNeverBecomeKernelAllowances(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	production := filepath.Join(root, "prod", "server")
	development := filepath.Join(root, "dev", "hot-reload")
	planWrite(t, production, 0o755, "#!/bin/sh\n")
	planWrite(t, development, 0o755, "#!/bin/sh\n")
	cfg := planSettings(filepath.Join(root, "prod"))
	cfg.DevRoots = []string{filepath.Join(root, "dev")}
	plan, err := CompilePolicyPlan(context.Background(), cfg, planPackages(production, development))
	if err != nil {
		t.Fatalf("plan compile failed: %v", err)
	}
	if len(plan.Entries) != 1 || plan.Entries[0].Path != production {
		t.Fatalf("development roots flowed into the kernel allowlist: %+v", plan.Entries)
	}
}

func TestTitanExecPlanIsDeterministicAndReactsToIdentityChanges(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	tool := filepath.Join(root, "bin", "tool")
	planWrite(t, tool, 0o755, "#!/bin/sh\nv1\n")
	cfg := planSettings(root)
	deps := planPackages(tool)
	first, err := CompilePolicyPlan(context.Background(), cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	second, err := CompilePolicyPlan(context.Background(), cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint == "" || first.Fingerprint != second.Fingerprint {
		t.Fatalf("identical plans do not share a fingerprint: %q != %q", first.Fingerprint, second.Fingerprint)
	}
	// A replaced binary at the same path must re-sync even though the path string is
	// unchanged, because the kernel policy is bound to the inode identity.
	planWrite(t, tool, 0o755, "#!/bin/sh\nv2\n")
	third, err := CompilePolicyPlan(context.Background(), cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if third.Fingerprint == first.Fingerprint {
		t.Fatal("a changed file identity kept the old plan fingerprint")
	}
	strict := cfg
	strict.Mode = settings.TitanExecModeStrict
	fourth, err := CompilePolicyPlan(context.Background(), strict, deps)
	if err != nil {
		t.Fatal(err)
	}
	if fourth.Fingerprint == third.Fingerprint {
		t.Fatal("a different mode kept the same plan fingerprint")
	}
	disabled := cfg
	disabled.Enabled = false
	offPlan, err := CompilePolicyPlan(context.Background(), disabled, deps)
	if err != nil {
		t.Fatal(err)
	}
	if offPlan.Enabled || offPlan.Mode != 0 || len(offPlan.Entries) != 0 || len(offPlan.Scopes) != 0 {
		t.Fatalf("disabled plan still asks for kernel state: %+v", offPlan)
	}
}

func TestTitanExecPlanScopesMergeJitAndStrictCgroups(t *testing.T) {
	t.Parallel()
	cfg := settings.TitanExecFabricSettings{
		Enabled: true, Mode: settings.TitanExecModeObserve,
		JitCgroups: []uint64{11, 7}, StrictCgroups: []uint64{9, 7},
		MaxEntries: 16, MaxScopes: 8,
	}
	plan, err := CompilePolicyPlan(context.Background(), cfg, PlanDeps{})
	if err != nil {
		t.Fatalf("scope compile failed: %v", err)
	}
	if len(plan.Scopes) != 3 {
		t.Fatalf("scope merge produced %d scopes: %+v", len(plan.Scopes), plan.Scopes)
	}
	byCgroup := map[uint64]PlanScope{}
	for _, scope := range plan.Scopes {
		byCgroup[scope.CgroupID] = scope
	}
	if got := byCgroup[7]; got.Mode != 3 || got.Flags != settings.TitanExecScopeFlagJitAllow {
		t.Fatalf("combined JIT+strict scope is wrong: %+v", got)
	}
	if got := byCgroup[9]; got.Mode != 3 || got.Flags != 0 {
		t.Fatalf("strict scope is wrong: %+v", got)
	}
	if got := byCgroup[11]; got.Mode != 1 || got.Flags != settings.TitanExecScopeFlagJitAllow {
		t.Fatalf("JIT-only scope must keep the global mode: %+v", got)
	}
}

func TestTitanExecPlanHonoursCancellation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	planWrite(t, filepath.Join(root, "tool"), 0o755, "#!/bin/sh\n")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := CompilePolicyPlan(ctx, planSettings(root), planPackages()); err == nil {
		t.Fatal("a cancelled plan compile still returned a plan")
	}
}
