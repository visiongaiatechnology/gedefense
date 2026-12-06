// STATUS: DIAMANT VGT SUPREME
package main

// v6.3.2 AP 1 regression tests: the verified system-maintenance gate that keeps
// a benign package-manager freeze (SIGSTOP) from being escalated into a
// destructive tree kill, and the throttled operator projection of long
// maintenance windows.

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// ----------------------------------------------------------- pure decisions

func maintenanceProcFixture(pid, ppid int, comm string, euid uint32, exe string) maintenanceProc {
	return maintenanceProc{PID: pid, PPID: ppid, Comm: comm, EUID: euid, Exe: exe}
}

func TestMaintenanceVocabularyMatchesTheKernelTaskNameABI(t *testing.T) {
	if len(maintenanceRenameComms) != 23 {
		t.Fatalf("maintenance task-name vocabulary = %d entries, want 23", len(maintenanceRenameComms))
	}
	for name := range maintenanceRenameComms {
		if name == "" || len(name) > 15 {
			t.Fatalf("task name outside the 16-byte kernel comm ABI: %q", name)
		}
		for index := 0; index < len(name); index++ {
			if name[index] < 0x21 || name[index] > 0x7e {
				t.Fatalf("task name has a non-printable byte: %q", name)
			}
		}
		if _, ok := maintenanceInterpreterComms[name]; ok {
			t.Fatalf("task name is both maintenance and interpreter: %q", name)
		}
	}
	if _, ok := maintenanceSystemdUnits["user@1000.service"]; ok {
		t.Fatal("a user session unit was classified as a maintenance unit")
	}
	for unit := range maintenanceSystemdUnits {
		if !strings.HasSuffix(unit, ".service") {
			t.Fatalf("maintenance unit without .service suffix: %q", unit)
		}
	}
}

func TestVerifiedMaintenanceChainAcceptsMaintainerScriptChildren(t *testing.T) {
	table := []maintenanceProc{
		maintenanceProcFixture(300, 200, "rm", 0, "/usr/bin/rm"),
		maintenanceProcFixture(200, 100, "sh", 0, "/usr/bin/dash"),
		maintenanceProcFixture(100, 50, "dpkg", 0, "/usr/bin/dpkg"),
		maintenanceProcFixture(50, 1, "apt", 0, "/usr/bin/apt"),
		maintenanceProcFixture(1, 0, "systemd", 0, "/usr/lib/systemd/systemd"),
	}
	reason, ok := verifiedMaintenanceChainIn(300, table)
	if !ok {
		t.Fatal("a maintainer-script child below dpkg/apt was not recognised")
	}
	if !strings.Contains(reason, "dpkg") {
		t.Fatalf("maintenance reason does not name the verified process: %q", reason)
	}
	if _, ok := verifiedMaintenanceChainIn(50, table); !ok {
		t.Fatal("the package manager itself was not recognised")
	}
}

func TestVerifiedMaintenanceChainRejectsSpoofedAndNonRootShapes(t *testing.T) {
	nonRoot := []maintenanceProc{
		maintenanceProcFixture(300, 100, "php-fpm", 1000, "/usr/sbin/php-fpm"),
		maintenanceProcFixture(100, 1, "apt", 0, "/usr/bin/apt"),
	}
	if _, ok := verifiedMaintenanceChainIn(300, nonRoot); ok {
		t.Fatal("a non-root task was exempted because an ancestor is root maintenance")
	}
	spoofed := []maintenanceProc{
		maintenanceProcFixture(400, 1, "apt", 0, "/tmp/evil/apt"),
	}
	if _, ok := verifiedMaintenanceChainIn(400, spoofed); ok {
		t.Fatal("a spoofed task name outside the system roots was exempted")
	}
	mismatch := []maintenanceProc{
		maintenanceProcFixture(401, 1, "apt", 0, "/usr/bin/rm"),
	}
	if _, ok := verifiedMaintenanceChainIn(401, mismatch); ok {
		t.Fatal("a task name that does not match its executable was exempted")
	}
	if _, ok := verifiedMaintenanceChainIn(1, []maintenanceProc{
		maintenanceProcFixture(1, 0, "systemd", 0, "/usr/lib/systemd/systemd"),
	}); ok {
		t.Fatal("PID 1 was exempted as a maintenance chain")
	}
	if _, ok := verifiedMaintenanceChainIn(9999, []maintenanceProc{
		maintenanceProcFixture(1, 0, "systemd", 0, "/usr/lib/systemd/systemd"),
	}); ok {
		t.Fatal("a PID missing from the snapshot was exempted")
	}
}

func TestVerifiedMaintenanceChainAcceptsDeletedPackageManagerAndUnits(t *testing.T) {
	deleted := []maintenanceProc{
		maintenanceProcFixture(500, 1, "apt", 0, "/usr/bin/apt (deleted)"),
	}
	if _, ok := verifiedMaintenanceChainIn(500, deleted); !ok {
		t.Fatal("a package manager replaced by its own upgrade was not tolerated")
	}
	suspicious := []maintenanceProc{
		maintenanceProcFixture(501, 1, "encryptor", 0, "/usr/bin/encryptor (deleted)"),
	}
	if _, ok := verifiedMaintenanceChainIn(501, suspicious); ok {
		t.Fatal("an unrelated deleted binary gained the maintenance exemption")
	}
	unit := []maintenanceProc{
		maintenanceProcFixture(600, 1, "rm", 0, "/usr/bin/rm"),
	}
	unit[0].CgroupUnit = "apt-daily-upgrade.service"
	if _, ok := verifiedMaintenanceChainIn(600, unit); !ok {
		t.Fatal("a task inside a packaged maintenance unit was not exempted")
	}
	unit[0].CgroupUnit = "user@1000.service"
	if _, ok := verifiedMaintenanceChainIn(600, unit); ok {
		t.Fatal("a user session cgroup was treated as a maintenance unit")
	}
}

func TestVerifiedMaintenanceChainShebangInterpreterContract(t *testing.T) {
	scriptExec := []maintenanceProc{
		maintenanceProcFixture(700, 1, "python3", 0, "/usr/bin/python3.12"),
	}
	scriptExec[0].ScriptVerified = true
	scriptExec[0].CgroupUnit = "apt-daily.service"
	if _, ok := verifiedMaintenanceChainIn(700, scriptExec); !ok {
		t.Fatal("a verified shebang maintenance interpreter was not exempted")
	}
	unverified := []maintenanceProc{
		maintenanceProcFixture(701, 1, "python3", 0, "/usr/bin/python3.12"),
	}
	if _, ok := verifiedMaintenanceChainIn(701, unverified); ok {
		t.Fatal("an interpreter without a verified script was exempted")
	}
	foreign := []maintenanceProc{
		maintenanceProcFixture(702, 1, "perl", 0, "/usr/bin/perl"),
	}
	foreign[0].ScriptVerified = true
	if _, ok := verifiedMaintenanceChainIn(702, foreign); ok {
		t.Fatal("a script flag on a non-interpreter task was trusted")
	}
}

func TestVerifiedMaintenanceChainRequiresTrustedInterpreterExe(t *testing.T) {
	trusted := []maintenanceProc{
		maintenanceProcFixture(710, 1, "python3", 0, "/usr/bin/python3.12"),
	}
	trusted[0].ScriptVerified = true
	trusted[0].CgroupUnit = "apt-daily.service"
	if _, ok := verifiedMaintenanceChainIn(710, trusted); !ok {
		t.Fatal("a verified shebang script with a trusted interpreter exe was not exempted")
	}
	// FIND-012: a spoofed script outside a packaged maintenance unit is rejected
	// even when the interpreter exe itself looks trusted.
	outsideUnit := []maintenanceProc{
		maintenanceProcFixture(716, 1, "python3", 0, "/usr/bin/python3.12"),
	}
	outsideUnit[0].ScriptVerified = true
	if _, ok := verifiedMaintenanceChainIn(716, outsideUnit); ok {
		t.Fatal("a script-verified interpreter outside a maintenance unit was exempted")
	}
	for index, exe := range []string{"/tmp/python3", "", "/usr/bin/python3.12 (deleted)", "bin/python3"} {
		shape := []maintenanceProc{
			maintenanceProcFixture(711+index, 1, "python3", 0, exe),
		}
		shape[0].ScriptVerified = true
		if _, ok := verifiedMaintenanceChainIn(711+index, shape); ok {
			t.Fatalf("untrusted interpreter exe was accepted: %q", exe)
		}
	}
	nonRoot := []maintenanceProc{
		maintenanceProcFixture(715, 1, "python3", 1000, "/usr/bin/python3.12"),
	}
	nonRoot[0].ScriptVerified = true
	if _, ok := verifiedMaintenanceChainIn(715, nonRoot); ok {
		t.Fatal("a non-root interpreter gained the maintenance exemption")
	}
}

func TestVerifiedMaintenanceChainIsBoundedAndCycleSafe(t *testing.T) {
	cycle := []maintenanceProc{
		maintenanceProcFixture(800, 801, "rm", 0, "/usr/bin/rm"),
		maintenanceProcFixture(801, 800, "sh", 0, "/usr/bin/dash"),
	}
	if _, ok := verifiedMaintenanceChainIn(800, cycle); ok {
		t.Fatal("a cyclic ancestry gained the exemption")
	}
	table := make([]maintenanceProc, 0, maintenanceMaxAncestry+5)
	pid := 1000
	for index := 0; index < maintenanceMaxAncestry+5; index++ {
		table = append(table, maintenanceProcFixture(pid, pid-1, "worker", 0, "/usr/bin/worker"))
		pid--
	}
	table = append(table, maintenanceProcFixture(pid, 1, "apt", 0, "/usr/bin/apt"))
	if _, ok := verifiedMaintenanceChainIn(1000, table); ok {
		t.Fatal("a verified ancestor beyond the depth budget was reached")
	}
}

// ------------------------------------------------------- engine integration

func withMaintenanceProbe(t *testing.T, reason string, exempt bool) {
	t.Helper()
	previous := ransomMaintenanceProbe
	ransomMaintenanceProbe = func(int) (string, bool) { return reason, exempt }
	t.Cleanup(func() { ransomMaintenanceProbe = previous })
}

func TestRansomFreezeReleasesVerifiedMaintenanceInsteadOfKilling(t *testing.T) {
	withMaintenanceProbe(t, "verified system maintenance process 100 (dpkg)", true)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "", errors.New("unavailable") }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	fake := &fakeRansomCore{killCount: 3}
	engine := newRansomTestEngine(fake)
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonRenameStorm)}, time.Now().UTC(), true)
	if len(fake.killed) != 0 {
		t.Fatalf("a verified maintenance freeze was killed: %v", fake.killed)
	}
	if len(fake.resumed) != 1 || fake.resumed[0] != 4242 {
		t.Fatalf("the maintenance freeze was not released: %v", fake.resumed)
	}
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || incidents[0].Action != "resume" {
		t.Fatalf("expected one resume incident, got %+v", incidents)
	}
	if !strings.Contains(incidents[0].Outcome, "maintenance") || !strings.Contains(incidents[0].Outcome, "no tree kill") {
		t.Fatalf("the operator outcome does not explain the maintenance release: %q", incidents[0].Outcome)
	}
}

func TestRansomMaintenanceProjectionIsThrottledButKeepsReleasing(t *testing.T) {
	withMaintenanceProbe(t, "verified system maintenance process 100 (apt)", true)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "", errors.New("unavailable") }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	fake := &fakeRansomCore{}
	engine := newRansomTestEngine(fake)
	now := time.Now().UTC()
	first := syntheticRansomEvent(RansomReasonEntropyBurst)
	second := first
	second.TsNS = first.TsNS + 1
	engine.handleRansomEvents([]CoreRansomEvent{first, second}, now, true)
	if len(fake.resumed) != 2 {
		t.Fatalf("both maintenance freezes must be released: %v", fake.resumed)
	}
	if incidents := engine.state.Snapshot().Incidents; len(incidents) != 1 {
		t.Fatalf("a maintenance window produced %d incidents instead of one", len(incidents))
	}
	// After the cooldown expires a new record is projected again.
	late := first
	late.TsNS = first.TsNS + 2
	engine.handleRansomEvents([]CoreRansomEvent{late}, now.Add(ransomMaintenanceNoticeCooldown+time.Minute), true)
	if incidents := engine.state.Snapshot().Incidents; len(incidents) != 2 {
		t.Fatalf("a new maintenance burst after the cooldown was not projected: %d incidents", len(incidents))
	}
}

func TestRansomMaintenanceResumeFailureIsReported(t *testing.T) {
	withMaintenanceProbe(t, "verified system maintenance process 100 (dpkg)", true)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "", errors.New("unavailable") }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	fake := &fakeRansomCore{resumeErr: errors.New("broker unavailable")}
	engine := newRansomTestEngine(fake)
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonRenameStorm)}, time.Now().UTC(), true)
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || !strings.Contains(incidents[0].Outcome, "resume failed") {
		t.Fatalf("a failed maintenance release was not reported honestly: %+v", incidents)
	}
	orphan := false
	for _, event := range engine.state.Snapshot().Events {
		if event.Kind == "xdr.ransom_freeze_orphaned" {
			orphan = true
		}
	}
	if !orphan {
		t.Fatal("an unreleased maintenance freeze was not raised as an operator condition")
	}
}

func TestRansomOperatorAllowListPreventsTreeKill(t *testing.T) {
	withMaintenanceProbe(t, "", false)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "/usr/sbin/php-fpm", nil }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	fake := &fakeRansomCore{killCount: 3}
	engine := newRansomTestEngine(fake)
	cfg := defaultConfig()
	settings := defaultRuntimeSettings(cfg)
	settings.XDRFabric.AllowProcesses = []string{"/usr/sbin/php-fpm"}
	engine.settings = &SettingsStore{defaults: settings, current: settings}
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonEntropyBurst)}, time.Now().UTC(), true)
	if len(fake.killed) != 0 {
		t.Fatalf("an allow-listed process was tree-killed: %v", fake.killed)
	}
	if len(fake.resumed) != 1 {
		t.Fatalf("the allow-listed freeze was not released: %v", fake.resumed)
	}
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || !strings.Contains(incidents[0].Outcome, "allow_processes") {
		t.Fatalf("the allow-list release was not explained: %+v", incidents)
	}
}

func TestRansomKillPathStillRunsWithoutMaintenanceExemption(t *testing.T) {
	withMaintenanceProbe(t, "", false)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "/usr/bin/curl", nil }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	previousHook := ransomStartTicksHook
	ransomStartTicksHook = func(int) (uint64, error) { return 9911, nil }
	t.Cleanup(func() { ransomStartTicksHook = previousHook })
	fake := &fakeRansomCore{killCount: 2}
	engine := newRansomTestEngine(fake)
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonEntropyBurst)}, time.Now().UTC(), true)
	if len(fake.killed) != 1 || fake.killed[0] != 4242 {
		t.Fatalf("the non-maintenance tree kill path was disabled: %v", fake.killed)
	}
	if len(fake.resumed) != 0 {
		t.Fatalf("the non-maintenance kill path also released the group: %v", fake.resumed)
	}
}
