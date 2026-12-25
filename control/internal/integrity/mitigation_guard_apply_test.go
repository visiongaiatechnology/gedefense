// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Welle 4 / W4-I3b: the 11 mitigation-guard engine tests and their fixtures moved
// 1:1 from control/mitigation_guard_apply_test.go. The guard now lives in the
// L3 package: the constructor takes config.AdvisoryConfig, the shared
// KernelExposureCache and a nil state.EventSink in unit tests; the fixture
// pins StatePath into t.TempDir() so no test touches /var/lib. Test bodies and
// assertions are unchanged. The handler confirmation helper test stays root.

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// fakeMitigationCore is the privileged surface the guard writes to, without a kernel in the loop.
type fakeMitigationCore struct {
	mu       sync.Mutex
	values   map[string]string
	reads    int
	writes   int
	writeErr error
}

func newFakeMitigationCore(key, value string) *fakeMitigationCore {
	return &fakeMitigationCore{values: map[string]string{key: value}}
}

func (f *fakeMitigationCore) SysctlGet(key string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	value, ok := f.values[key]
	if !ok {
		return "", errors.New("unknown sysctl key")
	}
	return value, nil
}

func (f *fakeMitigationCore) SysctlCompareSet(key, expected, desired string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return f.writeErr
	}
	if f.values[key] != expected {
		return errors.New("compare-set precondition failed")
	}
	f.values[key] = desired
	f.writes++
	return nil
}

func (f *fakeMitigationCore) set(key, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.values[key] = value
}

func (f *fakeMitigationCore) get(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.values[key]
}

// exposedHostCache is the measurement of a host where the namespace door is open.
func exposedHostCache(t *testing.T) *KernelExposureCache {
	t.Helper()
	source := newFakeExposureSource()
	source.files["/proc/sys/kernel/osrelease"] = "7.0.0-31-generic\n"
	source.files["/etc/os-release"] = "ID=ubuntu\nVERSION_CODENAME=noble\n"
	source.files["/usr/bin/docker"] = ""
	source.files["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	source.modes["/dev/net/tun"] = 0o600
	source.dirs["/sys/bus/virtio/devices"] = []string{"virtio0"}
	return NewKernelExposureCache(func() time.Time { return time.Unix(1_800_000_000, 0).UTC() },
		func() KernelExposureSource { return source })
}

type guardFixture struct {
	guard *MitigationGuard
	core  *fakeMitigationCore
	now   time.Time
}

func newGuardFixture(t *testing.T, autoMitigate bool, probes ...MitigationProbe) *guardFixture {
	t.Helper()
	cfg := config.DefaultAdvisoryConfig()
	cfg.AutoMitigate = autoMitigate
	cfg.MitigationFailures = 2
	cfg.MitigationWatchSeconds = 120
	cfg.MitigationIntervalSeconds = 60
	core := newFakeMitigationCore("kernel.unprivileged_userns_clone", "1")
	fixture := &guardFixture{core: core, now: time.Unix(1_800_000_000, 0).UTC()}
	fixture.guard = NewMitigationGuard(core, exposedHostCache(t), cfg, nil, probes)
	fixture.guard.now = func() time.Time { return fixture.now }
	// The watch interval is raised so the test drives every assertion cycle itself; the ticker from
	// Apply must never fire while a test is asserting.
	fixture.guard.interval = time.Hour
	fixture.guard.watch = 2 * time.Minute
	// Keep the persisted record inside the test's temporary directory: the engine
	// default is /var/lib/vgt/gedefense/kernel-mitigation.json and a unit test must
	// not touch a host path. No assertion depends on the file.
	fixture.guard.StatePath = filepath.Join(t.TempDir(), "mitigation.json")
	return fixture
}

func (f *guardFixture) advance(d time.Duration) { f.now = f.now.Add(d) }

// TestMitigationGuardRefusesInReportMode is the safety rail: the default configuration must never
// change a kernel value, and the refusal must name the setting that enables it.
func TestMitigationGuardRefusesInReportMode(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, false)
	// The automatic path stays refused in report mode ...
	if _, err := fixture.guard.ApplyAutomatic("startup"); err == nil {
		t.Fatal("report mode allowed an automatic kernel change")
	} else if !strings.Contains(err.Error(), "auto_mitigate") {
		t.Fatalf("refusal does not name the setting: %v", err)
	}
	if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "1" {
		t.Fatalf("the value changed without an operator: %q", got)
	}
	// ... while the operator's explicit intervention is exactly what the switch does not govern.
	status, err := fixture.guard.Apply("operator decided to close the door")
	if err != nil {
		t.Fatalf("the operator's explicit intervention was refused: %v", err)
	}
	if fixture.core.get("kernel.unprivileged_userns_clone") != "0" || status.State != mitigationStateWatching {
		t.Fatalf("manual intervention did not apply: status=%+v value=%q", status, fixture.core.get("kernel.unprivileged_userns_clone"))
	}
	fixture.guard.Close()
	plan := fixture.guard.Plan()
	if !plan.Applicable || plan.Key != "kernel.unprivileged_userns_clone" || plan.Desired != "0" {
		t.Fatalf("plan = %+v", plan)
	}
}

// TestMitigationGuardClosesAndHolds is the positive path: the value is closed, the probation window
// passes, and the guard reports the verified state. Closing the window is a status change, not the
// end of the assertion: the value must keep being re-asserted afterwards (FIND-029).
func TestMitigationGuardClosesAndHolds(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, true, MitigationProbe{Name: "ok", Check: func(context.Context) error { return nil }})
	status, err := fixture.guard.Apply("test")
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if status.State != mitigationStateWatching || fixture.core.get("kernel.unprivileged_userns_clone") != "0" {
		t.Fatalf("status=%+v value=%q", status, fixture.core.get("kernel.unprivileged_userns_clone"))
	}
	defer fixture.guard.Close()
	fixture.advance(3 * time.Minute)
	if stop := fixture.guard.tick(context.Background()); stop {
		t.Fatal("the guard stopped watching when the probation window closed")
	}
	status = fixture.guard.Status()
	if status.State != mitigationStateStable || status.Current != "0" {
		t.Fatalf("status after probation = %+v", status)
	}

	// More than two cycles after the probation phase: the drift assertion must stay
	// active instead of the watcher having ended with the probation window.
	for cycle := 0; cycle < 2; cycle++ {
		fixture.core.set("kernel.unprivileged_userns_clone", "1")
		fixture.advance(time.Minute)
		if stop := fixture.guard.tick(context.Background()); stop {
			t.Fatalf("the guard stopped watching in post-probation cycle %d", cycle+1)
		}
		if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "0" {
			t.Fatalf("post-probation cycle %d did not re-assert the drifted value: %q", cycle+1, got)
		}
	}
	if drift := fixture.guard.Status().Drift; drift != 2 {
		t.Fatalf("post-probation drift corrections = %d, want 2", drift)
	}
}

// TestMitigationGuardWatchLoopKeepsAssertingAfterProbation drives the real watcher goroutine instead
// of calling tick by hand: after the probation window closed, more than two further cycles must keep
// re-asserting drift (FIND-029). The vulnerable build ended watchLoop on the first post-probation tick.
func TestMitigationGuardWatchLoopKeepsAssertingAfterProbation(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, true) // no probes; the window closes on the first tick
	// The watcher goroutine reads the clock concurrently with the test advancing it,
	// so hand the guard a mutex-protected clock instead of the raw fixture field.
	var clockMu sync.Mutex
	clock := fixture.now
	fixture.guard.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return clock
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		clock = clock.Add(d)
		clockMu.Unlock()
	}
	fixture.guard.interval = 10 * time.Millisecond
	fixture.guard.watch = time.Millisecond
	if _, err := fixture.guard.Apply("asynchronous assertion"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	defer fixture.guard.Close()
	advanceClock(2 * time.Millisecond) // the watcher's next tick lands after the window

	waitFor := func(check func() bool, what string) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if check() {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	waitFor(func() bool {
		return fixture.guard.Status().State == mitigationStateStable
	}, "the probation window to close")

	for cycle := 1; cycle <= 3; cycle++ {
		fixture.core.set("kernel.unprivileged_userns_clone", "1")
		waitFor(func() bool {
			return fixture.core.get("kernel.unprivileged_userns_clone") == "0" &&
				fixture.guard.Status().Drift >= cycle
		}, fmt.Sprintf("drift correction %d after the probation window", cycle))
	}
}

// TestMitigationGuardRevertsOnRegression is the feature the operator asked for: a change that breaks
// the host is undone automatically, and the revert is verified rather than announced.
func TestMitigationGuardRevertsOnRegression(t *testing.T) {
	t.Parallel()
	breaking := true
	probe := MitigationProbe{Name: "web", Check: func(context.Context) error {
		if breaking {
			return errors.New("the local web stack is down")
		}
		return nil
	}}
	fixture := newGuardFixture(t, true, probe)
	if _, err := fixture.guard.Apply("test"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	defer fixture.guard.Close()
	if fixture.core.get("kernel.unprivileged_userns_clone") != "0" {
		t.Fatal("the value was not applied before the probe")
	}
	// First failure is tolerated (a transient hiccup must not make the mitigation flap) ...
	fixture.guard.tick(context.Background())
	if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "0" {
		t.Fatalf("reverted on the first failure: %q", got)
	}
	// ... the second consecutive failure reverts, and the revert is read back from the core.
	fixture.guard.tick(context.Background())
	if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "1" {
		t.Fatalf("the regression did not restore the previous value: %q", got)
	}
	status := fixture.guard.Status()
	if status.State != mitigationStateReverted {
		t.Fatalf("status after revert = %+v", status)
	}
}

// TestMitigationGuardReassertsTamperedValue is "manipulationssicher": a value changed behind the
// platform's back is put back and recorded, not silently accepted.
func TestMitigationGuardReassertsTamperedValue(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, true, MitigationProbe{Name: "ok", Check: func(context.Context) error { return nil }})
	if _, err := fixture.guard.Apply("test"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	defer fixture.guard.Close()
	fixture.core.set("kernel.unprivileged_userns_clone", "1") // an outside actor opens the door again
	fixture.advance(30 * time.Second)
	fixture.guard.tick(context.Background())
	if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "0" {
		t.Fatalf("the tampered value was not re-asserted: %q", got)
	}
	status := fixture.guard.Status()
	if status.Drift != 1 {
		t.Fatalf("drift counter = %d, want 1", status.Drift)
	}
	if status.State != mitigationStateWatching && status.State != mitigationStateStable {
		t.Fatalf("state after re-assertion = %q", status.State)
	}
}

// TestMitigationGuardRollbackRestoresPrevious proves the operator's undo works outside the probation
// window and restores exactly the value that was there before, including a value that is not the
// hardening default.
func TestMitigationGuardRollbackRestoresPrevious(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, true, MitigationProbe{Name: "ok", Check: func(context.Context) error { return nil }})
	if _, err := fixture.guard.Apply("test"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	defer fixture.guard.Close()
	fixture.advance(5 * time.Minute)
	fixture.guard.tick(context.Background()) // probation passes
	status, err := fixture.guard.Rollback("operator undo")
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	if fixture.core.get("kernel.unprivileged_userns_clone") != "1" {
		t.Fatal("rollback did not restore the previous value")
	}
	if status.State != mitigationStateReverted {
		t.Fatalf("status = %+v", status)
	}
	if _, err := fixture.guard.Rollback("again"); err == nil {
		t.Fatal("a second rollback was accepted with no mitigation in force")
	}
}

// TestMitigationGuardRefusesWhenNothingIsReachable keeps the guard from acting on a host where the
// advisory does not apply or no door is open.
func TestMitigationGuardRefusesWhenNothingIsReachable(t *testing.T) {
	t.Parallel()
	closed := newFakeExposureSource()
	closed.files["/proc/sys/kernel/osrelease"] = "6.1.190-1\n"
	closed.files["/etc/os-release"] = "ID=debian\nVERSION_CODENAME=bookworm\n"
	closed.files["/proc/sys/kernel/unprivileged_userns_clone"] = "0\n"
	cfg := config.DefaultAdvisoryConfig()
	cfg.AutoMitigate = true
	core := newFakeMitigationCore("kernel.unprivileged_userns_clone", "0")
	cache := NewKernelExposureCache(func() time.Time { return time.Unix(1_800_000_000, 0).UTC() },
		func() KernelExposureSource { return closed })
	guard := NewMitigationGuard(core, cache, cfg, nil, nil)
	if _, err := guard.Apply("test"); err == nil {
		t.Fatal("the guard applied a mitigation on a host with no reachable entry point")
	}
	if core.writes != 0 {
		t.Fatalf("the guard wrote %d times without a reason", core.writes)
	}
}

// TestMitigationProbeUnavailableIsNotARegression pins the distinction the live host exposed: an
// unprivileged control plane cannot connect to the root-owned Docker socket, but that is a visibility
// limit, not a broken runtime. The mitigation must survive the probation instead of being reverted.
func TestMitigationProbeUnavailableIsNotARegression(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, true, MitigationProbe{
		Name: "container-runtime",
		Check: func(context.Context) error {
			return errMitigationProbeUnavailable
		},
	})
	if _, err := fixture.guard.Apply("test"); err != nil {
		t.Fatalf("apply: %v", err)
	}
	defer fixture.guard.Close()
	// Run one probe while the probation window is still open, so the visibility limit is
	// actually observed and surfaced; then close the window and confirm it is not a failure.
	fixture.advance(30 * time.Second)
	fixture.guard.tick(context.Background())
	status := fixture.guard.Status()
	if len(status.Warnings) == 0 || !strings.Contains(status.Warnings[0], "UNOBSERVED") {
		t.Fatalf("unobservable probe was not surfaced in status warnings: %+v", status)
	}
	fixture.advance(2 * time.Minute)
	fixture.guard.tick(context.Background())
	status = fixture.guard.Status()
	if status.Failures != 0 {
		t.Fatalf("probe visibility limit was counted as a failure: %+v", status)
	}
	if status.State != mitigationStateStable {
		t.Fatalf("mitigation state = %q, want %q: %+v", status.State, mitigationStateStable, status)
	}
	if got := fixture.core.get("kernel.unprivileged_userns_clone"); got != "0" {
		t.Fatalf("mitigation was reverted by an unobservable probe: %q", got)
	}
}

// TestMitigationGuardHoldsAuxiliaryControls pins the multi-CVE gap: the primary probation record
// owns the user-namespace switch, while MPTCP is adopted as an actively re-asserted auxiliary
// control instead of being left to a static sysctl.d file.
func TestMitigationGuardHoldsAuxiliaryControls(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, false)
	fixture.core.set("net.mptcp.enabled", "1")
	target, ok := mitigationTargetFor("mptcp-enabled")
	if !ok {
		t.Fatal("mptcp target missing")
	}
	fixture.guard.mu.Lock()
	err := fixture.guard.adoptAuxiliaryTargetLocked(target, "test auxiliary")
	fixture.guard.mu.Unlock()
	if err != nil {
		t.Fatalf("adopt auxiliary: %v", err)
	}
	if got := fixture.core.get("net.mptcp.enabled"); got != "0" {
		t.Fatalf("auxiliary MPTCP value = %q, want 0", got)
	}
	status := fixture.guard.Status()
	if len(status.Auxiliary) != 1 || status.Auxiliary[0].Key != "net.mptcp.enabled" || status.Auxiliary[0].Current != "0" {
		t.Fatalf("auxiliary status = %+v", status.Auxiliary)
	}
	fixture.core.set("net.mptcp.enabled", "1")
	fixture.guard.assertAuxiliary()
	if got := fixture.core.get("net.mptcp.enabled"); got != "0" {
		t.Fatalf("auxiliary drift was not re-asserted: %q", got)
	}
}

// TestMitigationTargetIncludesMPTCP keeps the CVE-2026-98432 entry point actionable instead of
// leaving MPTCP as advice that no operator path can execute.
func TestMitigationTargetIncludesMPTCP(t *testing.T) {
	t.Parallel()
	target, ok := mitigationTargetFor("mptcp-enabled")
	if !ok {
		t.Fatal("mptcp-enabled has no managed mitigation target")
	}
	if target.key != "net.mptcp.enabled" || target.desired != "0" || target.control != "network.mptcp" {
		t.Fatalf("mptcp target = %+v", target)
	}
}

// TestMitigationGuardTickSurvivesRecordWithoutWatchUntil is the verification finding R5
// regression: a record in the "applying" phase (and a failed record) has no probation
// deadline yet, while an auxiliary control keeps the watcher alive. The tick must not
// dereference the nil WatchUntil and must not crash the control plane.
func TestMitigationGuardTickSurvivesRecordWithoutWatchUntil(t *testing.T) {
	t.Parallel()
	fixture := newGuardFixture(t, false)
	fixture.core.set("net.mptcp.enabled", "1")
	target, ok := mitigationTargetFor("mptcp-enabled")
	if !ok {
		t.Fatal("mptcp target missing")
	}
	fixture.guard.mu.Lock()
	err := fixture.guard.adoptAuxiliaryTargetLocked(target, "R5 auxiliary")
	fixture.guard.mu.Unlock()
	if err != nil {
		t.Fatalf("adopt auxiliary: %v", err)
	}
	fixture.guard.startWatcher() // the auxiliary watcher that also observes the primary record
	defer fixture.guard.Close()

	inject := func(state string) {
		t.Helper()
		fixture.guard.mu.Lock()
		fixture.guard.record = &mitigationRecord{status: MitigationStatus{
			State: state, Enabled: true, Control: "kernel.userns",
			Key: "kernel.unprivileged_userns_clone", Desired: "0", Previous: "1",
			PreviousSource: mitigationPreviousMeasured, Current: "1",
		}}
		fixture.guard.mu.Unlock()
	}

	// apply() sets "applying" before the probation deadline exists; a compare-set
	// failure in that state must be handled instead of panicking.
	inject(mitigationStateApplying)
	fixture.core.writeErr = errors.New("compare-set refused")
	if stop := fixture.guard.tick(context.Background()); stop {
		t.Fatal("the watcher stopped while an auxiliary control is still held")
	}
	fixture.core.writeErr = nil

	// A failed record has no probation deadline either.
	inject(mitigationStateFailed)
	if stop := fixture.guard.tick(context.Background()); stop {
		t.Fatal("the watcher stopped on a failed record while an auxiliary control is held")
	}
	if len(fixture.guard.Status().Auxiliary) != 1 {
		t.Fatal("the auxiliary control was lost while handling the nil deadline")
	}

	// A watching record with a missing deadline is closed safely (treated as expired
	// probation) instead of being dereferenced.
	inject(mitigationStateWatching)
	if stop := fixture.guard.tick(context.Background()); stop {
		t.Fatal("the watcher stopped on a watching record without a deadline")
	}
	if fixture.guard.Status().State != mitigationStateStable {
		t.Fatalf("state after a deadline-less probation = %q, want %q",
			fixture.guard.Status().State, mitigationStateStable)
	}
}
