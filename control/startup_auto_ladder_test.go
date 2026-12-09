// STATUS: DIAMANT VGT SUPREME
package main

// P0 (2026-12-08): regression tests for the automatic kernel-change canary
// ladder. The incident case is a nightly reboot into a new kernel: the host
// qualification must not force an operator click, but it also must not bypass
// the visible Observe -> Canary -> Enforce gates.

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestKernelOnlyHostChangeClassification(t *testing.T) {
	t.Parallel()
	base := func(kernel, node, iface string) startupIdentity {
		return startupIdentity{
			Host:    "kernel=" + kernel + "; node=" + node + "; interface=" + iface,
			Release: "6.4.1",
		}
	}
	cases := []struct {
		name    string
		stored  startupIdentity
		current startupIdentity
		want    bool
	}{
		{"changed kernel only", base("7.0.0-43-generic", "vgt", "ens6"), base("7.0.0-44-generic", "vgt", "ens6"), true},
		{"changed node", base("7.0.0-43-generic", "vgt", "ens6"), base("7.0.0-44-generic", "vgt-clone", "ens6"), false},
		{"changed interface", base("7.0.0-43-generic", "vgt", "ens6"), base("7.0.0-44-generic", "vgt", "ens3"), false},
		{"same kernel", base("7.0.0-44-generic", "vgt", "ens6"), base("7.0.0-44-generic", "vgt", "ens6"), false},
		{"unknown current", base("7.0.0-43-generic", "vgt", "ens6"), startupIdentity{}, false},
		{"unknown stored", startupIdentity{}, base("7.0.0-44-generic", "vgt", "ens6"), false},
		{"missing interface", base("7.0.0-43-generic", "vgt", ""), base("7.0.0-44-generic", "vgt", ""), false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := kernelOnlyHostChange(tc.stored, tc.current); got != tc.want {
				t.Fatalf("kernelOnlyHostChange = %t, want %t (stored=%+v current=%+v)", got, tc.want, tc.stored, tc.current)
			}
		})
	}
}

func TestKernelOnlyLadderEligibilityRequiresVerifiedRetainedEnforcement(t *testing.T) {
	t.Parallel()
	current := startupIdentity{Host: "kernel=7.0.0-44; node=vgt; interface=ens6", Release: "6.4.1"}
	verified := ReleaseStatus{Phase: ReleasePhaseDegraded, KernelPolicyState: "verified-enforce", FailSafeVerified: true}
	if !kernelOnlyLadderEligible(func() ReleaseStatus { return verified }, current) {
		t.Fatal("a verified retained-enforcement degraded state was not eligible")
	}
	for name, mutate := range map[string]func(*ReleaseStatus){
		"emergency stop":       func(s *ReleaseStatus) { s.EmergencyStop = true },
		"observe phase":        func(s *ReleaseStatus) { s.Phase = ReleasePhaseObserve },
		"unverified kernel":    func(s *ReleaseStatus) { s.KernelPolicyState = "unverified" },
		"fail-safe unverified": func(s *ReleaseStatus) { s.FailSafeVerified = false },
		"blocker":              func(s *ReleaseStatus) { s.Blockers = []string{"XDR is degraded"} },
		"quarantine":           func(s *ReleaseStatus) { s.PolicyQuarantined = true },
	} {
		status := verified
		mutate(&status)
		if kernelOnlyLadderEligible(func() ReleaseStatus { return status }, current) {
			t.Fatalf("%s was eligible for the automatic ladder", name)
		}
	}
	if kernelOnlyLadderEligible(func() ReleaseStatus { return verified }, startupIdentity{}) {
		t.Fatal("an unknown host was eligible for the automatic ladder")
	}
}

func TestRunKernelOnlyAutoLadderPromotesThroughCanaryToEnforce(t *testing.T) {
	t.Parallel()
	current := startupIdentity{Host: "kernel=7.0.0-44; node=vgt; interface=ens6", Release: "6.4.1"}
	dir := t.TempDir()
	var (
		mu          sync.Mutex
		transitions []string
	)
	status := ReleaseStatus{Phase: ReleasePhaseDegraded, KernelPolicyState: "verified-enforce", FailSafeVerified: true}
	supervisor := &StartupSupervisor{
		now:         func() time.Time { return time.Unix(1_800_000_000, 0).UTC() },
		qualifyPath: filepath.Join(dir, "release-qualification.json"),
		modules: []startupModule{
			{name: "always_ok", blocking: true, probe: func(context.Context) error { return nil }},
		},
		status: func() ReleaseStatus { return status },
		readiness: func(target string) (ReleaseReadiness, error) {
			return ReleaseReadiness{Target: target, Ready: true, CurrentPhase: status.Phase}, nil
		},
		transition: func(target, confirmation, reason string) (ReleaseStatus, error) {
			mu.Lock()
			transitions = append(transitions, target+":"+confirmation)
			mu.Unlock()
			switch target {
			case ReleasePhaseCanary:
				status.Phase = ReleasePhaseCanary
			case ReleasePhaseEnforce:
				status.Phase = ReleasePhaseEnforce
			}
			return status, nil
		},
	}
	if err := supervisor.runKernelOnlyAutoLadder(context.Background(), current, "kernel changed"); err != nil {
		t.Fatalf("automatic ladder failed: %v", err)
	}
	mu.Lock()
	got := append([]string(nil), transitions...)
	mu.Unlock()
	want := []string{"canary:PROMOTE:CANARY", "enforce:PROMOTE:ENFORCE"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("transitions = %v, want %v", got, want)
	}
	if !supervisor.lastArm.Equal(time.Unix(1_800_000_000, 0).UTC()) {
		t.Fatalf("lastArm = %v, want the test clock", supervisor.lastArm)
	}
	if _, err := os.Stat(supervisor.qualifyPath); err != nil {
		t.Fatalf("automatic ladder did not persist the new host qualification: %v", err)
	}
}

func TestRunKernelOnlyAutoLadderStopsOnSelfCheckFailure(t *testing.T) {
	t.Parallel()
	current := startupIdentity{Host: "kernel=7.0.0-44; node=vgt; interface=ens6", Release: "6.4.1"}
	status := ReleaseStatus{Phase: ReleasePhaseDegraded, KernelPolicyState: "verified-enforce", FailSafeVerified: true}
	var transitions int
	supervisor := &StartupSupervisor{
		now:    func() time.Time { return time.Unix(1_800_000_000, 0).UTC() },
		status: func() ReleaseStatus { return status },
		modules: []startupModule{
			{name: "broken", blocking: true, probe: func(context.Context) error { return os.ErrNotExist }},
		},
		readiness: func(target string) (ReleaseReadiness, error) {
			return ReleaseReadiness{Target: target, Ready: true}, nil
		},
		transition: func(target, confirmation, reason string) (ReleaseStatus, error) {
			transitions++
			return status, nil
		},
	}
	if err := supervisor.runKernelOnlyAutoLadder(context.Background(), current, "kernel changed"); err == nil {
		t.Fatal("a failing self-check did not stop the automatic ladder")
	}
	if transitions != 0 {
		t.Fatalf("automatic ladder promoted despite a failing self-check: %d transition(s)", transitions)
	}
}
