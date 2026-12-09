// STATUS: DIAMANT VGT SUPREME
package main

// AP F (6.4.1): TTFA regression guard. The kernel event drains must stay at
// 100 ms (CrossView 200 ms) so a kernel-side deny reaches the XDR decision
// window inside the HardRed TTFA budget. The slower status/report cadences stay
// untouched so the faster drain cannot turn into status-query flooding.

import (
	"testing"
	"time"
)

func TestTTFADrainCadencesAreBounded(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		got  time.Duration
		want time.Duration
	}{
		"titan_exec":   {titanExecDrainInterval, 100 * time.Millisecond},
		"bpf_guard":    {bpfGuardDrainInterval, 100 * time.Millisecond},
		"kernel_hooks": {kernelHooksDrainInterval, 100 * time.Millisecond},
		"cross_view":   {crossViewDrainInterval, 200 * time.Millisecond},
	}
	for name, testCase := range cases {
		if testCase.got != testCase.want {
			t.Fatalf("%s drain cadence = %s, want %s", name, testCase.got, testCase.want)
		}
		if testCase.got <= 0 || testCase.got > 250*time.Millisecond {
			t.Fatalf("%s drain cadence %s is outside the TTFA budget", name, testCase.got)
		}
	}
}

func TestTTFAStatusCadencesStaySlow(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		got   time.Duration
		lower time.Duration
	}{
		"titan_exec_health": {titanExecHealthInterval, 5 * time.Second},
		"bpf_guard_status":  {bpfGuardStatusInterval, 5 * time.Second},
		"kernel_hooks":      {kernelHooksStatusInterval, 5 * time.Second},
		"cross_view":        {crossViewStatusInterval, 15 * time.Second},
	}
	for name, testCase := range cases {
		if testCase.got < testCase.lower {
			t.Fatalf("%s status cadence = %s, must stay >= %s", name, testCase.got, testCase.lower)
		}
	}
}

func TestTTFADrainBackoffRemainsSane(t *testing.T) {
	t.Parallel()
	if titanExecDrainBackoff <= titanExecDrainInterval {
		t.Fatalf("titan exec backoff %s must exceed the drain cadence %s",
			titanExecDrainBackoff, titanExecDrainInterval)
	}
}
