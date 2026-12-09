// STATUS: DIAMANT VGT SUPREME
package main

// AP3 (2026-12-09): the operator-facing Titan reason labels for the UNTRUSTED
// mode grounds 11..13. A decoded kernel reason must never fall through to
// UNKNOWN, especially for panel binaries owned by non-root service accounts.

import "testing"

func TestTitanExecReasonNamesCoverUntrustedModeGrounds(t *testing.T) {
	cases := map[uint8]string{
		titanExecReasonNone:          "NONE",
		titanExecReasonUnlinked:      "UNLINKED",
		titanExecReasonTmpfs:         "TMPFS",
		titanExecReasonMemfd:         "MEMFD",
		titanExecReasonNotAllowlist:  "NOT_ALLOWLISTED",
		titanExecReasonWX:            "WX",
		titanExecReasonAnonNoJit:     "ANON_NO_JIT",
		titanExecReasonReadFailure:   "READ_FAILURE",
		titanExecReasonStateNotRdy:   "STATE_NOT_READY",
		titanExecReasonCtimeMismatch: "CTIME_MISMATCH",
		titanExecReasonFSHard:        "FS_HARD",
		titanExecReasonUntrustedPath: "UNTRUSTED_PATH",
		titanExecReasonNonRootOwner:  "NON_ROOT_OWNER",
		titanExecReasonWorldWritable: "WORLD_WRITABLE_PATH",
	}
	for reason, want := range cases {
		if got := titanExecReasonName(reason); got != want {
			t.Fatalf("reason %d = %q, want %q", reason, got, want)
		}
	}
	if titanExecReasonMax != titanExecReasonWorldWritable {
		t.Fatalf("reason max = %d, want world-writable ground", titanExecReasonMax)
	}
	if got := titanExecReasonName(titanExecReasonMax + 1); got != "UNKNOWN" {
		t.Fatalf("out-of-range reason = %q, want UNKNOWN", got)
	}
}
