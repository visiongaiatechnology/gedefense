// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Welle 3D-5 (S4f) root-side pins for the Lockdown extraction. The port
// assertions are compile-time; the alias/error/constant checks pin the pure
// facade in lockdown_compat.go. No production compatibility wrapper for *State
// lives there: the only State change is the additive EvidenceLedgerPresent.

import (
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/lockdown"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

var (
	_ lockdown.StatePort           = (*State)(nil)
	_ lockdown.CellConfiner        = cellGuardConfiner{}
	_ lockdown.TransactionReverser = (*TransactionEngine)(nil)
	_ lockdown.ParserCellsSource   = (*ParserCellManager)(nil)
	_ statecore.CellsSource        = (*GaiaCellsAdapter)(nil)
)

func TestLockdownCompatAliasesPortsAndErrors(t *testing.T) {
	t.Parallel()
	aliasPairs := []struct {
		name string
		got  any
		want any
	}{
		{"LockdownEngine", (*LockdownEngine)(nil), (*lockdown.LockdownEngine)(nil)},
		{"LockdownEngineConfig", (*LockdownEngineConfig)(nil), (*lockdown.LockdownEngineConfig)(nil)},
		{"LockdownPorts", (*LockdownPorts)(nil), (*lockdown.Ports)(nil)},
		{"CellConfiner", (*CellConfiner)(nil), (*lockdown.CellConfiner)(nil)},
		{"lockdownTriggerCandidate", (*lockdownTriggerCandidate)(nil), (*lockdown.TriggerCandidate)(nil)},
	}
	for _, pair := range aliasPairs {
		if got, want := reflect.TypeOf(pair.got), reflect.TypeOf(pair.want); got != want {
			t.Errorf("%s alias identity drifted: got %v, want %v", pair.name, got, want)
		}
	}
	errorPairs := []struct {
		name string
		got  error
		want error
	}{
		{"errLockdownDisabled", errLockdownDisabled, lockdown.ErrLockdownDisabled},
		{"errLockdownLatched", errLockdownLatched, lockdown.ErrLockdownLatched},
		{"errLockdownNotLatched", errLockdownNotLatched, lockdown.ErrLockdownNotLatched},
		{"errLockdownBusy", errLockdownBusy, lockdown.ErrLockdownBusy},
		{"errLockdownEpochMismatch", errLockdownEpochMismatch, lockdown.ErrLockdownEpochMismatch},
		{"errLockdownCoreUnavailable", errLockdownCoreUnavailable, lockdown.ErrLockdownCoreUnavailable},
		{"errLockdownCapabilityMiss", errLockdownCapabilityMiss, lockdown.ErrLockdownCapabilityMiss},
		{"errLockdownCooldown", errLockdownCooldown, lockdown.ErrLockdownCooldown},
		{"errLockdownSourcesPending", errLockdownSourcesPending, lockdown.ErrLockdownSourcesPending},
	}
	for _, pair := range errorPairs {
		if !errors.Is(pair.got, pair.want) || !errors.Is(pair.want, pair.got) {
			t.Errorf("%s error identity drifted: got %v, want %v", pair.name, pair.got, pair.want)
		}
	}
	bootPairs := []struct {
		name string
		got  string
		want string
	}{
		{"bootTrustStatusVerified", bootTrustStatusVerified, lockdown.BootTrustStatusVerified},
		{"bootTrustStatusObserve", bootTrustStatusObserve, lockdown.BootTrustStatusObserve},
		{"bootTrustStatusNotSupported", bootTrustStatusNotSupported, lockdown.BootTrustStatusNotSupported},
	}
	for _, pair := range bootPairs {
		if pair.got != pair.want {
			t.Errorf("%s mirror drifted: got %q, want %q", pair.name, pair.got, pair.want)
		}
	}
	if bootTrustStatusVerified != "VERIFIED" || bootTrustStatusObserve != "OBSERVE" || bootTrustStatusNotSupported != "NOT_SUPPORTED" {
		t.Fatalf("boot-trust compatibility constants lost their historical values: %q %q %q",
			bootTrustStatusVerified, bootTrustStatusObserve, bootTrustStatusNotSupported)
	}
	if got, want := lockdownFingerprint("witness", "fp-1"), lockdown.Fingerprint("witness", "fp-1"); got != want || got == "" {
		t.Fatalf("lockdownFingerprint wrapper drifted: got %q, want %q", got, want)
	}
}

// TestEvidenceLedgerPresentIsDynamicAndNilSafe pins E1: presence is a live
// question, not a snapshot, and a nil *State is false instead of a panic.
func TestEvidenceLedgerPresentIsDynamicAndNilSafe(t *testing.T) {
	t.Parallel()
	var nilState *State
	if nilState.EvidenceLedgerPresent() {
		t.Fatal("a nil *State reported an evidence ledger")
	}
	state := NewState("test", defaultConfig())
	if state.EvidenceLedgerPresent() {
		t.Fatal("a fresh State without a ledger reported presence")
	}
	dir := t.TempDir()
	ledger, err := NewEvidenceLedger(
		filepath.Join(dir, "evidence.jsonl"), filepath.Join(dir, "evidence.ed25519"),
		"", "test-node", 4<<20,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	if !state.EvidenceLedgerPresent() {
		t.Fatal("an attached evidence ledger was not reported as present")
	}
	// Detaching after construction must flip the next call, not a cached bool.
	state.mu.Lock()
	state.evidence = nil
	state.mu.Unlock()
	if state.EvidenceLedgerPresent() {
		t.Fatal("a detached evidence ledger was still reported as present")
	}
}
