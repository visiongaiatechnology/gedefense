// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7): fail-closed and containment-guard regressions for the
// startup self-block heal. The positive startup/recovery cases live in
// selfheal_startup_test.go; both files share the fixture and core stub there.
//
// These tests do not call t.Parallel(): they pin the process-wide host address
// source through withSelfIPAddrsForTest, which is only race-free while no
// other test is running.
package main

import (
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestStartupSelfHealFailsClosedWhenKernelRemovalUnconfirmed: an unconfirmed
// kernel deletion must keep the self-block in state and the release degraded
// and unverified. Dropping the only record while the kernel may still enforce
// it would report protection state nobody verified.
func TestStartupSelfHealFailsClosedWhenKernelRemovalUnconfirmed(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	cfg, state, _, release, core := newSelfHealStartupFixture(t)
	addPersistedBlock(t, state, cfg, "192.168.56.102/32", "HTTP L7 WAF blocked POST /wp-cron.php (5 block(s) in 5m)", "kinetic", true)
	addPersistedBlock(t, state, cfg, "203.0.113.77/32", "Portscan detected: 64 distinct ports probed", "kinetic", false)
	core.setContainDeleteErr(errors.New("core unavailable: ipc timeout"))

	err := release.InitializeStartup("enforce", true)
	if err == nil {
		t.Fatal("startup succeeded although the kernel removal of a persisted self-block could not be confirmed")
	}
	if !strings.Contains(err.Error(), "self-block heal failed") {
		t.Fatalf("startup error does not name the failed self-block heal: %v", err)
	}
	if _, exists := state.BlockByTarget("192.168.56.102/32"); !exists {
		t.Fatal("self-block was dropped from state without a confirmed kernel removal")
	}
	status := release.Status()
	if status.Phase != ReleasePhaseDegraded || status.KernelPolicyState != "unverified" || status.FailSafeVerified {
		t.Fatalf("unconfirmed self-block heal did not fail closed: %+v", status)
	}
	if len(selfHealEventsOfKind(state, selfBlockHealedKind)) != 0 {
		t.Fatal("a KINETIC.SELF_BLOCK_HEALED event was emitted although the removal was not confirmed")
	}
	if len(selfHealEventsOfKind(state, selfBlockHealFailedKind)) == 0 {
		t.Fatal("missing KINETIC.SELF_BLOCK_HEAL_FAILED audit event")
	}
	added, _, _, _ := core.snapshotCalls()
	if len(added) != 0 {
		t.Fatalf("unverified startup still applied blocks to the kernel: %v", added)
	}
}

// TestStartupSelfHealLeavesBlocksWhenLocalAddressesUnknown: when the local
// address table cannot be established, "unknown" is not "self". Nothing is
// deleted, a warning is recorded, and the normal fail-closed retention still
// rejects the loopback target instead of pretending the kernel was verified.
func TestStartupSelfHealLeavesBlocksWhenLocalAddressesUnknown(t *testing.T) {
	withSelfIPAddrsForTest(t, nil, errors.New("address enumeration unavailable"))
	cfg, state, _, release, core := newSelfHealStartupFixture(t)
	addPersistedBlock(t, state, cfg, "192.168.56.102/32", "persisted host interface block", "kinetic", true)
	addPersistedBlock(t, state, cfg, "203.0.113.77/32", "foreign public attacker block", "kinetic", false)

	healed, err := healPersistedSelfBlocks(state, core, time.Now().UTC())
	if err != nil {
		t.Fatalf("self-heal with unknown local addresses returned an error: %v", err)
	}
	if len(healed) != 0 {
		t.Fatalf("blocks were healed without a usable local address set: %+v", healed)
	}
	if _, exists := state.BlockByTarget("192.168.56.102/32"); !exists {
		t.Fatal("host-address block was deleted while local address classification was unavailable")
	}
	added, containAdded, containDeleted, deleted := core.snapshotCalls()
	if len(added)+len(containAdded)+len(containDeleted)+len(deleted) != 0 {
		t.Fatalf("kernel was mutated with unknown local addresses: added=%v containAdded=%v containDeleted=%v deleted=%v", added, containAdded, containDeleted, deleted)
	}
	if len(selfHealEventsOfKind(state, selfBlockHealSkippedKind)) != 2 {
		t.Fatalf("expected one skip warning per persisted block, got %+v", selfHealEventsOfKind(state, selfBlockHealSkippedKind))
	}

	if err := release.InitializeStartup("enforce", true); err == nil {
		t.Fatal("startup verified enforcement although the local address classification was unavailable")
	}
	if status := release.Status(); status.KernelPolicyState != "unverified" || status.FailSafeVerified {
		t.Fatalf("unknown-address startup did not fail closed: %+v", status)
	}
	if _, exists := state.BlockByTarget("192.168.56.102/32"); !exists {
		t.Fatal("fail-closed startup removed the host-address block without classification")
	}
	// The containment fallback is only allowed for a positively classified
	// non-self target. With address enumeration unavailable, the host-address
	// block must not have been smuggled into the kernel through CONTAIN_ADD.
	_, containAddedAfterStartup, _, _ := core.snapshotCalls()
	if slices.Contains(containAddedAfterStartup, "192.168.56.102/32") {
		t.Fatalf("unknown-address startup used CONTAIN_ADD for a possible self-block: %v", containAddedAfterStartup)
	}
}

// TestStartupSelfHealFailsClosedOnContainmentRefusalForEligibleSelfBlock: a
// narrow, non-loopback host-self target can always be removed through
// CONTAIN_DEL. If the core refuses that well-formed command anyway (backend
// refusal, not a parser verdict on an impossible target), the heal must not
// assume the kernel rule is gone.
func TestStartupSelfHealFailsClosedOnContainmentRefusalForEligibleSelfBlock(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	cfg, state, _, release, core := newSelfHealStartupFixture(t)
	addPersistedBlock(t, state, cfg, "192.168.56.102/32", "HTTP L7 WAF blocked POST /wp-cron.php (5 block(s) in 5m)", "kinetic", true)
	core.rejectContainDelete("192.168.56.102/32")

	err := release.InitializeStartup("enforce", true)
	if err == nil {
		t.Fatal("startup treated a refused CONTAIN_DEL for an eligible self-block as confirmed removal")
	}
	if _, exists := state.BlockByTarget("192.168.56.102/32"); !exists {
		t.Fatal("self-block was dropped after an ambiguous containment refusal")
	}
	if status := release.Status(); status.KernelPolicyState != "unverified" || status.FailSafeVerified {
		t.Fatalf("ambiguous containment refusal did not fail closed: %+v", status)
	}
	_, _, _, deleted := core.snapshotCalls()
	if len(deleted) != 0 {
		t.Fatalf("legacy DEL was attempted for a containment-eligible target after its refusal: %v", deleted)
	}
	if len(selfHealEventsOfKind(state, selfBlockHealedKind)) != 0 {
		t.Fatal("a healed audit event was emitted after an ambiguous containment refusal")
	}
}

// TestAddPersistedBlockToKernelNeverUsesContainmentForSelfTarget: the ADD
// parser refuses private host addresses. Without the positive non-self check,
// the containment fallback would happily enforce the very self-block the
// startup heal just removed.
func TestAddPersistedBlockToKernelNeverUsesContainmentForSelfTarget(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	core := &selfHealCoreStub{}
	if err := addPersistedBlockToKernel(core, "192.168.56.102/32"); err == nil {
		t.Fatal("a self target was accepted by the persisted-block kernel apply path")
	}
	added, containAdded, _, _ := core.snapshotCalls()
	if len(added) != 0 || len(containAdded) != 0 {
		t.Fatalf("self target reached the kernel through ADD=%v or CONTAIN_ADD=%v", added, containAdded)
	}
	// A confirmed foreign LAN target is allowed through the containment
	// fallback, which is what re-establishes legitimate LAN attacker blocks.
	if err := addPersistedBlockToKernel(core, "192.168.56.101/32"); err != nil {
		t.Fatalf("foreign LAN target was not re-applied through containment: %v", err)
	}
	_, containAdded, _, _ = core.snapshotCalls()
	if !slices.Equal(containAdded, []string{"192.168.56.101/32"}) {
		t.Fatalf("foreign LAN target containment calls=%v", containAdded)
	}
}
