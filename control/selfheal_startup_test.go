// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7) regression tests for the startup self-block heal.
//
// These tests do not call t.Parallel(): they pin the process-wide host address
// source through withSelfIPAddrsForTest, which is only race-free while no
// other test is running.
package main

import (
	"errors"
	"net"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// selfHealTestAddr builds a net.Addr fixture with the canonical address width
// (4 bytes for IPv4, 16 bytes for IPv6) the OS address table reports.
func selfHealTestAddr(raw string) net.Addr {
	ip := net.ParseIP(raw)
	if ip == nil {
		panic("invalid test IP: " + raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}
}

// selfHealCoreStub models the parts of the privileged core that matter for the
// startup flow: ADD refuses reserved/private/loopback targets the way
// parse_target does, CONTAIN_ADD/CONTAIN_DEL accepts private hosts but refuses
// loopback and broad prefixes the way parse_containment_target does. That is
// exactly the asymmetry that turned a persisted 192.168.x.x self-block into a
// permanent degraded/unverified startup.
type selfHealCoreStub struct {
	mu               sync.Mutex
	added            []string
	containAdded     []string
	containDeleted   []string
	deleted          []string
	containDeleteErr error
	rejectContainDel map[string]bool
}

func selfHealCoreRefusesReserved(target string) bool {
	ip, _, err := net.ParseCIDR(target)
	if err != nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

// selfHealContainmentRefuses target models parse_containment_target: private
// LAN addresses are accepted, loopback/link-local/multicast and broad prefixes
// (v4 < /24, v6 < /64) are refused.
func selfHealContainmentRefuses(target string) bool {
	ip, network, err := net.ParseCIDR(target)
	if err != nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	ones, bits := network.Mask.Size()
	return (bits == 32 && ones < 24) || (bits == 128 && ones < 64)
}

func (c *selfHealCoreStub) Add(target string) error {
	if selfHealCoreRefusesReserved(target) {
		return errors.New("core rejected command: request rejected")
	}
	c.mu.Lock()
	c.added = append(c.added, target)
	c.mu.Unlock()
	return nil
}

func (c *selfHealCoreStub) ContainAdd(target string) error {
	if selfHealContainmentRefuses(target) {
		return errors.New("core rejected command: request rejected")
	}
	c.mu.Lock()
	c.containAdded = append(c.containAdded, target)
	c.mu.Unlock()
	return nil
}

func (c *selfHealCoreStub) ContainDelete(target string) error {
	c.mu.Lock()
	c.containDeleted = append(c.containDeleted, target)
	err := c.containDeleteErr
	c.mu.Unlock()
	if err != nil {
		return err
	}
	c.mu.Lock()
	rejected := c.rejectContainDel[target]
	c.mu.Unlock()
	if rejected {
		return errors.New("core rejected command: request rejected")
	}
	if selfHealContainmentRefuses(target) {
		return errors.New("core rejected command: request rejected")
	}
	return nil
}

func (c *selfHealCoreStub) Delete(target string) error {
	c.mu.Lock()
	c.deleted = append(c.deleted, target)
	c.mu.Unlock()
	if selfHealCoreRefusesReserved(target) {
		return errors.New("core rejected command: request rejected")
	}
	return nil
}

func (c *selfHealCoreStub) ClearBlocklist() error       { return nil }
func (c *selfHealCoreStub) VerifyBlocklistEmpty() error { return nil }

func (c *selfHealCoreStub) snapshotCalls() (added, containAdded, containDeleted, deleted []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.added...),
		append([]string(nil), c.containAdded...),
		append([]string(nil), c.containDeleted...),
		append([]string(nil), c.deleted...)
}

func (c *selfHealCoreStub) setContainDeleteErr(err error) {
	c.mu.Lock()
	c.containDeleteErr = err
	c.mu.Unlock()
}

func (c *selfHealCoreStub) rejectContainDelete(targets ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.rejectContainDel == nil {
		c.rejectContainDel = make(map[string]bool, len(targets))
	}
	for _, target := range targets {
		c.rejectContainDel[target] = true
	}
}

// newSelfHealStartupFixture builds the same armed state the release tests use,
// with a core stub that rejects private targets on ADD and a policy store that
// can persist and reload real signed block lists.
func newSelfHealStartupFixture(t *testing.T) (Config, *State, *PolicyStore, *ReleaseController, *selfHealCoreStub) {
	t.Helper()
	dir := t.TempDir()
	cfg := defaultConfig()
	cfg.Policy.StorageKeyFile = ""
	cfg.Node.Name = "selfheal-test"
	cfg.Defense.Allowlist = []string{"192.0.2.10/32"}
	cfg.Release.MinimumObserveSeconds = 0
	cfg.Release.MinimumCanarySeconds = 0
	cfg.Release.EmergencyStopFile = filepath.Join(dir, "EMERGENCY_STOP")
	cfg.Policy.StateFile = filepath.Join(dir, "policy.json")
	cfg.Policy.SigningKeyFile = filepath.Join(dir, "policy.key")
	cfg.Policy.PublicKeyFile = filepath.Join(dir, "policy.pub")

	state := NewState("6.4.5-test", cfg)
	verifiedAt := time.Now().UTC()
	state.SetSensorCoverage(SensorCoverage{
		Name: "xdp_ingress", Layer: LayerIngressNetwork, Status: CoverageOnline, Required: true,
		LastOK: &verifiedAt, SelfTest: "pass", CoverageReason: "verified startup self-heal ingress fixture",
	})
	state.SetCore(true, "native")
	state.SetAllowlistReady(true)
	state.UpdateXDRScan(1, 0, state.started, false, "", 1)

	policy, err := NewPolicyStore(cfg.Policy)
	if err != nil {
		t.Fatal(err)
	}
	state.SetPolicyStatus(policy.Status())
	core := &selfHealCoreStub{}
	release := NewReleaseController(cfg, state, core, policy, nil)
	return cfg, state, policy, release, core
}

func addPersistedBlock(t *testing.T, state *State, cfg Config, target, reason, source string, enforced bool) {
	t.Helper()
	if _, err := state.AddBlockAt(target, reason, source, 24*time.Hour, enforced, cfg.Defense.MaxBlockEntries, time.Now().UTC()); err != nil {
		t.Fatalf("AddBlockAt(%s): %v", target, err)
	}
}

func selfHealEventsOfKind(state *State, kind string) []Event {
	var out []Event
	for _, event := range state.Snapshot().Events {
		if event.Kind == kind {
			out = append(out, event)
		}
	}
	return out
}

func blockTargets(blocks []BlockEntry) []string {
	out := make([]string, 0, len(blocks))
	for _, block := range blocks {
		out = append(out, block.Target)
	}
	slices.Sort(out)
	return out
}

// TestStartupSelfHealRemovesPersistedSelfBlocksAndRestoresVerifiedEnforcement
// is the GF-004 recovery regression: a persisted block on the host's own IPv4
// or IPv6 interface address, or on IPv4/IPv6 loopback, is removed with a
// kernel-confirmed deletion and a KINETIC.SELF_BLOCK_HEALED audit event before
// the release verifies the remaining policy. A foreign block stays, the policy
// on disk drops the self-block, and the startup self-check can re-arm the
// verified enforcement instead of remaining stuck degraded/unverified.
func TestStartupSelfHealRemovesPersistedSelfBlocksAndRestoresVerifiedEnforcement(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{
		selfHealTestAddr("192.168.56.102"),
		selfHealTestAddr("fd00:77::7"),
	}, nil)
	cfg, state, policy, release, core := newSelfHealStartupFixture(t)

	selfTargets := []string{"192.168.56.102/32", "127.0.0.1/32", "::1/128", "fd00:77::7/128"}
	foreignTarget := "203.0.113.77/32"
	foreignPrivateTarget := "192.168.56.101/32"
	addPersistedBlock(t, state, cfg, selfTargets[0], "HTTP L7 WAF blocked POST /wp-cron.php (5 block(s) in 5m)", "kinetic", true)
	addPersistedBlock(t, state, cfg, selfTargets[1], "loopback self-block persisted from the previous run", "manual", true)
	addPersistedBlock(t, state, cfg, selfTargets[2], "IPv6 loopback self-block persisted from the previous run", "xdr", true)
	addPersistedBlock(t, state, cfg, selfTargets[3], "IPv6 interface self-block persisted from the previous run", "kinetic", true)
	addPersistedBlock(t, state, cfg, foreignTarget, "Portscan detected: 64 distinct ports probed", "kinetic", false)
	addPersistedBlock(t, state, cfg, foreignPrivateTarget, "Portscan detected: LAN attacker block", "kinetic", false)

	// Persist and reload the signed document so the fixture really starts from
	// persisted blocks, not from in-memory entries.
	if err := policy.Persist(cfg.Node.Name, "enforce", "observe", state.BlocksSnapshot()); err != nil {
		t.Fatalf("persist startup policy: %v", err)
	}
	persisted, err := policy.Load()
	if err != nil {
		t.Fatalf("reload startup policy: %v", err)
	}
	if got := blockTargets(persisted.Blocks); len(got) != 6 {
		t.Fatalf("persisted fixture blocks=%v, want 6", got)
	}
	// Mirror main_wire.go: a restart imports the persisted blocks as unenforced
	// and lets the release controller establish the kernel state from them.
	for _, block := range state.BlocksSnapshot() {
		state.RemoveBlockByID(block.ID)
	}
	imported := make([]BlockEntry, 0, len(persisted.Blocks))
	for _, block := range persisted.Blocks {
		block.Enforced = false
		imported = append(imported, block)
	}
	if count := state.ImportBlocks(imported, time.Now().UTC(), cfg.Defense.MaxBlockEntries); count != 6 {
		t.Fatalf("imported %d persisted blocks, want 6", count)
	}

	if err := release.InitializeStartup("enforce", true); err != nil {
		t.Fatalf("startup after persisted self-blocks failed: %v", err)
	}

	wantForeign := []string{foreignPrivateTarget, foreignTarget}
	if got := blockTargets(state.BlocksSnapshot()); !slices.Equal(got, wantForeign) {
		t.Fatalf("blocks after startup self-heal=%v, want only foreign %v", got, wantForeign)
	}
	for _, target := range selfTargets {
		if _, exists := state.BlockByTarget(target); exists {
			t.Fatalf("self-block %s survived the startup heal", target)
		}
	}
	for _, target := range wantForeign {
		foreign, exists := state.BlockByTarget(target)
		if !exists || !foreign.Enforced {
			t.Fatalf("foreign block %s was not retained and verified: %+v (exists=%t)", target, foreign, exists)
		}
	}

	added, containAdded, containDeleted, deleted := core.snapshotCalls()
	if !slices.Equal(added, []string{foreignTarget}) {
		t.Fatalf("kernel ADD calls=%v, want only the foreign block %s", added, foreignTarget)
	}
	// Automatic blocks are created through CONTAIN_ADD. The foreign LAN address
	// is refused by the indicator parser behind ADD and must be re-established
	// through the containment primitive instead of degrading the startup.
	if !slices.Equal(containAdded, []string{foreignPrivateTarget}) {
		t.Fatalf("kernel CONTAIN_ADD calls=%v, want only the foreign LAN block %s", containAdded, foreignPrivateTarget)
	}
	for _, target := range selfTargets {
		if slices.Contains(added, target) || slices.Contains(containAdded, target) {
			t.Fatalf("self-block %s was offered to the kernel retention path (ADD=%v CONTAIN_ADD=%v)", target, added, containAdded)
		}
		if !slices.Contains(containDeleted, target) {
			t.Fatalf("self-block %s was not kernel-deleted via containment: %v", target, containDeleted)
		}
	}
	// Loopback is refused by the containment parser and was cleaned via the
	// legacy DEL path; the interface addresses were removed by CONTAIN_DEL.
	for _, loopback := range []string{"127.0.0.1/32", "::1/128"} {
		if !slices.Contains(deleted, loopback) {
			t.Fatalf("loopback self-block %s was not tried through the legacy DEL path: %v", loopback, deleted)
		}
	}
	for _, target := range []string{"192.168.56.102/32", "fd00:77::7/128", foreignTarget, foreignPrivateTarget} {
		if slices.Contains(deleted, target) {
			t.Fatalf("unexpected legacy DEL for %s: %v", target, deleted)
		}
	}

	healedEvents := selfHealEventsOfKind(state, selfBlockHealedKind)
	if len(healedEvents) != len(selfTargets) {
		t.Fatalf("KINETIC.SELF_BLOCK_HEALED events=%d, want %d: %+v", len(healedEvents), len(selfTargets), healedEvents)
	}
	for _, target := range selfTargets {
		found := false
		for _, event := range healedEvents {
			if event.Target == target {
				found = true
				lowerMessage := strings.ToLower(event.Message)
				if !strings.Contains(lowerMessage, "self-heal") || !strings.Contains(lowerMessage, "loopback") && !strings.Contains(lowerMessage, "local") {
					t.Fatalf("audit event for %s lacks the heal context: %q", target, event.Message)
				}
			}
		}
		if !found {
			t.Fatalf("no KINETIC.SELF_BLOCK_HEALED audit event for %s", target)
		}
	}
	if skipped := selfHealEventsOfKind(state, selfBlockHealSkippedKind); len(skipped) != 0 {
		t.Fatalf("unexpected skipped-heal events: %+v", skipped)
	}

	status := release.Status()
	if status.Phase != ReleasePhaseDegraded || !status.FailSafeVerified || status.KernelPolicyState != "verified-enforce" {
		t.Fatalf("startup retention is not verified-enforce: %+v", status)
	}
	for _, blocker := range status.Blockers {
		if strings.Contains(blocker, "kernel policy state is not verified") {
			t.Fatalf("self-heal left the kernel-policy blocker in place: %v", status.Blockers)
		}
	}

	// The startup self-check re-arms the already-qualified host once every
	// module verifies. With the self-block healed, no verified-enforcement or
	// policy blocker remains, so the platform reaches enforce instead of
	// staying degraded forever.
	rearmed, err := release.ReArmVerified("startup self-check verified every module")
	if err != nil {
		t.Fatalf("ReArmVerified after self-heal failed: %v", err)
	}
	if rearmed.Phase != ReleasePhaseEnforce || rearmed.KernelPolicyState != "verified-enforce" || !rearmed.FailSafeVerified {
		t.Fatalf("self-heal did not allow verified re-arm: %+v", rearmed)
	}
	addedAfterRearm, containAddedAfterRearm, _, _ := core.snapshotCalls()
	for _, list := range [][]string{addedAfterRearm, containAddedAfterRearm} {
		for _, target := range list {
			if !slices.Contains(wantForeign, target) {
				t.Fatalf("re-arm re-added non-foreign block %s: ADD=%v CONTAIN_ADD=%v", target, addedAfterRearm, containAddedAfterRearm)
			}
		}
	}

	finalPolicy, err := policy.Load()
	if err != nil {
		t.Fatalf("load persisted policy after self-heal: %v", err)
	}
	if got := blockTargets(finalPolicy.Blocks); !slices.Equal(got, wantForeign) {
		t.Fatalf("persisted policy still carries a self-block: %v", got)
	}
	if finalPolicy.Enforcement != "enforce" {
		t.Fatalf("persisted enforcement=%q, want enforce", finalPolicy.Enforcement)
	}
}

// TestStartupSelfHealLeavesForeignPrivateBlockUntouched proves the heal is
// scoped strictly to host-self targets: a foreign private address in the same
// LAN is neither deleted from the kernel nor removed from state.
func TestStartupSelfHealLeavesForeignPrivateBlockUntouched(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	cfg, state, _, _, core := newSelfHealStartupFixture(t)

	addPersistedBlock(t, state, cfg, "192.168.56.102/32", "self-block", "kinetic", true)
	addPersistedBlock(t, state, cfg, "192.168.56.101/32", "foreign LAN attacker block", "kinetic", true)
	addPersistedBlock(t, state, cfg, "203.0.113.77/32", "foreign public attacker block", "kinetic", true)

	healed, err := healPersistedSelfBlocks(state, core, time.Now().UTC())
	if err != nil {
		t.Fatalf("self-heal returned an unexpected error: %v", err)
	}
	if len(healed) != 1 || healed[0].Target != "192.168.56.102/32" {
		t.Fatalf("healed=%v, want only the host-self 192.168.56.102/32", healed)
	}
	want := []string{"192.168.56.101/32", "203.0.113.77/32"}
	if got := blockTargets(state.BlocksSnapshot()); !slices.Equal(got, want) {
		t.Fatalf("remaining blocks=%v, want %v", got, want)
	}
	added, containAdded, containDeleted, deleted := core.snapshotCalls()
	for _, list := range [][]string{added, containAdded, containDeleted, deleted} {
		for _, target := range list {
			if target != "192.168.56.102/32" {
				t.Fatalf("foreign block %s was touched by the self-heal: added=%v containDeleted=%v deleted=%v", target, added, containDeleted, deleted)
			}
		}
	}
}

// TestStartupSelfHealRemovesSelfBlockInObserveIntent: the heal runs before the
// policy-intent branch, so a persisted self-block is also removed from state and
// the re-signed observe policy when enforcement was not requested. Leaving it
// behind would make the next enforce transition fail on an unenforceable target.
func TestStartupSelfHealRemovesSelfBlockInObserveIntent(t *testing.T) {
	withSelfIPAddrsForTest(t, []net.Addr{selfHealTestAddr("192.168.56.102")}, nil)
	cfg, state, policy, release, _ := newSelfHealStartupFixture(t)
	addPersistedBlock(t, state, cfg, "192.168.56.102/32", "persisted wp-cron self-block", "kinetic", true)
	addPersistedBlock(t, state, cfg, "203.0.113.77/32", "foreign public attacker block", "kinetic", false)

	if err := release.InitializeStartup("observe", true); err != nil {
		t.Fatalf("observe startup with a persisted self-block failed: %v", err)
	}
	if _, exists := state.BlockByTarget("192.168.56.102/32"); exists {
		t.Fatal("observe-intent startup persisted the self-block")
	}
	if _, exists := state.BlockByTarget("203.0.113.77/32"); !exists {
		t.Fatal("observe-intent startup dropped a foreign block")
	}
	if status := release.Status(); status.Phase != ReleasePhaseObserve || status.KernelPolicyState != "verified-empty" || !status.FailSafeVerified {
		t.Fatalf("unexpected observe startup status: %+v", status)
	}
	if len(selfHealEventsOfKind(state, selfBlockHealedKind)) != 1 {
		t.Fatalf("expected one KINETIC.SELF_BLOCK_HEALED event, got %+v", selfHealEventsOfKind(state, selfBlockHealedKind))
	}
	persisted, err := policy.Load()
	if err != nil {
		t.Fatalf("reload observe policy: %v", err)
	}
	if got := blockTargets(persisted.Blocks); !slices.Equal(got, []string{"203.0.113.77/32"}) {
		t.Fatalf("observe policy still carries the self-block: %v", got)
	}
}
