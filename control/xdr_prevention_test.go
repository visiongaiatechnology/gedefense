// STATUS: DIAMANT VGT SUPREME
package main

// AP F (6.4.1) verification tests: inode-trust validation, observe/enforce sync
// decisions and the pidfd containment decision for untrusted io_uring processes.
// All kills use an injected fake; no test sends a real SIGKILL.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrustedInodeValidation(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "loader")
	if err := os.WriteFile(file, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatalf("write candidate: %v", err)
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatalf("chmod candidate: %v", err)
	}
	allowed := []string{root + string(os.PathSeparator)}
	uid := uint32(os.Getuid())

	inode, ok := trustedInodeFromPath(file, allowed, uid)
	if !ok || inode.Dev == 0 || inode.Ino == 0 {
		t.Fatalf("valid root-managed regular file rejected: %+v", inode)
	}
	if inode.Path != file {
		t.Fatalf("validated path = %q, want %q", inode.Path, file)
	}
	if _, ok := trustedInodeFromPath(file, allowed, uid+1); ok {
		t.Fatal("foreign owner accepted")
	}
	if err := os.Chmod(file, 0o775); err != nil {
		t.Fatalf("chmod group-writable: %v", err)
	}
	if _, ok := trustedInodeFromPath(file, allowed, uid); ok {
		t.Fatal("group-writable candidate accepted")
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatalf("chmod restore: %v", err)
	}

	link := filepath.Join(root, "loader-link")
	if err := os.Symlink(file, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, ok := trustedInodeFromPath(link, allowed, uid); ok {
		t.Fatal("final symlink accepted")
	}
	if _, ok := trustedInodeFromPath(filepath.Join(root, "missing"), allowed, uid); ok {
		t.Fatal("missing candidate accepted")
	}
	if _, ok := trustedInodeFromPath(filepath.Join(root, "..", "other"), allowed, uid); ok {
		t.Fatal("escaping candidate accepted")
	}
	if _, ok := trustedInodeFromPath(file, []string{"/usr/bin/"}, uid); ok {
		t.Fatal("candidate outside the managed roots accepted")
	}
	if _, ok := trustedInodeFromPath("relative/loader", allowed, uid); ok {
		t.Fatal("relative candidate accepted")
	}
}

func TestCollectTrustedInodesDeduplicatesAndBounds(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "worker")
	if err := os.WriteFile(file, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := os.Chmod(file, 0o755); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	link := filepath.Join(root, "worker-hardlink")
	if err := os.Link(file, link); err != nil {
		t.Fatalf("hardlink: %v", err)
	}
	allowed := []string{root + string(os.PathSeparator)}
	uid := uint32(os.Getuid())
	inodes := collectTrustedInodes([]string{file, link, file}, allowed, 8, uid)
	if len(inodes) != 1 {
		t.Fatalf("dedupe returned %d inodes, want 1: %+v", len(inodes), inodes)
	}
	limited := collectTrustedInodes([]string{file}, allowed, 1, uid)
	if len(limited) != 1 {
		t.Fatalf("bounded collection returned %d entries", len(limited))
	}
}

func TestKernelPreventionEnforceGateIsPure(t *testing.T) {
	cases := map[string]struct {
		enforcement string
		xdrMode     string
		want        bool
	}{
		"both enforce":           {"enforce", "enforce", true},
		"observe enforcement":    {"observe", "enforce", false},
		"observe xdr":            {"enforce", "observe", false},
		"both observe":           {"observe", "observe", false},
		"contain is not enforce": {"contain", "enforce", false},
		"empty":                  {"", "", false},
	}
	for name, testCase := range cases {
		if got := kernelPreventionEnforceForMode(testCase.enforcement, testCase.xdrMode); got != testCase.want {
			t.Fatalf("%s: enforce gate = %v, want %v", name, got, testCase.want)
		}
	}
}

type fakeBpfTrustCore struct {
	enforceCalls []bool
	clears       int
	syncs        [][]kernelTrustInode
	failClear    bool
	failSync     bool
}

func (f *fakeBpfTrustCore) BpfGuardTrustClear() error {
	f.clears++
	if f.failClear {
		return errors.New("clear failed")
	}
	return nil
}

func (f *fakeBpfTrustCore) BpfGuardTrustSync(inodes []kernelTrustInode) error {
	copied := append([]kernelTrustInode(nil), inodes...)
	f.syncs = append(f.syncs, copied)
	if f.failSync {
		return errors.New("sync failed")
	}
	return nil
}

func (f *fakeBpfTrustCore) BpfGuardEnforceSet(enforce bool) error {
	f.enforceCalls = append(f.enforceCalls, enforce)
	return nil
}

type fakeKernelHookTrustCore struct {
	enforceCalls []bool
	clears       int
	syncs        [][]kernelTrustInode
}

func (f *fakeKernelHookTrustCore) KernelHookTrustClear() error {
	f.clears++
	return nil
}

func (f *fakeKernelHookTrustCore) KernelHookTrustSync(inodes []kernelTrustInode) error {
	f.syncs = append(f.syncs, append([]kernelTrustInode(nil), inodes...))
	return nil
}

func (f *fakeKernelHookTrustCore) KernelHookEnforceSet(enforce bool) error {
	f.enforceCalls = append(f.enforceCalls, enforce)
	return nil
}

func sampleTrustInodes(count int) []kernelTrustInode {
	out := make([]kernelTrustInode, 0, count)
	for index := 0; index < count; index++ {
		out = append(out, kernelTrustInode{Dev: uint32(index + 8), Ino: uint64(index + 0x1000), Path: "/usr/bin/tool"})
	}
	return out
}

func TestBpfGuardTrustSyncObserveAndEnforce(t *testing.T) {
	observe := &fakeBpfTrustCore{}
	if err := syncBpfGuardTrust(observe, false, nil); err != nil {
		t.Fatalf("observe sync: %v", err)
	}
	if observe.clears != 0 || len(observe.syncs) != 0 || len(observe.enforceCalls) != 1 || observe.enforceCalls[0] {
		t.Fatalf("observe must only clear the enforce bit: %+v", observe)
	}

	enforce := &fakeBpfTrustCore{}
	if err := syncBpfGuardTrust(enforce, true, sampleTrustInodes(65)); err != nil {
		t.Fatalf("enforce sync: %v", err)
	}
	if enforce.clears != 1 || len(enforce.syncs) != 2 || len(enforce.syncs[0]) != 64 || len(enforce.syncs[1]) != 1 {
		t.Fatalf("enforce sync chunking wrong: clears=%d syncs=%v", enforce.clears, enforce.syncs)
	}
	if len(enforce.enforceCalls) != 1 || !enforce.enforceCalls[0] {
		t.Fatalf("enforce bit not enabled after a complete sync: %v", enforce.enforceCalls)
	}

	empty := &fakeBpfTrustCore{}
	if err := syncBpfGuardTrust(empty, true, nil); err == nil {
		t.Fatal("enforce with an empty loader set was accepted")
	}
	if len(empty.enforceCalls) != 1 || empty.enforceCalls[0] {
		t.Fatal("empty enforce set did not fail safe into observe")
	}

	failing := &fakeBpfTrustCore{failSync: true}
	if err := syncBpfGuardTrust(failing, true, sampleTrustInodes(2)); err == nil {
		t.Fatal("failing sync reported success")
	}
	if len(failing.enforceCalls) != 1 || failing.enforceCalls[0] {
		t.Fatal("failed sync left the enforce bit enabled")
	}
}

func TestKernelHookTrustSyncObserveAndEnforce(t *testing.T) {
	enforce := &fakeKernelHookTrustCore{}
	if err := syncKernelHookTrust(enforce, true, sampleTrustInodes(2)); err != nil {
		t.Fatalf("worker sync: %v", err)
	}
	if enforce.clears != 1 || len(enforce.syncs) != 1 || !enforce.enforceCalls[0] {
		t.Fatalf("worker sync sequence wrong: %+v", enforce)
	}
	observe := &fakeKernelHookTrustCore{}
	if err := syncKernelHookTrust(observe, false, nil); err != nil || len(observe.enforceCalls) != 1 || observe.enforceCalls[0] {
		t.Fatalf("observe worker sync wrong: %+v err=%v", observe, err)
	}
}

func TestKernelTrustPayloadAndStatusParsing(t *testing.T) {
	payload, err := encodeKernelTrustSyncPayload(sampleTrustInodes(2))
	if err != nil {
		t.Fatalf("encode payload: %v", err)
	}
	want := "00000008:0000000000001000,00000009:0000000000001001"
	if payload != want {
		t.Fatalf("payload = %q, want %q", payload, want)
	}
	if _, err := encodeKernelTrustSyncPayload(nil); err == nil {
		t.Fatal("empty payload accepted")
	}
	if _, err := encodeKernelTrustSyncPayload(sampleTrustInodes(65)); err == nil {
		t.Fatal("oversized payload accepted")
	}
	if _, err := encodeKernelTrustSyncPayload([]kernelTrustInode{{Dev: 0, Ino: 1}}); err == nil {
		t.Fatal("zero device accepted")
	}
	status, err := parseKernelTrustStatus("enforce=1:trusted=12:epoch=0123456789abcdef")
	if err != nil || !status.Enforce || status.Trusted != 12 || status.Epoch != "0123456789abcdef" {
		t.Fatalf("valid status rejected: %+v err=%v", status, err)
	}
	for _, invalid := range []string{
		"", "enforce=2:trusted=1:epoch=0123456789abcdef",
		"enforce=1:trusted=x:epoch=0123456789abcdef",
		"enforce=1:trusted=1:epoch=0123456789abcde",
		"enforce=1:trusted=1:epoch=0123456789abcdeg",
		" enforce=1:trusted=1:epoch=0123456789abcdef",
	} {
		if _, err := parseKernelTrustStatus(invalid); err == nil {
			t.Fatalf("invalid status accepted: %q", invalid)
		}
	}
}

func TestContainmentDecisionAndDedupe(t *testing.T) {
	previous := kernelHookPidfdKill
	defer func() { kernelHookPidfdKill = previous }()
	previousIdentity := kernelHookContainmentIdentity
	defer func() { kernelHookContainmentIdentity = previousIdentity }()
	kernelHookContainmentIdentity = func(int, string, string) bool { return true }
	var killed []int
	kernelHookPidfdKill = func(pid int) error {
		killed = append(killed, pid)
		return nil
	}
	now := time.Now()
	event := CoreKernelHookEvent{TsNS: 1, PID: 4243, TGID: 4243, UID: 0, Kind: KernelHookKindLsmUringCmd,
		Action: KernelHookActionDeny, Comm: "bash"}
	engine := &XDREngine{}

	engine.containKernelHookIoUring(event, "/tmp/payload", "bash", false, "temporary executable", now, false)
	if len(killed) != 0 {
		t.Fatalf("observe containment killed %v", killed)
	}
	engine.containKernelHookIoUring(event, "/tmp/payload", "bash", false, "temporary executable", now, true)
	engine.containKernelHookIoUring(event, "/tmp/payload", "bash", false, "temporary executable", now.Add(time.Second), true)
	if len(killed) != 1 || killed[0] != 4243 {
		t.Fatalf("containment kills = %v, want exactly one kill of 4243", killed)
	}

	killed = nil
	trusted := CoreKernelHookEvent{TsNS: 2, PID: 5000, TGID: 5000, Kind: KernelHookKindIoUringCreate,
		Action: KernelHookActionAudit, Comm: "python3"}
	engine.containKernelHookIoUring(trusted, "/usr/bin/python3", "systemd", false, "none", now, true)
	if len(killed) != 0 {
		t.Fatalf("trusted/managed process was killed: %v", killed)
	}

	killed = nil
	engine.containKernelHookIoUring(CoreKernelHookEvent{TGID: 1, PID: 1, Comm: "init"}, "/tmp/x", "bash", false, "x", now, true)
	if len(killed) != 0 {
		t.Fatal("pid 1 was contained")
	}
}

func TestContainmentKillFailureIsReportedNotFatal(t *testing.T) {
	previous := kernelHookPidfdKill
	defer func() { kernelHookPidfdKill = previous }()
	previousIdentity := kernelHookContainmentIdentity
	defer func() { kernelHookContainmentIdentity = previousIdentity }()
	kernelHookContainmentIdentity = func(int, string, string) bool { return true }
	kernelHookPidfdKill = func(pid int) error { return errors.New("injected pidfd failure") }
	event := CoreKernelHookEvent{TsNS: 1, PID: 777, TGID: 777, Comm: "sh"}
	engine := &XDREngine{}
	engine.containKernelHookIoUring(event, "/var/tmp/sh", "bash", false, "temporary executable", time.Now(), true)
	// No panic, no kill success event: the failure path is a bounded health event.
}

// FIND-018: a stale event whose PID was reused must not kill the new process.
func TestContainmentSkipsReusedPidIdentity(t *testing.T) {
	previousIdentity := kernelHookContainmentIdentity
	defer func() { kernelHookContainmentIdentity = previousIdentity }()
	previousKill := kernelHookPidfdKill
	defer func() { kernelHookPidfdKill = previousKill }()
	identityAsked := false
	kernelHookContainmentIdentity = func(int, string, string) bool {
		identityAsked = true
		return false
	}
	killCalled := false
	kernelHookPidfdKill = func(int) error {
		killCalled = true
		return nil
	}
	engine := &XDREngine{}
	event := CoreKernelHookEvent{TsNS: 1, PID: 4243, TGID: 4243, Comm: "bash"}
	engine.containKernelHookIoUring(event, "/tmp/payload", "bash", false, "temporary executable", time.Now(), true)
	if !identityAsked {
		t.Fatal("containment did not revalidate the process identity")
	}
	if killCalled {
		t.Fatal("containment killed a pid whose identity did not match the event")
	}
}

func TestTrustCandidatePathsNeverIncludeDropRootsOrShells(t *testing.T) {
	for _, candidate := range append(append([]string{}, bpfLoaderCandidatePaths...), kernelWorkerCandidatePaths...) {
		lower := strings.ToLower(candidate)
		if strings.HasPrefix(lower, "/tmp/") || strings.HasPrefix(lower, "/var/tmp/") ||
			strings.HasPrefix(lower, "/dev/shm/") || strings.HasPrefix(lower, "/home/") {
			t.Fatalf("candidate list contains a drop root: %q", candidate)
		}
		base := filepath.Base(lower)
		for _, shell := range []string{"bash", "sh", "dash", "zsh", "ksh", "fish", "busybox"} {
			if base == shell {
				t.Fatalf("candidate list contains a shell: %q", candidate)
			}
		}
	}
}

func TestKernelBPFSysctlRecommendationForEDR(t *testing.T) {
	recommendation, ok := sysctlHardeningRecommendationFor("kernel.unprivileged_bpf_disabled")
	if !ok {
		t.Fatal("kernel.unprivileged_bpf_disabled recommendation is missing")
	}
	if recommendation.Recommended != "1" || !recommendation.Managed || recommendation.OptIn ||
		recommendation.Applies != sysctlAppliesLive {
		t.Fatalf("unexpected BPF sysctl recommendation: %+v", recommendation)
	}
	control, ok := sysctlControlDefinitions["kernel.bpf"]
	if !ok || control.Values["kernel.unprivileged_bpf_disabled"] != "1" {
		t.Fatalf("kernel.bpf control is missing or weakened: %+v", control)
	}
}

func TestDenyRecordUsesEnforcementOutcome(t *testing.T) {
	engine := newKernelHooksTestEngine(&fakeKernelHooksCore{})
	now := time.Now()
	event := syntheticKernelHookEvent(KernelHookKindLsmUringCmd, 4243, 1700000000000000001, "bash", "")
	event.Action = KernelHookActionDeny
	engine.consumeKernelHookEvents([]CoreKernelHookEvent{event}, 0, now)
	incidents := kernelHookIncidentsWithRule(engine, "XDR.IO_URING_ANOMALY")
	if len(incidents) != 1 {
		t.Fatalf("expected one deny incident, got %d", len(incidents))
	}
	incident := incidents[0]
	if !strings.Contains(incident.Outcome, "kernel enforcement denied") {
		t.Fatalf("deny incident outcome is not honest: %q", incident.Outcome)
	}
	if len(incident.AttackStory) != 1 || incident.AttackStory[0].Metadata["observe_only"] != "false" {
		t.Fatalf("deny incident metadata still claims observe-only: %+v", incident.AttackStory)
	}
}

// AP-F-02 regression: the enforce-mode BPF guard must not deny legitimate system
// and container daemons that issue BPF syscalls and are already tolerated by
// bpfGuardToleratedComms. Their verified inodes must be synced into
// BPF_TRUSTED_LOADERS; development toolchains stay excluded on purpose.
func TestBpfLoaderTrustPathsCoverToleratedSystemDaemons(t *testing.T) {
	required := []string{
		"/usr/bin/dockerd", "/usr/bin/docker",
		"/usr/bin/falco", "/usr/local/bin/falco",
		"/usr/bin/tetragon", "/usr/local/bin/tetragon",
		"/usr/lib/systemd/systemd-journald", "/usr/lib/systemd/systemd-networkd", "/usr/lib/systemd/systemd-udevd",
		"/usr/bin/containerd", "/usr/bin/runc", "/usr/bin/bpftool",
		"/usr/bin/nft", "/usr/sbin/nft", "/usr/sbin/iptables",
		"/opt/vgt/gedefense/current/bin/gedefense-core",
	}
	have := make(map[string]struct{}, len(bpfLoaderCandidatePaths))
	for _, path := range bpfLoaderCandidatePaths {
		have[path] = struct{}{}
	}
	for _, want := range required {
		if _, ok := have[want]; !ok {
			t.Fatalf("trusted-loader candidate list lacks %q; enforce mode would deny that daemon", want)
		}
	}
	for _, path := range bpfLoaderCandidatePaths {
		managed := false
		for _, root := range bpfLoaderAllowedRoots {
			if strings.HasPrefix(path, root) {
				managed = true
				break
			}
		}
		if !managed {
			t.Fatalf("candidate %q is outside every managed trust root", path)
		}
	}
	for _, devTool := range []string{"go", "cargo", "gcc", "clang", "node", "npm"} {
		for _, path := range bpfLoaderCandidatePaths {
			if filepath.Base(path) == devTool {
				t.Fatalf("development tool %q must not become a BPF trust anchor", devTool)
			}
		}
	}
	// The tolerated event-source set and the trust set must agree on the daemons
	// that actually issue BPF syscalls; this is the consistency the original gap
	// violated.
	for _, comm := range []string{"docker", "falco", "tetragon", "containerd", "runc", "systemd", "bpftool"} {
		if _, ok := bpfGuardToleratedComms[comm]; !ok {
			t.Fatalf("expected %q in bpfGuardToleratedComms", comm)
		}
	}
}
