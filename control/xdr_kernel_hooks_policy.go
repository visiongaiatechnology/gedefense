package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// kernelHooksStatusInterval is the status cadence (capability + ladder).
	kernelHooksStatusInterval = 5 * time.Second
	// kernelHooksDrainInterval is the ring drain cadence: 100 ms so an io_uring
	// deny reaches the XDR decision window inside the TTFA budget (status stays 5 s).
	kernelHooksDrainInterval = 100 * time.Millisecond
	// kernelHooksDedupeTTL bounds the record dedupe window.
	kernelHooksDedupeTTL = 5 * time.Minute
	// kernelHooksSeenLimit bounds the dedupe bookkeeping map.
	kernelHooksSeenLimit = 4096
	// kernelHooksOverflowMinGap rate-limits ring-drop telemetry.
	kernelHooksOverflowMinGap = 5 * time.Minute
	// kernelHooksSubmitIncidentGap bounds how often one process can produce a
	// submission-anomaly incident: `io_uring_submit_req` is sampled once per
	// second per TGID in the kernel, so an unusual submitter would otherwise
	// create one incident per second.
	kernelHooksSubmitIncidentGap = time.Minute
	// kernelHooksProcReadBytes bounds every /proc helper read.
	kernelHooksProcReadBytes = 8192
	// kernelHooksReportReasonBytes bounds operator-facing reason text.
	kernelHooksReportReasonBytes = 240
)

// kernelHooksCoreComm names are the cluster's own daemons: their module loads and
// io_uring usage are always TOLERATED. The exact core pid is not transported
// over VGT3 today, so the bounded comm/executable identity is the policy input.
var kernelHooksCoreComms = map[string]struct{}{
	"gedefense-core": {}, "gedefense-control": {},
}

// kernelHooksToleratedModuleParents are the legitimate parents of a module load:
// the boot path, the package path and the kernel's module tooling.
var kernelHooksToleratedModuleParents = map[string]struct{}{
	"systemd": {}, "systemd-udevd": {}, "udevd": {}, "udev-worker": {},
	"modprobe": {}, "kmod": {}, "kmodloader": {}, "depmod": {},
	"dpkg": {}, "apt": {}, "apt-get": {}, "rpm": {}, "dnf": {}, "yum": {},
	"pacman": {}, "dracut": {}, "mkinitcpio": {},
	"gedefense-core": {}, "gedefense-control": {},
}

// kernelHooksToleratedModuleComms are the systemd/package-manager/module-tooling
// processes whose module loads are the boot and package path. They are tolerated
// unless their executable resolves into a writable drop root (a binary merely
// *named* `modprobe` inside /tmp is not modprobe).
var kernelHooksToleratedModuleComms = map[string]struct{}{
	"systemd": {}, "systemd-udevd": {}, "udevd": {}, "udev-worker": {},
	"modprobe": {}, "kmod": {}, "kmodloader": {}, "depmod": {},
	"dpkg": {}, "apt": {}, "apt-get": {}, "rpm": {}, "dnf": {}, "yum": {},
	"pacman": {}, "dracut": {}, "mkinitcpio": {},
	"gedefense-core": {}, "gedefense-control": {},
}

// kernelHooksModuleToolComms are the tools that take an arbitrary module path
// from the command line: tolerated only from an installation-managed path.
var kernelHooksModuleToolComms = map[string]struct{}{
	"insmod": {},
}

// kernelHooksToleratedIoUringComms are known legitimate high-throughput io_uring
// consumers (databases, storage, VM hosts, container runtimes). `io_uring` is a
// performance interface, not a threat by itself; only an unusual lineage or
// executable makes a record evidence.
var kernelHooksToleratedIoUringComms = map[string]struct{}{
	"mariadbd": {}, "mysqld": {}, "postgres": {}, "redis-server": {},
	"fio": {}, "nvme": {}, "ceph-osd": {}, "scylladb": {},
	"qemu-system-x86_64": {}, "qemu-kvm": {}, "kvm": {},
	"runc": {}, "crun": {}, "containerd": {}, "containerd-shim": {},
	"dockerd": {}, "podman": {}, "systemd": {}, "systemd-journald": {},
}

// kernelHooksManagedPathPrefixes are installation-managed executable roots.
var kernelHooksManagedPathPrefixes = []string{
	"/usr/bin/", "/usr/sbin/", "/sbin/", "/bin/", "/lib/modules/", "/usr/lib/modules/",
}

// kernelHooksTempPathPrefixes are the writable drop roots that make an io_uring
// user or a module loader suspicious regardless of anything else.
var kernelHooksTempPathPrefixes = []string{"/tmp/", "/var/tmp/", "/dev/shm/"}

// kernelHooksShellComms is the shell-lineage set.
var kernelHooksShellComms = map[string]struct{}{
	"bash": {}, "sh": {}, "dash": {}, "zsh": {}, "ksh": {}, "fish": {}, "busybox": {},
}

// kernelHooksCore is the subset of the privileged client the AP-4 contract needs.
type kernelHooksCore interface {
	KernelHookSet(enabled bool) error
	KernelHookStatus() (CoreKernelHookStatus, error)
	KernelHookEvents() ([]CoreKernelHookEvent, uint64, error)
	KernelHookEpoch() (string, error)
}

// claimKernelHookRecord dedupes by the mandated (ts, kind, pid) key.
func (e *XDREngine) claimKernelHookRecord(event CoreKernelHookEvent, now time.Time) bool {
	key := fmt.Sprintf("record:%d|%d|%d", event.TsNS, event.Kind, event.PID)
	e.kernelHooksMu.Lock()
	defer e.kernelHooksMu.Unlock()
	if e.kernelHooksSeen == nil {
		e.kernelHooksSeen = make(map[string]time.Time)
	}
	if until, exists := e.kernelHooksSeen[key]; exists && now.Before(until) {
		return false
	}
	e.kernelHooksSeen[key] = now.Add(kernelHooksDedupeTTL)
	if len(e.kernelHooksSeen) > kernelHooksSeenLimit {
		for seenKey, until := range e.kernelHooksSeen {
			if !until.After(now) {
				delete(e.kernelHooksSeen, seenKey)
			}
		}
	}
	return true
}

// claimKernelHookSubmitWindow rate-limits submission-anomaly incidents per
// process. The kernel samples `io_uring_submit_req` once per second per TGID, so
// an unusual submitter is reported once per minute instead of once per second;
// the dedupe contract `(ts, kind, pid)` still applies to every other kind.
func (e *XDREngine) claimKernelHookSubmitWindow(pid int, now time.Time) bool {
	key := fmt.Sprintf("submit-window:%d", pid)
	e.kernelHooksMu.Lock()
	defer e.kernelHooksMu.Unlock()
	if e.kernelHooksSeen == nil {
		e.kernelHooksSeen = make(map[string]time.Time)
	}
	if until, exists := e.kernelHooksSeen[key]; exists && now.Before(until) {
		return false
	}
	e.kernelHooksSeen[key] = now.Add(kernelHooksSubmitIncidentGap)
	return true
}

func (e *XDREngine) addKernelHookToleratedEvent(event CoreKernelHookEvent, now time.Time, reason string) {
	if e.state == nil {
		return
	}
	e.state.AddEvent(Event{Time: now, Severity: "info", Kind: "xdr.kernel_hook_tolerated", Source: "kernel",
		Message: fmt.Sprintf("Tolerated %s hook activity observed: pid=%d tgid=%d uid=%d comm=%s (%s)",
			KernelHookKindName(event.Kind), event.PID, event.TGID, event.UID, event.Comm, reason),
		Target: fmt.Sprintf("pid:%d", event.PID)})
}

// kernelHookIoUringUnusual is the pure incident trigger for one io_uring record:
// a shell lineage, a writable drop path or a deleted executable. An unreachable
// `/proc` entry (process already exited) is NOT suspicious on its own — that
// would turn every short-lived io_uring user into a finding.
func kernelHookIoUringUnusual(comm, path, parentComm string, deleted bool) (bool, string) {
	comm = strings.ToLower(strings.TrimSpace(comm))
	parentComm = strings.ToLower(strings.TrimSpace(parentComm))
	if deleted {
		return true, "executable was deleted from disk"
	}
	if kernelHookPathUnderAny(path, kernelHooksTempPathPrefixes) {
		return true, "executable lives in a temporary writable path"
	}
	if _, shell := kernelHooksShellComms[comm]; shell {
		return true, "io_uring ring operation by a shell"
	}
	if parentComm != "" {
		if _, shell := kernelHooksShellComms[parentComm]; shell {
			return true, "shell lineage"
		}
	}
	return false, ""
}

func kernelHookPathUnderAny(path string, prefixes []string) bool {
	if path == "" || path == "unknown" {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func kernelHookIsCoreComm(comm string) bool {
	_, ok := kernelHooksCoreComms[strings.ToLower(strings.TrimSpace(comm))]
	return ok
}

// kernelHookProcessEvidence resolves `/proc/<pid>/exe` best-effort. It reports a
// bounded absolute path plus whether the kernel marked the target as
// " (deleted)" (unlinked executable). Every failure is ("", false): never a
// guess. The path is enrichment only, never identity.
func kernelHookProcessEvidence(pid int) (string, bool) {
	if pid <= 0 {
		return "unknown", false
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "unknown", false
	}
	deleted := strings.HasSuffix(target, " (deleted)")
	target = strings.TrimSuffix(target, " (deleted)")
	if target == "" || len(target) > 4096 || !strings.HasPrefix(target, "/") ||
		strings.ContainsAny(target, "\x00\r\n\t") {
		return "unknown", deleted
	}
	return target, deleted
}

// kernelHookParentInfo resolves the loader's parent pid and comm through bounded
// /proc reads. Failures return (0, "") — never a guess.
func kernelHookParentInfo(pid int) (int, string) {
	if pid <= 1 {
		return 0, ""
	}
	status, err := kernelHookReadBounded(fmt.Sprintf("/proc/%d/status", pid), kernelHooksProcReadBytes)
	if err != nil {
		return 0, ""
	}
	parentPID := 0
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "PPid:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "PPid:"))
		parsed, parseErr := strconv.Atoi(value)
		if parseErr != nil || parsed <= 0 || parsed > 4194304 {
			return 0, ""
		}
		parentPID = parsed
		break
	}
	if parentPID <= 0 {
		return 0, ""
	}
	commBytes, err := kernelHookReadBounded(fmt.Sprintf("/proc/%d/comm", parentPID), 64)
	if err != nil {
		return parentPID, ""
	}
	return parentPID, strings.TrimSpace(string(commBytes))
}

func kernelHookReadBounded(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if limit <= 0 {
		return nil, errors.New("bounded read limit must be positive")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return nil, err
	}
	return data, nil
}

// kernelHookDetailText renders the bounded, kind-specific detail payload. Binary
// payloads (io_uring setup flags / registration counts) are hex; printable module
// names are shown as-is. Never unescaped raw bytes.
func kernelHookDetailText(kind uint8, detail []byte) string {
	if len(detail) == 0 {
		return "none"
	}
	switch kind {
	case KernelHookKindIoUringCreate, KernelHookKindIoUringRegister:
		return fmt.Sprintf("0x%x", detail)
	}
	for _, character := range detail {
		if character < 0x20 || character > 0x7e {
			return fmt.Sprintf("0x%x", detail)
		}
	}
	return string(detail)
}

// kernelHookDetailCodeText names the kind-specific scalar of one record.
func kernelHookDetailCodeText(kind uint8, code uint32) string {
	switch kind {
	case KernelHookKindIoUringCreate:
		return fmt.Sprintf("fd=%d", code)
	case KernelHookKindIoUringRegister, KernelHookKindIoUringSubmit:
		return fmt.Sprintf("opcode=%d", code)
	case KernelHookKindModuleLoad, KernelHookKindLkmTaint:
		return fmt.Sprintf("taints=0x%x", code)
	case KernelHookKindModuleFinit:
		if code != 0 {
			return fmt.Sprintf("fd=%d", code)
		}
		return "none"
	case KernelHookKindModuleDelete:
		if code != 0 {
			return fmt.Sprintf("flags=0x%x", code)
		}
		return "none"
	default:
		return "none"
	}
}

func kernelHookOrNone(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	return value
}

func kernelHooksBoundedText(text string, max int) string {
	text = strings.TrimSpace(strings.Join(strings.Fields(text), " "))
	if max > 0 && len(text) > max {
		text = text[:max]
	}
	return text
}

// ---------------------------------------------------------------------------
// AP 6.4.1 (F3): io_uring selective prevention. The eBPF half denies untrusted
// ring/hook users in enforce mode and marks their TGIDs; this side synchronizes
// the verified worker trust map and performs the evidence-first containment kill
// (pidfd SIGKILL) only for a drop-root/shell/deleted lineage and only in
// enforce mode. Observe mode never kills.
// ---------------------------------------------------------------------------

// kernelHooksContainmentTTL bounds how often one TGID is contained.
const kernelHooksContainmentTTL = 10 * time.Minute

// kernelHookPidfdKill is the injectable containment syscall seam (tests replace
// it with a fake; production uses the real pidfd path).
var kernelHookPidfdKill = killProcessPidfd

// kernelHookContainmentIdentity is the injectable identity-revalidation seam for
// the io_uring containment (tests replace it; production reads `/proc`).
var kernelHookContainmentIdentity = kernelHookProcessIdentityMatches

// kernelHookProcessStartTicks reads field 22 (`starttime`) from
// `/proc/<pid>/stat`. The parser splits after the last ')' because the comm is
// user-controlled and may contain spaces or parentheses.
func kernelHookProcessStartTicks(pid int) (uint64, error) {
	if pid <= 1 {
		return 0, errors.New("invalid pid")
	}
	raw, err := kernelHookReadBounded(fmt.Sprintf("/proc/%d/stat", pid), kernelHooksProcReadBytes)
	if err != nil {
		return 0, err
	}
	text := string(raw)
	close := strings.LastIndexByte(text, ')')
	if close < 0 || close+2 >= len(text) {
		return 0, errors.New("malformed stat")
	}
	fields := strings.Fields(text[close+2:])
	// state is index 0 after comm; starttime is index 19.
	if len(fields) < 20 {
		return 0, errors.New("short stat")
	}
	value, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil || value == 0 {
		return 0, errors.New("invalid starttime")
	}
	return value, nil
}

// kernelHookProcessIdentityMatches revalidates the event's executable path and
// comm against the current `/proc/<tgid>` before a containment kill. A stale
// event whose PID was reused must never kill the unrelated new process. When the
// identity cannot be read the caller must fail closed (skip the kill).
func kernelHookProcessIdentityMatches(tgid int, path, comm string) bool {
	if tgid <= 1 {
		return false
	}
	currentPath, _ := kernelHookProcessEvidence(tgid)
	if currentPath == "unknown" {
		return false
	}
	if path != "" && path != "unknown" && currentPath != path {
		return false
	}
	raw, err := kernelHookReadBounded(fmt.Sprintf("/proc/%d/comm", tgid), 64)
	if err != nil {
		return false
	}
	currentComm := strings.TrimSpace(string(raw))
	if currentComm == "" || strings.TrimSpace(comm) == "" {
		return false
	}
	return currentComm == strings.TrimSpace(comm)
}

// x86_64 syscall numbers from include/uapi/asm-generic/unistd.h. This project
// targets x86_64 only (the same assumption as the shipped eBPF object).
const (
	sysPidfdOpen       = 434
	sysPidfdSendSignal = 424
)

// killProcessPidfd terminates one process through a pidfd: the kernel binds the
// signal to the process identity atomically, so a recycled PID can never be hit.
// EINTR is retried once; every other error is returned to the caller.
func killProcessPidfd(pid int) error {
	if pid <= 1 {
		return errors.New("refusing to contain pid <= 1")
	}
	// FIND-018: bind the signal to the observed process identity, not only to the
	// numeric PID. The starttime is checked across pidfd_open; a reused PID or a
	// process that exited between the event and the response is refused.
	startBefore, err := kernelHookProcessStartTicks(pid)
	if err != nil {
		return fmt.Errorf("pidfd_open(%d): process identity unavailable: %w", pid, err)
	}
	fd, _, errno := syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
	if errno != 0 {
		if errno == syscall.EINTR {
			fd, _, errno = syscall.Syscall(sysPidfdOpen, uintptr(pid), 0, 0)
		}
		if errno != 0 {
			return fmt.Errorf("pidfd_open(%d): %w", pid, errno)
		}
	}
	defer func() { _ = syscall.Close(int(fd)) }()
	startAfter, afterErr := kernelHookProcessStartTicks(pid)
	if afterErr != nil || startAfter != startBefore {
		return fmt.Errorf("pidfd_open(%d): process identity changed while binding pidfd", pid)
	}
	sig := uintptr(syscall.SIGKILL)
	_, _, errno = syscall.Syscall6(sysPidfdSendSignal, fd, sig, 0, 0, 0, 0)
	if errno == syscall.EINTR {
		_, _, errno = syscall.Syscall6(sysPidfdSendSignal, fd, sig, 0, 0, 0, 0)
	}
	if errno != 0 {
		return fmt.Errorf("pidfd_send_signal(%d): %w", pid, errno)
	}
	return nil
}

// kernelHookContainmentLineage reports whether one denied io_uring process is
// eligible for containment. Only a writable-drop-root executable, a deleted
// executable or a shell lineage qualifies; a trusted/installation-managed
// process is never killed by the control plane.
func kernelHookContainmentLineage(comm, path, parentComm string, deleted bool) (bool, string) {
	return kernelHookIoUringUnusual(comm, path, parentComm, deleted)
}

// kernelHooksDenyWindow bounds evidence creation for repeated kernel DENY
// records of one TGID; the first deny is evidence-first, later denies are the
// same incident (the process is contained within the 100 ms drain).
const kernelHooksDenyWindow = 10 * time.Minute

// claimKernelHookDenyWindow rate-limits evidence for deny records per TGID.
func (e *XDREngine) claimKernelHookDenyWindow(tgid int, now time.Time) bool {
	if e == nil || tgid <= 1 {
		return false
	}
	key := fmt.Sprintf("deny-window:%d", tgid)
	e.kernelHooksMu.Lock()
	defer e.kernelHooksMu.Unlock()
	if e.kernelHooksSeen == nil {
		e.kernelHooksSeen = make(map[string]time.Time)
	}
	if until, exists := e.kernelHooksSeen[key]; exists && now.Before(until) {
		return false
	}
	e.kernelHooksSeen[key] = now.Add(kernelHooksDenyWindow)
	return true
}

// claimKernelHookContainment deduplicates containment per TGID.
func (e *XDREngine) claimKernelHookContainment(tgid int, now time.Time) bool {
	if e == nil || tgid <= 1 {
		return false
	}
	key := fmt.Sprintf("contain:%d", tgid)
	e.kernelHooksMu.Lock()
	defer e.kernelHooksMu.Unlock()
	if e.kernelHooksSeen == nil {
		e.kernelHooksSeen = make(map[string]time.Time)
	}
	if until, exists := e.kernelHooksSeen[key]; exists && now.Before(until) {
		return false
	}
	e.kernelHooksSeen[key] = now.Add(kernelHooksContainmentTTL)
	return true
}

// containKernelHookIoUring performs the evidence-first containment response for
// one kernel DENY record. `enforce` is the already-evaluated prevention gate; the
// caller has written the evidence record before invoking this function.
func (e *XDREngine) containKernelHookIoUring(
	event CoreKernelHookEvent, path, parentComm string, deleted bool, trigger string,
	now time.Time, enforce bool,
) {
	if e == nil || !enforce || event.TGID <= 1 {
		return
	}
	if e.selfPID > 0 && event.TGID == e.selfPID {
		return
	}
	if e.core != nil && event.TGID == e.core.CorePID() {
		return
	}
	eligible, reason := kernelHookContainmentLineage(event.Comm, path, parentComm, deleted)
	if !eligible {
		return
	}
	// FIND-018: a bounded kernel event can be up to one drain interval old. Only
	// contain the process when its current executable/comm identity still matches
	// the event; a reused PID must never hit an unrelated process.
	if !kernelHookContainmentIdentity(event.TGID, path, event.Comm) {
		if e.state != nil {
			e.state.AddEvent(Event{Time: now, Severity: "medium", Kind: "xdr.io_uring_containment_skipped", Source: "kernel",
				Message: fmt.Sprintf("io_uring containment skipped: identity of tgid=%d no longer matches the kernel event (comm=%s path=%s)", event.TGID, event.Comm, path),
				Target:  fmt.Sprintf("pid:%d", event.TGID)})
		}
		return
	}
	if !e.claimKernelHookContainment(event.TGID, now) {
		return
	}
	if err := kernelHookPidfdKill(event.TGID); err != nil {
		if e.state != nil {
			e.state.AddEvent(Event{Time: now, Severity: "high", Kind: "xdr.io_uring_containment_failed", Source: "kernel",
				Message: fmt.Sprintf("io_uring enforce containment failed: pid=%d tgid=%d comm=%s trigger=%s (%s)",
					event.PID, event.TGID, event.Comm, trigger, err.Error()),
				Target: fmt.Sprintf("pid:%d", event.TGID)})
		}
		return
	}
	if e.state != nil {
		e.state.AddEvent(Event{Time: now, Severity: "critical", Kind: "xdr.io_uring_contained", Source: "kernel",
			Message: fmt.Sprintf("io_uring enforce containment: killed pid=%d tgid=%d comm=%s lineage=%s trigger=%s (evidence recorded first)",
				event.PID, event.TGID, event.Comm, reason, trigger),
			Target: fmt.Sprintf("pid:%d", event.TGID)})
	}
}

// reportKernelPreventionSyncError records a trust-sync failure as a degraded
// reason; the next successful sync clears only this prefix.
func (e *XDREngine) reportKernelPreventionSyncError(err error) {
	if e == nil {
		return
	}
	e.kernelHooksMu.Lock()
	defer e.kernelHooksMu.Unlock()
	if err == nil {
		if strings.HasPrefix(e.kernelHooksStatusErr, "prevention trust sync failed:") {
			e.kernelHooksStatusErr = ""
		}
		return
	}
	e.kernelHooksStatusErr = "prevention trust sync failed: " + boundedStyxText(err)
}
