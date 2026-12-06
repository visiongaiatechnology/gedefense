// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4.1 (F2/F3): shared inode-trust contract for the selective prevention
// families. The Go daemon verifies installation-managed executables and sends
// only bounded `dev:ino` identities to the privileged core, which owns the
// kernel maps; no kernel map is written directly from userspace.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// ---------------------------------------------------------------------------
// AP 6.4.1 (F2/F3): inode-trust synchronization for the selective prevention
// maps in the privileged core. The Go daemon never writes kernel maps directly:
// it verifies installation-managed executables (root-owned, regular, non-symlink,
// not group/world-writable, resolved below a managed root) and sends bounded
// `dev:ino` batches to the core, which owns the maps.
// ---------------------------------------------------------------------------

// kernelTrustInode is one verified `(s_dev, i_ino)` identity plus the resolved
// path (the path stays local and is never sent to the core).
type kernelTrustInode struct {
	Dev  uint32
	Ino  uint64
	Path string
}

// trustedInodeRequiredUID is the owner every trusted candidate must have. It is
// root in production; unit tests overwrite it only to build a temporary tree
// without requiring root (the production value is restored immediately).
var trustedInodeRequiredUID uint32 = 0

// bpfGuardTrustCore is the additive prevention command surface of the privileged
// core. A core without it (pre-6.4.1) simply keeps the observe-only behavior.
type bpfGuardTrustCore interface {
	BpfGuardTrustClear() error
	BpfGuardTrustSync(inodes []kernelTrustInode) error
	BpfGuardEnforceSet(enforce bool) error
}

// kernelHookTrustCore is the io_uring equivalent of bpfGuardTrustCore.
type kernelHookTrustCore interface {
	KernelHookTrustClear() error
	KernelHookTrustSync(inodes []kernelTrustInode) error
	KernelHookEnforceSet(enforce bool) error
}

// kernelTrustMaxSyncEntries must match the core-side request bound.
const kernelTrustMaxSyncEntries = 64

// kernelTrustStatus is the strictly parsed answer of BPF_GUARD_TRUST_STATUS /
// KERNEL_HOOK_TRUST_STATUS: `enforce=<0|1>:trusted=<n>:epoch=<16 hex>`.
type kernelTrustStatus struct {
	Enforce bool
	Trusted uint64
	Epoch   string
}

func parseKernelTrustStatus(response string) (kernelTrustStatus, error) {
	if len(response) > 128 || strings.TrimSpace(response) != response || response == "" {
		return kernelTrustStatus{}, errors.New("core returned a malformed trust status")
	}
	parts := strings.Split(response, ":")
	if len(parts) != 3 {
		return kernelTrustStatus{}, errors.New("core returned a malformed trust status")
	}
	enforceText, trustedText, epochText := parts[0], parts[1], parts[2]
	if enforceText != "enforce=0" && enforceText != "enforce=1" {
		return kernelTrustStatus{}, errors.New("core returned an invalid trust enforce bit")
	}
	const trustedPrefix = "trusted="
	if !strings.HasPrefix(trustedText, trustedPrefix) {
		return kernelTrustStatus{}, errors.New("core returned an invalid trust counter")
	}
	trusted, err := strconv.ParseUint(strings.TrimPrefix(trustedText, trustedPrefix), 10, 32)
	if err != nil {
		return kernelTrustStatus{}, errors.New("core returned an invalid trust counter")
	}
	const epochPrefix = "epoch="
	if !strings.HasPrefix(epochText, epochPrefix) || len(strings.TrimPrefix(epochText, epochPrefix)) != 16 {
		return kernelTrustStatus{}, errors.New("core returned an invalid trust epoch")
	}
	epoch := strings.TrimPrefix(epochText, epochPrefix)
	for index := 0; index < len(epoch); index++ {
		character := epoch[index]
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return kernelTrustStatus{}, errors.New("core returned an invalid trust epoch")
		}
	}
	return kernelTrustStatus{Enforce: enforceText == "enforce=1", Trusted: trusted, Epoch: epoch}, nil
}

// encodeKernelTrustPair renders one identity in the strict core wire form.
func encodeKernelTrustPair(inode kernelTrustInode) string {
	return fmt.Sprintf("%08x:%016x", inode.Dev, inode.Ino)
}

// encodeKernelTrustSyncPayload renders a bounded comma list (max 64 entries).
func encodeKernelTrustSyncPayload(inodes []kernelTrustInode) (string, error) {
	if len(inodes) == 0 {
		return "", errors.New("trust sync requires at least one verified inode")
	}
	if len(inodes) > kernelTrustMaxSyncEntries {
		return "", fmt.Errorf("trust sync payload exceeds %d entries", kernelTrustMaxSyncEntries)
	}
	parts := make([]string, 0, len(inodes))
	for _, inode := range inodes {
		if inode.Dev == 0 || inode.Ino == 0 {
			return "", errors.New("trust sync refuses a zero dev/ino identity")
		}
		parts = append(parts, encodeKernelTrustPair(inode))
	}
	return strings.Join(parts, ","), nil
}

// kernelTrustPathUnderAny is the shared managed-root check for resolved paths.
func kernelTrustPathUnderAny(path string, roots []string) bool {
	if path == "" || len(path) > 4096 || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, root := range roots {
		if strings.HasPrefix(path, root) {
			return true
		}
	}
	return false
}

// trustedInodeFromPath validates one candidate executable. It resolves symlinks
// (the final node and every intermediate component), requires the resolved path
// to stay below a managed root, then enforces root ownership, regular-file type,
// no final symlink, no group/world write bits and a bounded identity.
func trustedInodeFromPath(path string, allowedRoots []string, requiredUID uint32) (kernelTrustInode, bool) {
	path = strings.TrimSpace(path)
	if path == "" || len(path) > 4096 || !filepath.IsAbs(path) ||
		strings.ContainsAny(path, "\x00\r\n\t") {
		return kernelTrustInode{}, false
	}
	// The final node itself must be a regular file, never a symlink; intermediate
	// managed symlinks (/opt/vgt/gedefense/current) are resolved below.
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return kernelTrustInode{}, false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved == "" {
		return kernelTrustInode{}, false
	}
	if !kernelTrustPathUnderAny(resolved, allowedRoots) {
		return kernelTrustInode{}, false
	}
	info, err := os.Lstat(resolved)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return kernelTrustInode{}, false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return kernelTrustInode{}, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != requiredUID || stat.Ino == 0 || stat.Dev <= 0 {
		return kernelTrustInode{}, false
	}
	// The eBPF exec-inode helper publishes the same userspace `st_dev` encoding
	// as `syscall.Stat_t.Dev` (it applies `kernel_s_dev_to_stat_u32`), so the
	// identity is wire-compatible without an extra conversion. The 32-bit bound
	// matches the 16-byte map-key contract.
	if uint64(stat.Dev) > uint64(^uint32(0)) || stat.Dev == 0 {
		return kernelTrustInode{}, false
	}
	return kernelTrustInode{Dev: uint32(stat.Dev), Ino: stat.Ino, Path: resolved}, true
}

// collectTrustedInodes validates candidates, de-duplicates by `dev:ino` and
// returns a stable, bounded list.
func collectTrustedInodes(candidates []string, allowedRoots []string, limit int, requiredUID uint32) []kernelTrustInode {
	if limit <= 0 || limit > 512 {
		limit = 256
	}
	seen := make(map[[2]uint64]struct{}, len(candidates))
	out := make([]kernelTrustInode, 0, len(candidates))
	for _, candidate := range candidates {
		if len(out) >= limit {
			break
		}
		inode, ok := trustedInodeFromPath(candidate, allowedRoots, requiredUID)
		if !ok {
			continue
		}
		key := [2]uint64{uint64(inode.Dev), inode.Ino}
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, inode)
	}
	sort.Slice(out, func(left, right int) bool {
		if out[left].Dev != out[right].Dev {
			return out[left].Dev < out[right].Dev
		}
		return out[left].Ino < out[right].Ino
	})
	return out
}

var bpfLoaderAllowedRoots = []string{
	"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/opt/vgt/", "/usr/lib/systemd/", "/lib/systemd/", "/usr/libexec/", "/usr/lib64/",
}

// AP-F-02: the trusted-loader list must cover every system/container daemon that
// legitimately issues BPF syscalls (and is already tolerated by bpfGuardToleratedComms),
// otherwise enforce mode denies their legitimate BPF_PROG_LOAD. Development tools
// (go/gcc/clang/node/npm/cargo) are deliberately not trust anchors: they are tolerated
// event sources, not installation-managed loader binaries.
var bpfLoaderCandidatePaths = []string{
	"/usr/bin/bpftool", "/usr/sbin/bpftool", "/usr/local/bin/bpftool",
	"/usr/bin/cilium", "/usr/local/bin/cilium",
	"/usr/bin/perf", "/usr/sbin/perf",
	"/usr/bin/bpftrace", "/usr/local/bin/bpftrace",
	"/usr/bin/systemd", "/usr/sbin/systemd", "/usr/lib/systemd/systemd", "/lib/systemd/systemd",
	"/usr/lib/systemd/systemd-journald", "/lib/systemd/systemd-journald",
	"/usr/lib/systemd/systemd-networkd", "/lib/systemd/systemd-networkd",
	"/usr/lib/systemd/systemd-udevd", "/lib/systemd/systemd-udevd",
	"/usr/bin/containerd", "/usr/local/bin/containerd", "/usr/sbin/containerd",
	"/usr/bin/runc", "/usr/sbin/runc", "/usr/local/bin/runc", "/usr/local/sbin/runc",
	"/usr/bin/dockerd", "/usr/sbin/dockerd", "/usr/bin/docker", "/usr/bin/podman", "/usr/sbin/podman",
	"/usr/bin/falco", "/usr/local/bin/falco", "/usr/bin/tetragon", "/usr/local/bin/tetragon",
	"/usr/bin/nft", "/usr/sbin/nft", "/usr/bin/iptables", "/usr/sbin/iptables",
	"/usr/sbin/xtables-nft-multi", "/usr/sbin/xtables-legacy-multi",
	"/opt/vgt/gedefense/current/bin/gedefense-core",
	"/opt/vgt/gedefense/current/bin/gedefense-control",
}

// bpfLoaderTrustInodes collects the verified BPF loader identities.
func bpfLoaderTrustInodes() []kernelTrustInode {
	return collectTrustedInodes(bpfLoaderCandidatePaths, bpfLoaderAllowedRoots, 256, trustedInodeRequiredUID)
}

var kernelWorkerAllowedRoots = []string{
	"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/usr/lib/", "/usr/lib64/", "/usr/libexec/", "/usr/lib/systemd/", "/lib/systemd/",
	"/opt/vgt/",
}

var kernelWorkerCandidatePaths = []string{
	"/usr/sbin/mariadbd", "/usr/bin/mariadbd", "/usr/libexec/mariadbd",
	"/usr/bin/redis-server", "/usr/sbin/redis-server", "/usr/libexec/redis-server",
	"/usr/bin/qemu-system-x86_64", "/usr/bin/qemu-system-aarch64", "/usr/libexec/qemu-kvm",
	"/usr/bin/fio", "/usr/sbin/fio",
	"/usr/bin/containerd", "/usr/local/bin/containerd", "/usr/sbin/containerd",
	"/usr/bin/runc", "/usr/sbin/runc", "/usr/local/bin/runc", "/usr/local/sbin/runc",
	"/usr/bin/dockerd", "/usr/sbin/dockerd", "/usr/bin/podman", "/usr/sbin/podman",
	"/usr/lib/systemd/systemd-journald", "/lib/systemd/systemd-journald",
}

var kernelWorkerGlobPatterns = []string{
	"/usr/lib/postgresql/*/bin/postgres",
}

// kernelWorkerTrustInodes collects the verified legitimate io_uring worker
// identities. Drop roots and shells are never candidates and are additionally
// rejected by the managed-root validation.
func kernelWorkerTrustInodes() []kernelTrustInode {
	candidates := append([]string(nil), kernelWorkerCandidatePaths...)
	for _, pattern := range kernelWorkerGlobPatterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}
		if len(matches) > 32 {
			matches = matches[:32]
		}
		candidates = append(candidates, matches...)
	}
	return collectTrustedInodes(candidates, kernelWorkerAllowedRoots, 256, trustedInodeRequiredUID)
}

// kernelPreventionEnforce is the single enforce gate for both prevention
// families: it requires the release enforcement mode *and* the XDR mode to be
// "enforce" (EDR/Hardened Max posture). Observe stays strictly non-blocking.
func (e *XDREngine) kernelPreventionEnforce() bool {
	if e == nil || e.state == nil {
		return false
	}
	enforcement, xdrMode := e.state.Modes()
	return enforcement == "enforce" && xdrMode == "enforce"
}

// kernelPreventionEnforceForMode is the pure gate used by tests.
func kernelPreventionEnforceForMode(enforcement, xdrMode string) bool {
	return enforcement == "enforce" && xdrMode == "enforce"
}

// syncBpfGuardTrust pushes one enforce/observe decision to the core. In observe
// mode it only clears the enforce bit; it never sends trust data and never
// blocks. In enforce mode it requires at least one verified loader, because an
// empty trust map would deny every loader (availability kill).
func syncBpfGuardTrust(core bpfGuardTrustCore, enforce bool, inodes []kernelTrustInode) error {
	if core == nil {
		return nil
	}
	if !enforce {
		return core.BpfGuardEnforceSet(false)
	}
	if len(inodes) == 0 {
		// A cleared/empty trust map in enforce mode would deny every loader.
		// Availability-safe decision: stay in observe and report the degraded
		// configuration instead of blocking the host.
		_ = core.BpfGuardEnforceSet(false)
		return errors.New("no verified BPF loader inodes; refusing to enable enforce")
	}
	var syncErr error
	if err := core.BpfGuardTrustClear(); err != nil {
		syncErr = err
	} else {
		for start := 0; start < len(inodes); start += kernelTrustMaxSyncEntries {
			end := start + kernelTrustMaxSyncEntries
			if end > len(inodes) {
				end = len(inodes)
			}
			if err := core.BpfGuardTrustSync(inodes[start:end]); err != nil {
				syncErr = err
				break
			}
		}
	}
	if syncErr != nil {
		// Never keep an enforce bit over a partially populated trust map.
		_ = core.BpfGuardEnforceSet(false)
		return syncErr
	}
	return core.BpfGuardEnforceSet(true)
}

// syncKernelHookTrust is the io_uring counterpart of syncBpfGuardTrust. The
// core never accepts an empty trust map as an enforce baseline.
func syncKernelHookTrust(core kernelHookTrustCore, enforce bool, inodes []kernelTrustInode) error {
	if core == nil {
		return nil
	}
	if !enforce {
		return core.KernelHookEnforceSet(false)
	}
	if len(inodes) == 0 {
		_ = core.KernelHookEnforceSet(false)
		return errors.New("no verified io_uring worker inodes; refusing to enable enforce")
	}
	var syncErr error
	if err := core.KernelHookTrustClear(); err != nil {
		syncErr = err
	} else {
		for start := 0; start < len(inodes); start += kernelTrustMaxSyncEntries {
			end := start + kernelTrustMaxSyncEntries
			if end > len(inodes) {
				end = len(inodes)
			}
			if err := core.KernelHookTrustSync(inodes[start:end]); err != nil {
				syncErr = err
				break
			}
		}
	}
	if syncErr != nil {
		_ = core.KernelHookEnforceSet(false)
		return syncErr
	}
	return core.KernelHookEnforceSet(true)
}

// syncKernelPreventionTrust synchronizes both trust maps and the two additive
// enforce bits. It runs on the existing 5 s status cadence, never on the 100 ms
// drain, so the fast event path stays allocation-light.
func (e *XDREngine) syncKernelPreventionTrust() error {
	if e == nil {
		return nil
	}
	enforce := e.kernelPreventionEnforce()
	var failures []string
	if core, ok := e.bpfGuardCore.(bpfGuardTrustCore); ok {
		if err := syncBpfGuardTrust(core, enforce, bpfLoaderTrustInodes()); err != nil {
			failures = append(failures, "bpf-guard: "+boundedStyxText(err))
		}
	}
	if core, ok := e.kernelHooksCore.(kernelHookTrustCore); ok {
		if err := syncKernelHookTrust(core, enforce, kernelWorkerTrustInodes()); err != nil {
			failures = append(failures, "io_uring: "+boundedStyxText(err))
		}
	}
	if len(failures) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}
	return nil
}
