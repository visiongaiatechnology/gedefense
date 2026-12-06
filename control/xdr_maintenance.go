// STATUS: DIAMANT VGT SUPREME
package main

// v6.3.2 AP 1: verified system-maintenance ancestry for the ransomware
// escalation gate (Go mirror of `rust/gedefense-core/src/process_tree/maintenance.rs`).
//
// The kernel sensor may freeze a whole process group when a maintainer-script
// child (`sh`, `rm`, `mv`) of `apt`/`dpkg` produces a rename/unlink storm, or
// when a package manager legitimately writes high-entropy package data during an
// upgrade. Freezing is reversible; escalating that freeze with `XDR_KILL_TREE`
// is not — and that is exactly how a benign distribution upgrade was aborted
// with `SIGKILL` on a production host.
//
// Before the control plane escalates a kernel freeze it now checks:
//
//  1. the operator allow-list (`advanced.allow_processes`, resolved from
//     `/proc/<tgid>/exe`), and
//  2. a verified root system-maintenance chain: effective UID 0, a closed set of
//     maintenance task names with matching `/usr|/bin|/sbin|/lib*` executables,
//     shebang maintenance verified through the root-owned immutable script path
//     in `/proc/<pid>/cmdline`, or a task inside a packaged systemd maintenance
//     unit (`apt-daily-upgrade.service`, ...).
//
// If either matches, the freeze is released with `XDR_GROUP_CONT`; no kill is
// issued. The chain is re-verified from live `/proc` immediately before the
// decision (never from a cached snapshot), bounded to
// [`maintenanceMaxAncestry`] ancestors and [`maintenanceMaxProcBytes`] per
// proc file, and fails to "not exempt" on every ambiguity, so a genuinely
// malicious process can only lose the exemption, never gain one.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	// maintenanceMaxAncestry is the hard ancestor-walk bound.
	maintenanceMaxAncestry = 32
	// maintenanceMaxProcBytes bounds every proc-file read.
	maintenanceMaxProcBytes = 4096
	// maintenanceMaxArgs bounds `/proc/<pid>/cmdline` fields.
	maintenanceMaxArgs = 64
	// maintenanceMaxPathBytes bounds executable/script path tokens.
	maintenanceMaxPathBytes = 4096
)

// maintenanceRenameComms mirrors `ransom::MAINTENANCE_RENAME_COMMS` (kernel
// task names are truncated to 15 bytes).
var maintenanceRenameComms = map[string]struct{}{
	"apt":             {},
	"apt-get":         {},
	"apt-helper":      {},
	"apt.systemd.dai": {},
	"unattended-upgr": {},
	"dpkg":            {},
	"dpkg-trigger":    {},
	"dpkg-divert":     {},
	"dpkg-statoverri": {},
	"dpkg-preconfigu": {},
	"mandb":           {},
	"man-db":          {},
	"logrotate":       {},
	"rsyslog-rotate":  {},
	"ldconfig":        {},
	"ldconfig.real":   {},
	"update-alternat": {},
	"depmod":          {},
	"update-initramf": {},
	"mkinitramfs":     {},
	"systemd-hwdb":    {},
	"fc-cache":        {},
	"glib-compile-sc": {},
}

// maintenanceInterpreterComms are the shebang interpreters whose maintenance
// mode is verified through the script path, never through the comm alone.
var maintenanceInterpreterComms = map[string]struct{}{
	"python3": {},
	"python":  {},
	"sh":      {},
	"bash":    {},
	"dash":    {},
}

// maintenanceSystemdUnits is the closed set of packaged maintenance units whose
// root-owned members are treated as a verified chain (systemd places them there
// as root; a non-root process cannot join them).
var maintenanceSystemdUnits = map[string]struct{}{
	"apt-daily.service":           {},
	"apt-daily-upgrade.service":   {},
	"unattended-upgrades.service": {},
	"logrotate.service":           {},
	"man-db.service":              {},
}

// maintenanceTrustedRoots are the packaged system roots for executables and
// shebang scripts.
var maintenanceTrustedRoots = []string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"}

// maintenanceProc is one bounded `/proc/<pid>` snapshot used for the chain walk.
type maintenanceProc struct {
	PID            int
	PPID           int
	Comm           string
	EUID           uint32
	Exe            string
	ScriptVerified bool
	CgroupUnit     string
}

// ransomMaintenanceProbe is a variable so the escalation contract is testable
// without depending on the test runner's live PID namespace.
var ransomMaintenanceProbe = verifiedMaintenanceChain

// ransomProcExeHook resolves `/proc/<pid>/exe` for the operator allow-list. It
// is a variable for the same test-isolation reason.
var ransomProcExeHook = func(pid int) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
}

// ransomMaintenanceExempt reports whether an automatic tree kill must not be
// issued for the frozen TGID, and why. The operator allow-list wins over the
// heuristic chain (both release the freeze, but the reason is operator-auditable).
func (e *XDREngine) ransomMaintenanceExempt(event CoreRansomEvent) (string, bool) {
	if e == nil {
		return "", false
	}
	// The allow-list is operator intent. It only exists once the settings store
	// is initialized; before that (and in synthetic tests) the verified
	// maintenance chain is the only exemption source.
	if e.settings != nil {
		if exe, err := ransomProcExeHook(event.TGID); err == nil && exe != "" {
			if e.allowedProcess(exe) {
				return "operator allow_processes: " + filepath.Clean(exe), true
			}
		}
	}
	return ransomMaintenanceProbe(event.TGID)
}

// verifiedMaintenanceChain walks the live ancestry of one TGID and reports the
// verified maintenance member (or the empty string when nothing verifies).
func verifiedMaintenanceChain(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	table := make([]maintenanceProc, 0, 8)
	current := pid
	for step := 0; step < maintenanceMaxAncestry; step++ {
		entry, ok := readMaintenanceProc(current)
		if !ok {
			// The task or an ancestor vanished mid-walk: no verified chain
			// exists for that shape, so the normal response stays in force.
			return "", false
		}
		ppid := entry.PPID
		table = append(table, entry)
		if ppid <= 1 {
			break
		}
		current = ppid
	}
	return verifiedMaintenanceChainIn(pid, table)
}

// verifiedMaintenanceChainIn is the pure chain decision over a synthetic
// `/proc` snapshot (unit-testable, no live process access).
func verifiedMaintenanceChainIn(pid int, table []maintenanceProc) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	root, ok := findMaintenanceProc(table, pid)
	if !ok || root.EUID != 0 {
		return "", false
	}
	current := root
	for step := 0; step < maintenanceMaxAncestry; step++ {
		if maintenanceProcVerified(*current) {
			return fmt.Sprintf("verified system maintenance process %d (%s)", current.PID, current.Comm), true
		}
		if current.PPID <= 1 {
			return "", false
		}
		parent, ok := findMaintenanceProc(table, current.PPID)
		if !ok {
			return "", false
		}
		current = parent
	}
	return "", false
}

func findMaintenanceProc(table []maintenanceProc, pid int) (*maintenanceProc, bool) {
	for index := range table {
		if table[index].PID == pid {
			return &table[index], true
		}
	}
	return nil, false
}

// maintenanceProcVerified applies the strict per-entry contract.
func maintenanceProcVerified(entry maintenanceProc) bool {
	if entry.EUID != 0 {
		return false
	}
	if entry.ScriptVerified {
		// FIND-012: argv is untrusted task data, so a script-verified interpreter
		// additionally has to live in a packaged maintenance unit cgroup. A root
		// process outside apt/dpkg/unattended-upgrades cannot declare itself a
		// maintenance child merely by naming a /usr file in argv[1].
		if _, ok := maintenanceSystemdUnits[entry.CgroupUnit]; !ok {
			return false
		}
		// FIND-NEW-05: a verified shebang script is only meaningful for a known
		// interpreter whose real exe is a packaged system binary. A spoofable
		// comm alone is not sufficient: the exe must be non-empty, absolute and
		// under a trusted maintenance root (same packaged-root criterion as the
		// regular executable branch); ` (deleted)` is refused outright.
		if _, interpreter := maintenanceInterpreterComms[entry.Comm]; !interpreter {
			return false
		}
		if entry.Exe == "" || !filepath.IsAbs(entry.Exe) || strings.HasSuffix(entry.Exe, " (deleted)") {
			return false
		}
		return underMaintenanceRoot(entry.Exe)
	}
	if entry.CgroupUnit != "" {
		if _, ok := maintenanceSystemdUnits[entry.CgroupUnit]; ok {
			return true
		}
	}
	if entry.Exe == "" {
		return false
	}
	deleted := strings.HasSuffix(entry.Exe, " (deleted)")
	exe := strings.TrimSuffix(entry.Exe, " (deleted)")
	if !underMaintenanceRoot(exe) {
		return false
	}
	if _, ok := maintenanceRenameComms[entry.Comm]; !ok {
		return false
	}
	if deleted {
		// The package manager replaced its own binary during the upgrade. A
		// non-root attacker cannot replace a running root package manager.
		return true
	}
	base := filepath.Base(exe)
	return base == entry.Comm || strings.HasPrefix(base, entry.Comm)
}

func underMaintenanceRoot(path string) bool {
	if path == "" || len(path) > maintenanceMaxPathBytes || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, root := range maintenanceTrustedRoots {
		if strings.HasPrefix(path, root) {
			return true
		}
	}
	return false
}

// readMaintenanceProc reads one bounded `/proc/<pid>` snapshot. `false` means
// the task vanished or a required field was unreadable: not verifiable.
func readMaintenanceProc(pid int) (maintenanceProc, bool) {
	comm, ppid, err := readMaintenanceStat(pid)
	if err != nil {
		return maintenanceProc{}, false
	}
	euid, err := readMaintenanceEffectiveUID(pid)
	if err != nil {
		return maintenanceProc{}, false
	}
	exe := ""
	if target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err == nil {
		if len(target) > maintenanceMaxPathBytes {
			return maintenanceProc{}, false
		}
		exe = target
	}
	return maintenanceProc{
		PID:            pid,
		PPID:           ppid,
		Comm:           comm,
		EUID:           euid,
		Exe:            exe,
		ScriptVerified: maintenanceScriptVerified(pid, comm),
		CgroupUnit:     readMaintenanceCgroupUnit(pid),
	}, true
}

func readBoundedMaintenanceFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) > maintenanceMaxProcBytes {
		return nil, fmt.Errorf("proc file %s exceeds the bound", path)
	}
	return raw, nil
}

// readMaintenanceStat parses `/proc/<pid>/stat`: task name between the first
// '(' and the last ')' (it may legally contain spaces/parentheses) and PPID.
func readMaintenanceStat(pid int) (string, int, error) {
	raw, err := readBoundedMaintenanceFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", 0, err
	}
	text := string(raw)
	open := strings.IndexByte(text, '(')
	closeParenthesis := strings.LastIndexByte(text, ')')
	if open < 0 || closeParenthesis <= open+1 || closeParenthesis+2 >= len(text) {
		return "", 0, fmt.Errorf("proc stat is malformed")
	}
	comm := text[open+1 : closeParenthesis]
	if len(comm) > 64 || strings.ContainsAny(comm, "\x00\n") {
		return "", 0, fmt.Errorf("proc stat comm is invalid")
	}
	fields := strings.Fields(text[closeParenthesis+2:])
	if len(fields) < 2 {
		return "", 0, fmt.Errorf("proc stat has too few fields")
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil || ppid < 0 || ppid > 1<<30 {
		return "", 0, fmt.Errorf("proc stat ppid is invalid")
	}
	return comm, ppid, nil
}

// readMaintenanceEffectiveUID reads the second `Uid:` field (effective UID).
func readMaintenanceEffectiveUID(pid int) (uint32, error) {
	raw, err := readBoundedMaintenanceFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		rest, ok := strings.CutPrefix(line, "Uid:")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) < 2 {
			return 0, fmt.Errorf("proc status uid line is malformed")
		}
		euid, err := strconv.ParseUint(fields[1], 10, 32)
		if err != nil {
			return 0, fmt.Errorf("proc status euid is invalid")
		}
		return uint32(euid), nil
	}
	return 0, fmt.Errorf("proc status has no uid line")
}

// readMaintenanceCgroupUnit extracts the last `.service` component of the
// unified cgroup path, if any.
func readMaintenanceCgroupUnit(pid int) string {
	raw, err := readBoundedMaintenanceFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 {
			continue
		}
		path := parts[2]
		unit := path[strings.LastIndexByte(path, '/')+1:]
		if len(unit) <= 128 && strings.HasSuffix(unit, ".service") &&
			!strings.ContainsAny(unit, " \t\r") {
			return unit
		}
	}
	return ""
}

// readMaintenanceCmdline parses the NUL-separated argv, bounded in bytes and
// argument count.
func readMaintenanceCmdline(pid int) []string {
	raw, err := readBoundedMaintenanceFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil
	}
	args := make([]string, 0, 8)
	for _, field := range strings.Split(string(raw), "\x00") {
		if len(args) >= maintenanceMaxArgs {
			break
		}
		if field == "" {
			continue
		}
		args = append(args, field)
	}
	return args
}

// maintenanceScriptRoots is the narrow allowlist of packaged maintenance script
// trees. `argv[1]` of a root interpreter is attacker-controlled task data, so an
// arbitrary immutable `/usr/...` file is not enough: only the documented
// apt/dpkg/unattended-upgrade/logrotate helper trees are accepted (FIND-012).
var maintenanceScriptRoots = []string{
	"/usr/lib/apt/",
	"/usr/lib/dpkg/",
	"/usr/share/unattended-upgrades/",
	"/usr/lib/unattended-upgrades/",
	"/usr/lib/systemd/",
	"/usr/bin/apt",
	"/usr/bin/dpkg",
}

func maintenanceScriptPathAllowed(script string) bool {
	clean := filepath.Clean(script)
	if clean != script {
		return false
	}
	for _, root := range maintenanceScriptRoots {
		if strings.HasPrefix(clean, root) {
			return true
		}
	}
	return false
}

// maintenanceScriptVerified verifies shebang maintenance: a known interpreter
// running one root-owned, immutable system script. `sh -c`/`python3 -c` are not
// verifiable and stay unexempted.
func maintenanceScriptVerified(pid int, comm string) bool {
	if _, ok := maintenanceInterpreterComms[comm]; !ok {
		return false
	}
	args := readMaintenanceCmdline(pid)
	if len(args) < 2 || len(args) > maintenanceMaxArgs {
		return false
	}
	script := args[1]
	if script == "" || len(script) > maintenanceMaxPathBytes || !filepath.IsAbs(script) {
		return false
	}
	if !underMaintenanceRoot(script) || !maintenanceScriptPathAllowed(script) {
		return false
	}
	return maintenancePathChainImmutable(script)
}

// maintenancePathChainImmutable mirrors the Rust `path_chain_immutable_under`
// contract: every segment from `/` down to the script must be a non-symlink,
// group/world-write-free, root-owned component; the final component must be a
// regular file.
func maintenancePathChainImmutable(path string) bool {
	if !filepath.IsAbs(path) || len(path) > maintenanceMaxPathBytes {
		return false
	}
	clean := filepath.Clean(path)
	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	if len(parts) == 0 || parts[0] == "" || parts[0] == "." {
		return false
	}
	current := ""
	for index, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
		current += "/" + part
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return false
		}
		if index+1 < len(parts) && !info.IsDir() {
			return false
		}
		if index+1 == len(parts) && !info.Mode().IsRegular() {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return false
		}
		if stat.Mode&0o022 != 0 || stat.Uid != 0 {
			return false
		}
	}
	return true
}
