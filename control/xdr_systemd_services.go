// STATUS: DIAMANT VGT SUPREME
package main

// P0 (2026-12-08): verified protection for packaged systemd infrastructure
// services during the kernel ransomware sensor's rename-storm rule.
//
// The live incident killed systemd-networkd/journald/udevd because
// `/proc/<pid>/exe` is unreadable without CAP_SYS_PTRACE. `comm` is spoofable
// with prctl(PR_SET_NAME), so it is never an input here. The verified identity
// is the kernel-owned `/proc/<pid>/cgroup` path plus the unit-specific account
// contract; the kernel-side executable-inode filter in `exec_inode.rs` is the
// second, independent layer.

import (
	"fmt"
	"strings"
)

// coreSystemdServiceUnits is the closed set of packaged systemd infrastructure
// services protected from rename-storm escalation.
var coreSystemdServiceUnits = map[string]struct{}{
	"systemd-networkd.service":  {},
	"systemd-udevd.service":     {},
	"systemd-journald.service":  {},
	"systemd-resolved.service":  {},
	"systemd-timesyncd.service": {},
	"systemd-logind.service":    {},
}

// coreSystemdServiceProbe verifies the kernel-owned cgroup identity of a packaged
// systemd infrastructure service. It is a variable so the escalation contract is
// testable without depending on the test runner's live PID namespace.
var coreSystemdServiceProbe = verifiedCoreSystemdService

// verifiedCoreSystemdService reads one bounded `/proc/<pid>` snapshot and proves
// the process belongs to one of the closed systemd infrastructure units below
// `/system.slice/`. It intentionally does not require `/proc/<pid>/exe`; that
// link is exactly what is unreadable in the incident shape.
func verifiedCoreSystemdService(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	entry, ok := readMaintenanceProc(pid)
	if !ok {
		return "", false
	}
	if !coreSystemdServiceVerified(entry) {
		return "", false
	}
	return fmt.Sprintf("verified systemd infrastructure service %s (pid=%d)", entry.CgroupUnit, entry.PID), true
}

// coreSystemdServiceVerified is the pure per-entry contract for the rename-storm
// exemption.
func coreSystemdServiceVerified(entry maintenanceProc) bool {
	if _, ok := coreSystemdServiceUnits[entry.CgroupUnit]; !ok {
		return false
	}
	if !cleanSystemSlicePath(entry.CgroupPath, entry.CgroupUnit) {
		return false
	}
	return coreSystemdServiceEUIDAllowed(entry.CgroupUnit, entry.EUID)
}

func cleanSystemSlicePath(path, unit string) bool {
	if path == "" || len(path) > 1024 || !strings.HasPrefix(path, "/system.slice/") {
		return false
	}
	segments := strings.Split(path, "/")
	for index, segment := range segments {
		if index == 0 && segment == "" {
			continue
		}
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	rest := strings.TrimPrefix(path, "/system.slice/")
	parts := strings.Split(rest, "/")
	if len(parts) == 0 || parts[0] != unit {
		return false
	}
	for _, suffix := range parts[1:] {
		if suffix == "" || suffix == "." || suffix == ".." || !strings.HasSuffix(suffix, ".scope") {
			return false
		}
	}
	return true
}

// coreSystemdServiceEUIDAllowed enforces the unit-specific account contract:
// udevd/journald/logind run as root; the network/resolver/time daemons normally
// run as bounded system accounts. A login UID (>= 1000) never qualifies.
func coreSystemdServiceEUIDAllowed(unit string, euid uint32) bool {
	switch unit {
	case "systemd-networkd.service", "systemd-resolved.service", "systemd-timesyncd.service":
		return euid == 0 || (euid > 0 && euid < 1000)
	default:
		return euid == 0
	}
}

// readMaintenanceCgroupPath returns the unified cgroup-v2 path (`0::...`) of one
// PID, bounded and restricted to a clean absolute path.
func readMaintenanceCgroupPath(pid int) string {
	raw, err := readBoundedMaintenanceFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) != 3 || parts[0] != "0" || parts[1] != "" {
			continue
		}
		path := parts[2]
		if path == "" || len(path) > 1024 || !strings.HasPrefix(path, "/") ||
			strings.ContainsAny(path, "\x00\r\n\t ") {
			return ""
		}
		return path
	}
	return ""
}

// maintenanceUnitFromCgroupPath extracts the last `.service` component of a
// unified cgroup path. Nested scopes (`/unit.service/init.scope`) still expose
// the parent service, so the unit check does not depend on the last segment.
func maintenanceUnitFromCgroupPath(path string) string {
	segments := strings.Split(path, "/")
	for index := len(segments) - 1; index >= 0; index-- {
		unit := segments[index]
		if len(unit) <= 128 && strings.HasSuffix(unit, ".service") &&
			!strings.ContainsAny(unit, " \t\r") {
			return unit
		}
	}
	return ""
}
