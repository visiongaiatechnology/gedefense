// STATUS: DIAMANT VGT SUPREME
package core

// AP2 (2026-12-09): verified hosting-panel maintenance chains for
// `XDR.RANSOM_RENAME_STORM` only.
//
// A panel task such as aaPanel's `BT-Task` runs as root in `btpanel.service`
// and legitimately performs batch renames. It is not a package-manager task and
// must not be whitelisted through the spoofable `python3` task name. The proof is
// a three-way binding: root euid + closed panel unit cgroup + root-owned,
// immutable panel script/binary (the interpreter path stays closed). Entropy and
// memfd-exec rules never consult this file.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

var panelMaintenanceSystemdUnits = map[string]struct{}{
	"btpanel.service":        {},
	"psa.service":            {},
	"sw-cp-server.service":   {},
	"sw-engine.service":      {},
	"cpanel.service":         {},
	"directadmin.service":    {},
	"hestia.service":         {},
	"lscpd.service":          {},
	"ispconfig.service":      {},
	"keyhelp-server.service": {},
}

var panelMaintenanceRoots = []string{
	"/www/server/",
	"/usr/local/psa/",
	"/opt/psa/",
	"/usr/local/cpanel/",
	"/usr/local/directadmin/",
	"/usr/local/hestia/",
	"/usr/local/CyberCP/",
	"/usr/local/ispconfig/",
	"/opt/keyhelp/",
	"/home/clp/",
}

var panelMaintenanceInterpreterComms = map[string]struct{}{
	"BT-Task": {},
	"python3": {}, "python3.10": {}, "python3.11": {}, "python3.12": {}, "python3.13": {},
	"python": {}, "perl": {}, "sh": {}, "bash": {}, "dash": {},
	"php": {}, "php8.0": {}, "php8.1": {}, "php8.2": {}, "php8.3": {}, "php8.4": {}, "php8.5": {}, "php8.6": {},
}

// panelMaintenanceProbe is a test seam; production uses the live /proc verifier.
var panelMaintenanceProbe = verifiedPanelMaintenanceChain

// panelPathAllowed is the pure panel-root contract. Webroot segment names are
// rejected even when a root such as /home/clp/ would otherwise cover them.
func panelPathAllowed(path string) bool {
	if path == "" || len(path) > maintenanceMaxPathBytes || !filepath.IsAbs(path) {
		return false
	}
	if filepath.Clean(path) != path {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." ||
			segment == "wwwroot" || segment == "public_html" || segment == "htdocs" ||
			segment == "vhosts" || segment == "web" {
			return false
		}
	}
	for _, root := range panelMaintenanceRoots {
		if strings.HasPrefix(path, root) {
			return true
		}
	}
	return false
}

func panelPathMetadataVerified(path string) bool {
	if maintenancePathChainImmutable(path) {
		return true
	}
	if !panelPathAllowed(path) {
		return false
	}
	_, err := os.Lstat(path)
	if !errors.Is(err, os.ErrPermission) {
		return false
	}
	return panelRootOnlyLockedPrefixVerified("/", path, true)
}

// panelRootOnlyLockedPrefixVerified mirrors the Rust helper: when an
// unprivileged verifier hits EACCES inside a closed panel root (e.g. aaPanel's
// `drw------- root:root /www/server/panel/pyenv`), accept only if every
// reachable ancestor up to and including the locked directory is non-symlink,
// root-owned, non-group/world-writable, and the locked boundary denies all
// group/other access (mode & 0o077 == 0).
func panelRootOnlyLockedPrefixVerified(rootPrefix, path string, requireRoot bool) bool {
	if !filepath.IsAbs(path) || len(path) > maintenanceMaxPathBytes {
		return false
	}
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(rootPrefix, clean)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	parts := strings.Split(rel, string(filepath.Separator))
	if len(parts) < 2 {
		return false
	}
	current := rootPrefix
	for idx, part := range parts {
		if idx+1 >= len(parts) {
			return false
		}
		if part == "" || part == "." || part == ".." {
			return false
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Mode&0o022 != 0 || (requireRoot && stat.Uid != 0) {
			return false
		}
		if stat.Mode&0o077 == 0 {
			nextPath := filepath.Join(current, parts[idx+1])
			if _, nextErr := os.Lstat(nextPath); errors.Is(nextErr, os.ErrPermission) {
				return true
			}
		}
	}
	return false
}

var panelMaintenanceHelperComms = map[string]struct{}{
	"rm": {}, "mv": {}, "cp": {}, "find": {}, "tar": {}, "gzip": {}, "bzip2": {}, "xz": {}, "unzip": {},
}

func panelProcessVerified(pid int, comm, cgroupUnit, exe string) bool {
	if _, ok := panelMaintenanceSystemdUnits[cgroupUnit]; !ok {
		return false
	}
	if exe != "" && !strings.HasSuffix(exe, " (deleted)") &&
		panelPathAllowed(exe) && panelPathMetadataVerified(exe) {
		return true
	}
	if _, ok := panelMaintenanceHelperComms[comm]; ok &&
		exe != "" && !strings.HasSuffix(exe, " (deleted)") && underMaintenanceRoot(exe) {
		base := filepath.Base(exe)
		if base == comm || strings.HasPrefix(base, comm) {
			return true
		}
	}
	if _, ok := panelMaintenanceInterpreterComms[comm]; !ok {
		return false
	}
	args := readMaintenanceCmdline(pid)
	if len(args) < 2 || len(args) > maintenanceMaxArgs {
		return false
	}
	script := args[1]
	return panelPathAllowed(script) && panelPathMetadataVerified(script)
}

// panelMaintenanceProcVerified is the pure per-entry contract.
func panelMaintenanceProcVerified(entry maintenanceProc) bool {
	if entry.EUID != 0 {
		return false
	}
	if _, ok := panelMaintenanceSystemdUnits[entry.CgroupUnit]; !ok {
		return false
	}
	return entry.PanelVerified
}

// verifiedPanelMaintenanceChain verifies one live TGID. It is intentionally
// direct (the panel unit cgroup is inherited by its children), not a generic
// ancestry bypass.
func verifiedPanelMaintenanceChain(pid int) (string, bool) {
	if pid <= 1 {
		return "", false
	}
	entry, ok := readMaintenanceProc(pid)
	if !ok || !panelMaintenanceProcVerified(entry) {
		return "", false
	}
	return fmt.Sprintf("verified panel maintenance process %d (%s, unit=%s)", entry.PID, entry.Comm, entry.CgroupUnit), true
}
