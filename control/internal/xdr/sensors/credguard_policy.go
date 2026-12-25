// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package sensors

// V6.4.1 AP E4: narrowly-scoped trust for the installed PQC OpenSSH session binary.
//
// A PQC admin login executes /opt/openssh-pqc/libexec/sshd-session, which reads the
// protected credential objects after authentication. The executable-inode gate initially saw
// it as untrusted and produced CREDENTIAL_READ_BLOCKED / NAME_PATH_MISMATCH noise. Only this
// exact, root-owned, non-group/world-writable regular file is granted ALLOW_CRED_READ; no
// other process, path or permission is relaxed and the read credit is not extended to ransom
// or pool-meta privileges.

import (
	"os"
	"syscall"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

const pqcSSHExecutablePath = "/opt/openssh-pqc/libexec/sshd-session"

// pqcSSHTrustStat is injectable so the trust decision is testable without root.
var pqcSSHTrustStat = os.Lstat

// pqcSSHTrustFlags returns the narrow trust flags for the exact PQC session path.
// Installed/present but unsafe nodes are refused; a missing path is simply "not installed".
func pqcSSHTrustFlags(path string) (uint8, string) {
	if path != pqcSSHExecutablePath {
		return 0, "not-pqc-session"
	}
	info, err := pqcSSHTrustStat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, "not-installed"
		}
		return 0, "stat-failed"
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, "not-regular"
	}
	if info.Mode().Perm()&0o022 != 0 {
		return 0, "group-world-writable"
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 {
		return 0, "not-root-owned"
	}
	return coreipc.ExecInodeAllowCredRead, ""
}
