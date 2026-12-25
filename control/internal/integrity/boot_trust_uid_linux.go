//go:build linux

// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"os"
	"syscall"
)

// fileInfoUid returns the owner uid of a stat result on Linux, used to refuse a
// signing input that a non-root account could have written.
func fileInfoUid(info os.FileInfo) (uint32, bool) {
	if info == nil {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return 0, false
	}
	return stat.Uid, true
}
