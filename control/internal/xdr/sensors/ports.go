// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package sensors

import (
	"errors"
	"syscall"
)

// QuarantineReserveBytes mirrors the 256 MiB free-space reserve enforced before
// staging new uploads into the Airlock quarantine directory.
const QuarantineReserveBytes uint64 = 256 << 20

// FilesystemFreeBytes returns the unprivileged-available free bytes of the
// filesystem containing path (statfs, no shell).
func FilesystemFreeBytes(path string) (uint64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(path, &stat); err != nil {
		return 0, err
	}
	if stat.Bsize <= 0 {
		return 0, errors.New("filesystem block size is not positive")
	}
	return stat.Bavail * uint64(stat.Bsize), nil
}

// clampScore bounds an inspection risk score to [0, 250] locally (matching
// internal/l7.ClampScore) so internal/xdr/sensors never imports peer Layer-3
// package internal/l7.
func clampScore(score int) int {
	if score < 0 {
		return 0
	}
	if score > 250 {
		return 250
	}
	return score
}
