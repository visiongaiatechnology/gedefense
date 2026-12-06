// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

//go:build linux

package updater

import "syscall"

// mkfifo creates a named pipe for the FIND-016 non-regular-file regression.
func mkfifo(path string) error {
	return syscall.Mkfifo(path, 0o600)
}
