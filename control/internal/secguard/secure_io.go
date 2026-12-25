// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package secguard

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// RejectSymlink refuses a symbolic link at the final path component. A missing
// path is accepted (the caller is about to create it). It is the shared
// precondition of the atomic writer and the token/key loaders; directory
// components above the target are deliberately not covered by this check.
func RejectSymlink(path string) error {
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symbolic link: %s", path)
	}
	return nil
}

// AtomicWriteFile writes a file through a staging file and an atomic replace.
//
// Scope of the symlink guarantee: the final component is protected. RejectSymlink
// refuses a link at the target name and O_EXCL refuses one at the staging name, so
// neither can be redirected. Directories above the target are resolved by the
// kernel at open time and are NOT covered here. That is acceptable for the stores
// this serves, whose paths are operator configuration inside directories the
// service owns, and it is not acceptable for a path a request can influence -
// those go through OpenBeneath, which resolves every component relative to an
// already-open descriptor.
func AtomicWriteFile(path string, data []byte, mode os.FileMode) error {
	if err := RejectSymlink(path); err != nil {
		return err
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if closeErr != nil {
		_ = os.Remove(tmp)
		return closeErr
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	err = dir.Sync()
	closeErr = dir.Close()
	if err != nil {
		return err
	}
	return closeErr
}
