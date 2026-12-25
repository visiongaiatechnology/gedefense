// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package integrity

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// readBoundedRegularFile reads a database file without following links and
// without trusting a file that changes while it is read.
func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, errors.New("package database file is not a regular non-symlink file")
	}
	if before.Size() <= 0 || before.Size() > maxBytes {
		return nil, errors.New("package database file size is outside the bound")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return nil, errors.New("package database file identity changed")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil || int64(len(raw)) > maxBytes {
		return nil, errors.New("package database file read rejected")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return nil, errors.New("package database file changed while reading")
	}
	return raw, nil
}

func rpmDatabasePresent(root string) bool {
	if info, err := os.Lstat(root); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	for _, name := range []string{"rpmdb.sqlite", "Packages", "rpmdb"} {
		if regularNonSymlinkFile(filepath.Join(root, name)) {
			return true
		}
	}
	return false
}

func regularNonSymlinkFile(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0
}

func nonSymlinkDirectory(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

// boundedPackageName keeps package names printable and bounded.
func boundedPackageName(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if len(value) > 200 {
		value = value[:200]
	}
	for _, character := range value {
		if character < 0x20 || character == 0x7f {
			return ""
		}
	}
	return value
}

// validOwnershipPath keeps the ownership query to a validated absolute path.
func validOwnershipPath(path string) bool {
	if len(path) == 0 || len(path) > config.TitanMaxPathBytes || strings.ContainsRune(path, '\x00') {
		return false
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	if path == string(filepath.Separator) {
		return false
	}
	return !strings.HasPrefix(path, "-")
}
