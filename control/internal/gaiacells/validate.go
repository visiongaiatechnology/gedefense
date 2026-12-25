// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package gaiacells

// Gaia Cell identity validation: versioned contract, cgroup-v2 path jail,
// policy digest shape and allowlisted class/state/network values. The logic is
// unchanged from control/cells.go; ValidateCell is the exported wrapper the
// root XDR LSM policy builder uses, while validateGaiaCell stays the local
// spelling used by the engine and the moved tests.

import (
	"encoding/hex"
	"errors"
	"path/filepath"
	"strings"
)

// ValidateCell reports whether a Gaia Cell identity satisfies the versioned
// contract. It is the narrow Layer-3 export for the root XDR cell LSM builder.
func ValidateCell(cell GaiaCell) error {
	return validateGaiaCell(cell)
}

func validateGaiaCell(cell GaiaCell) error {
	if cell.Version != cellIdentityVersion || !validCellUUID(cell.UUID) || !validCellProfile(cell.Profile) ||
		len(cell.Label) > 128 || strings.ContainsRune(cell.Label, '\x00') ||
		cell.CgroupID == 0 || cell.Generation == 0 ||
		len(cell.PolicyDigest) != cellPolicyDigestSize ||
		!filepath.IsAbs(cell.CgroupPath) ||
		!strings.HasPrefix(filepath.Clean(cell.CgroupPath), "/sys/fs/cgroup/") ||
		cell.ObservedAt.IsZero() {
		return errors.New("Gaia Cell identity violates the versioned contract")
	}
	if _, err := hex.DecodeString(cell.PolicyDigest); err != nil {
		return errors.New("Gaia Cell policy digest is invalid")
	}
	switch cell.Class {
	case "application", "workspace", "vault", "microvm":
	default:
		return errors.New("Gaia Cell class is invalid")
	}
	switch cell.State {
	case "created", "running", "frozen", "stopped":
	default:
		return errors.New("Gaia Cell state is invalid")
	}
	switch cell.NetworkState {
	case "normal", "revoked", "guarded", "none":
	default:
		return errors.New("Gaia Cell network state is invalid")
	}
	return nil
}

func validCellProfile(value string) bool {
	if len(value) == 0 || len(value) > 32 || value[0] == '-' || value[len(value)-1] == '-' {
		return false
	}
	for _, character := range value {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
			return false
		}
	}
	return true
}

func validCellUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index, character := range value {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if character != '-' {
				return false
			}
			continue
		}
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
