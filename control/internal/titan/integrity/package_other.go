// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

//go:build !linux

package integrity

import (
	"context"
	"errors"
)

type unsupportedPackageVerifier struct{}

// NewPackageVerifier returns a fail-closed verifier on non-Linux platforms.
func NewPackageVerifier() PackageVerifier { return unsupportedPackageVerifier{} }

// Owner reports missing evidence on non-Linux platforms; the trust engine then
// lowers trust instead of assuming package ownership.
func (unsupportedPackageVerifier) Owner(context.Context, string) (PackageOwner, bool, error) {
	return PackageOwner{}, false, errors.New("package ownership evidence requires Linux")
}
