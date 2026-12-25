//go:build !linux

// STATUS: DIAMANT VGT SUPREME
package integrity

import "errors"

func packageIntegritySupported() bool { return false }

func packageIntegritySupportedFor(string) (bool, string) {
	return false, "package integrity verification is only available on Linux"
}

func scanPackageIntegrity(string, string) (PackageIntegrityStatus, error) {
	return PackageIntegrityStatus{Available: false, Findings: []PackageIntegrityFinding{}}, errors.New("pacman integrity is only available on Linux")
}
