//go:build !linux

// STATUS: DIAMANT VGT SUPREME
package secguard

import (
	"errors"
	"os"
)

// The component-wise jail is built on openat(2) and O_NOFOLLOW, which exist only
// on Linux. The other platforms are development hosts for this control plane, not
// deployment targets, so the honest behaviour is to refuse rather than to fall
// back to a path-based write whose guarantee would be weaker exactly where it
// matters. A silent downgrade of a security boundary is worse than a clear error.

const NoFollowFlag = 0

// ErrJailUnsupported is returned on non-Linux development hosts for every
// component-wise jail primitive. There is no weaker path-based fallback.
var ErrJailUnsupported = errors.New("component-wise path resolution requires Linux")

func EnsureCanaryDirectory(string) error { return ErrJailUnsupported }

func OpenBeneath(string, string, int, uint32) (*os.File, error) {
	return nil, ErrJailUnsupported
}

func RemoveBeneath(string, string) error {
	return ErrJailUnsupported
}

func RenameBeneath(string, string, string) error { return ErrJailUnsupported }

func JailPathIsSymlinked(string, string) bool { return false }
