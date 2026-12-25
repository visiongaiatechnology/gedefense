// STATUS: GOLD
package main

// Wave 2B: the signed policy store implementation moved to the Layer-2b package
// control/internal/policy. The package-main compatibility surface (PolicyStore
// wrapper, envelope/status aliases, BlockEntry alias, crypto adapter and trust
// accessors) lives in policy_compat.go.
//
// atomicWriteFile intentionally stays here as the documented shared entrypoint:
// its scope guarantee is asserted by root source-scanning tests and its many
// historical callers live in package main.

import (
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// atomicWriteFile writes a file through a staging file and an atomic replace.
//
// Scope of the symlink guarantee: the final component is protected. rejectSymlink
// refuses a link at the target name and O_EXCL refuses one at the staging name, so
// neither can be redirected. Directories above the target are resolved by the
// kernel at open time and are NOT covered here. That is acceptable for the stores
// this serves, whose paths are operator configuration inside directories the
// service owns, and it is not acceptable for a path a request can influence -
// those go through openBeneath, which resolves every component relative to an
// already-open descriptor.
//
// The implementation moved to control/internal/secguard (AtomicWriteFile) in
// Welle 1. This package-main wrapper keeps the historical entrypoint and its
// documented scope guarantee where callers and source-scanning guards expect it;
// rejectSymlink/openBeneath are forwarded through secguard_compat.go.
func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return secguard.AtomicWriteFile(path, data, mode)
}
