// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

import (
	"context"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// PackageOwner is package-manager ownership evidence for one path.
type PackageOwner struct {
	Manager string
	Package string
}

// PackageVerifier resolves package ownership with a bounded, local query.
// Missing evidence lowers trust and never authorizes an entry.
type PackageVerifier interface {
	Owner(ctx context.Context, path string) (PackageOwner, bool, error)
}

// BaselineRecord is the narrow FIM baseline projection required by the exec
// plan compiler.
type BaselineRecord struct {
	SHA256 string
	Size   int64
}

// BaselineLookup exposes the approved FIM baseline to the exec plan compiler.
type BaselineLookup interface {
	TitanBaselineRecord(path string) (BaselineRecord, uint64, bool)
}

// FileIdentity carries the bounded, non-symlink on-disk identity read by the
// host adapter for FIM digest verification.
type FileIdentity struct {
	SHA256  string
	Size    int64
	Exists  bool
	Regular bool
	Symlink bool
	Error   string
}

// ReadIdentityFunc reads a bounded, non-symlink file identity.
type ReadIdentityFunc func(path string, maxBytes int64) FileIdentity

// PlanDeps are the host evidence sources injected by the composition root. A
// nil verifier or nil ReadIdentity means missing evidence, never implicit trust.
type PlanDeps struct {
	Packages     PackageVerifier
	FIM          BaselineLookup
	ReadIdentity ReadIdentityFunc
}

// PolicyCore is the subset of the authenticated core client the syncer needs.
// It exists as an interface so the ordering/fail-safe contract is testable
// without a privileged core or a Unix socket.
type PolicyCore interface {
	TitanExecVersion() (string, error)
	TitanExecEpoch() (string, error)
	TitanExecStatus() (coreipc.TitanExecCoreStatus, error)
	TitanExecSetGlobal(mode, flags uint8) error
	TitanExecAllowAdd(path string) (coreipc.TitanExecAllowIdentity, error)
	TitanExecAllowAddBatch(paths []string) (coreipc.TitanExecBatchResult, error)
	TitanExecAllowDel(dev uint32, ino uint64) error
	TitanExecClear() error
	TitanExecScopeSet(cgroupID uint64, mode, flags uint8) error
	TitanExecScopeDel(cgroupID uint64) error
}
