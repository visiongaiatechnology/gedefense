// Package-main compatibility facade for control/internal/coreipc (Welle 2A).
//
// The VGT4 transport, authentication/framing, wire DTOs and their strict
// parsers live in the Layer-2a package internal/coreipc. The historical
// package-main names stay available through the alias, constants, error
// identities and thin wrappers in coreipc_compat_*.go so not-yet-migrated
// callers and tests stay behavior-identical. No parser, MAC or transport logic
// is duplicated here; the validHardeningState catalogue validator delegates to
// internal/integrity (hardening_sysctl.go) and the small policy callbacks below
// are injected into the client. The facade is removed in Welle 5.
package main

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/integrity"
)

// CoreClient is the historical package-main name for the extracted VGT4 client.
// It is a true alias: every method, interface satisfaction and field layout is
// that of internal/coreipc.Client.
type CoreClient = coreipc.Client

// Kernel trust wire types keep their historical lower-case package-main names.
type kernelTrustInode = coreipc.KernelTrustInode
type kernelTrustStatus = coreipc.KernelTrustStatus

const kernelTrustMaxSyncEntries = coreipc.KernelTrustMaxSyncEntries

func parseKernelTrustStatus(response string) (kernelTrustStatus, error) {
	return coreipc.ParseKernelTrustStatus(response)
}

func encodeKernelTrustSyncPayload(inodes []kernelTrustInode) (string, error) {
	return coreipc.EncodeKernelTrustSyncPayload(inodes)
}

func encodeKernelTrustPair(inode kernelTrustInode) string {
	return coreipc.EncodeKernelTrustPair(inode)
}

// NewCoreClient loads the 32-byte IPC key and constructs the authenticated VGT4
// client. The root-owned domain validators are injected here (once, before the
// client is shared): the immutable built-in quarantine path boundary, the
// persistent-hardening profile validator bound to the shipped sysctl catalogue,
// and the TitanExec canonical wire path contract. internal/coreipc itself
// imports only Layer 1 (stdlib + internal/secguard); missing validators fail
// closed inside the moved methods.
func NewCoreClient(socket, keyPath string, timeout time.Duration) (*CoreClient, error) {
	client, err := coreipc.NewCoreClient(socket, keyPath, timeout)
	if err != nil {
		return nil, err
	}
	client.SetDomainValidators(coreipc.DomainValidators{
		QuarantinePath: validateQuarantinePathBuiltin,
		HardeningState: validHardeningState,
		TitanExecPath:  titanExecCanonicalPath,
	})
	return client, nil
}

// syncCoreAllowlist keeps the historical package-main helper name; the logic
// moved to internal/coreipc.SyncCoreAllowlist.
func syncCoreAllowlist(core *CoreClient, targets []string) error {
	return coreipc.SyncCoreAllowlist(core, targets)
}

// UserMalwareScan keeps the historical package-main entry point while the
// immutable built-in quarantine path boundary stays a root policy function. The
// callback is injected into the moved scanner so the policy cannot be relaxed
// and is not duplicated.
func UserMalwareScan(socketPath, path string, timeout time.Duration) (MalwareScanResult, error) {
	return coreipc.UserMalwareScanWithValidator(socketPath, path, timeout, validateQuarantinePathBuiltin)
}

// validHardeningState validates one persistent hardening profile state against
// the shipped sysctl control catalogue. The catalogue and its mask ceiling now
// live in internal/integrity (hardening_sysctl.go), so the root wrapper simply
// delegates; NewCoreClient still injects it into the IPC client as the
// HardeningState domain validator.
func validHardeningState(value string) bool {
	return integrity.ValidHardeningState(value)
}
