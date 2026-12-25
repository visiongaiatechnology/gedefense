// Package-main compatibility error identities for control/internal/coreipc.
//
// The aliases hold the exact same error values as internal/coreipc, so
// errors.Is/As keep classifying wrapped sentinels and capability facts.
package main

import "github.com/visiongaiatechnology/gedefense/control/internal/coreipc"

var (
	ErrBpfGuardUnavailable     = coreipc.ErrBpfGuardUnavailable
	ErrCredGuardUnavailable    = coreipc.ErrCredGuardUnavailable
	ErrCrossViewUnavailable    = coreipc.ErrCrossViewUnavailable
	ErrDnsUnavailable          = coreipc.ErrDnsUnavailable
	ErrExecArgvUnavailable     = coreipc.ErrExecArgvUnavailable
	ErrExecInodeUnavailable    = coreipc.ErrExecInodeUnavailable
	ErrKernelHooksUnavailable  = coreipc.ErrKernelHooksUnavailable
	ErrKernelProbeUnavailable  = coreipc.ErrKernelProbeUnavailable
	ErrLockdownUnavailable     = coreipc.ErrLockdownUnavailable
	ErrPersistenceUnavailable  = coreipc.ErrPersistenceUnavailable
	ErrRansomUnavailable       = coreipc.ErrRansomUnavailable
	ErrSecCritUnavailable      = coreipc.ErrSecCritUnavailable
	ErrSelfGuardUnavailable    = coreipc.ErrSelfGuardUnavailable
	ErrStyxIngressUnavailable  = coreipc.ErrStyxIngressUnavailable
	ErrStyxUnavailable         = coreipc.ErrStyxUnavailable
	ErrTitanExecUnavailable    = coreipc.ErrTitanExecUnavailable
	ErrWorkerGuardInactive     = coreipc.ErrWorkerGuardInactive
	ErrWorkerGuardUnavailable  = coreipc.ErrWorkerGuardUnavailable
	errCoreIPCMACLength        = coreipc.ErrCoreIPCMACLength
	errCoreIPCProtocolMismatch = coreipc.ErrCoreIPCProtocolMismatch
)
