// Package-main compatibility types for control/internal/coreipc (Welle 2A).
//
// Every moved wire/DTO type keeps its historical package-main name as a type
// alias, so composite literals, field access and interface satisfaction are
// identical to the pre-move package. Welle 5 removes this facade.
package main

import "github.com/visiongaiatechnology/gedefense/control/internal/coreipc"

type CoreBpfGuardEvent = coreipc.CoreBpfGuardEvent
type CoreBpfGuardStatus = coreipc.CoreBpfGuardStatus
type CoreCellLSMDenyEvent = coreipc.CoreCellLSMDenyEvent
type CoreCredGuardEvent = coreipc.CoreCredGuardEvent
type CoreCredGuardStatus = coreipc.CoreCredGuardStatus
type CoreCrossViewEvent = coreipc.CoreCrossViewEvent
type CoreCrossViewStatus = coreipc.CoreCrossViewStatus
type CoreDnsEvent = coreipc.CoreDnsEvent
type CoreDnsStatus = coreipc.CoreDnsStatus
type CoreExecArgvEvent = coreipc.CoreExecArgvEvent
type CoreExecEvent = coreipc.CoreExecEvent
type CoreExecInodeEvent = coreipc.CoreExecInodeEvent
type CoreExecInodeStatus = coreipc.CoreExecInodeStatus
type CoreIngressHealth = coreipc.CoreIngressHealth
type CoreKernelHookEvent = coreipc.CoreKernelHookEvent
type CoreKernelHookStatus = coreipc.CoreKernelHookStatus
type CoreKernelProbeEvent = coreipc.CoreKernelProbeEvent
type CoreLockdownEvent = coreipc.CoreLockdownEvent
type CoreLockdownHealth = coreipc.CoreLockdownHealth
type CoreLockdownStatus = coreipc.CoreLockdownStatus
type CoreMalwareEvent = coreipc.CoreMalwareEvent
type CorePersistenceEvent = coreipc.CorePersistenceEvent
type CorePersistenceStatus = coreipc.CorePersistenceStatus
type CoreRansomEvent = coreipc.CoreRansomEvent
type CoreRansomStatus = coreipc.CoreRansomStatus
type CoreSecCritEvent = coreipc.CoreSecCritEvent
type CoreSecCritStatus = coreipc.CoreSecCritStatus
type CoreSelfGuardStatus = coreipc.CoreSelfGuardStatus
type CoreSelfTamperEvent = coreipc.CoreSelfTamperEvent
type CoreStyxFlowEvent = coreipc.CoreStyxFlowEvent
type CoreStyxFlowHealth = coreipc.CoreStyxFlowHealth
type CoreStyxIngressStatus = coreipc.CoreStyxIngressStatus
type CoreTitanExecHealth = coreipc.CoreTitanExecHealth
type CoreXdrKernelStatus = coreipc.CoreXdrKernelStatus
type MalwareScanResult = coreipc.MalwareScanResult
type QuarantineIdentity = coreipc.QuarantineIdentity
type TitanExecAllowIdentity = coreipc.TitanExecAllowIdentity
type TitanExecBatchResult = coreipc.TitanExecBatchResult
type TitanExecCoreStatus = coreipc.TitanExecCoreStatus
type CanaryAccessEvent = coreipc.CanaryAccessEvent
type CanaryEventBatch = coreipc.CanaryEventBatch
type CanaryBrokerStatus = coreipc.CanaryBrokerStatus
type CoreMalwareStatus = coreipc.CoreMalwareStatus
type CoreCrossViewReport = coreipc.CoreCrossViewReport
type CoreLockdownTriggerResult = coreipc.CoreLockdownTriggerResult
type CoreLockdownPhaseResult = coreipc.CoreLockdownPhaseResult
type CoreMalwareEventBatch = coreipc.CoreMalwareEventBatch
type CoreIngressEvent = coreipc.CoreIngressEvent
type CoreEgressDropEvent = coreipc.CoreEgressDropEvent
type CorePersistenceBaseline = coreipc.CorePersistenceBaseline
type WorkerCrashSample = coreipc.WorkerCrashSample
type WorkerGuardCoreStatus = coreipc.WorkerGuardCoreStatus
type KernelTrustInode = coreipc.KernelTrustInode
type KernelTrustStatus = coreipc.KernelTrustStatus
