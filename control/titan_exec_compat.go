// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 4 / Titan S2 pure root facade for internal/titan/exec.
//
// Zero root-outbound references: aliases and wrappers forward exclusively to
// internal/titan/exec, internal/settings and internal/state so the root
// composition keeps its historical package-main names without adding SCC edges.

import (
	"context"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	titanexec "github.com/visiongaiatechnology/gedefense/control/internal/titan/exec"
)

const (
	TitanExecSyncStateApplied           = titanexec.SyncStateApplied
	TitanExecSyncStatePending           = titanexec.SyncStatePending
	TitanExecSyncStateFailed            = titanexec.SyncStateFailed
	TitanExecSyncStateInactive          = titanexec.SyncStateInactive
	TitanExecSyncStateUnavailable       = titanexec.SyncStateUnavailable
	TitanExecSyncStateCapabilityMissing = titanexec.SyncStateCapabilityMissing

	titanExecCapabilityUnknown = titanexec.CapabilityUnknown
	titanExecCapabilityMissing = titanexec.CapabilityMissing

	titanExecPathBPFLSM = titanexec.PathBPFLSM
	titanExecPathNone   = titanexec.PathNone

	titanExecLSMActive   = titanexec.LSMActive
	titanExecLSMInactive = titanexec.LSMInactive

	titanExecOffsetsValid   = titanexec.OffsetsValid
	titanExecOffsetsInvalid = titanexec.OffsetsInvalid

	titanExecMaxEventsPerResponse  = titanexec.MaxEventsPerResponse
	titanExecMaxEventsPayloadBytes = titanexec.MaxEventsPayloadBytes

	titanExecHookBprm = titanexec.HookBprm
	titanExecHookMmap = titanexec.HookMmap

	titanExecActionAudit = titanexec.ActionAudit
	titanExecActionDeny  = titanexec.ActionDeny

	titanExecReasonNone          = titanexec.ReasonNone
	titanExecReasonUnlinked      = titanexec.ReasonUnlinked
	titanExecReasonTmpfs         = titanexec.ReasonTmpfs
	titanExecReasonMemfd         = titanexec.ReasonMemfd
	titanExecReasonNotAllowlist  = titanexec.ReasonNotAllowlist
	titanExecReasonWX            = titanexec.ReasonWX
	titanExecReasonAnonNoJit     = titanexec.ReasonAnonNoJit
	titanExecReasonReadFailure   = titanexec.ReasonReadFailure
	titanExecReasonStateNotRdy   = titanexec.ReasonStateNotRdy
	titanExecReasonCtimeMismatch = titanexec.ReasonCtimeMismatch
	titanExecReasonFSHard        = titanexec.ReasonFSHard
	titanExecReasonUntrustedPath = titanexec.ReasonUntrustedPath
	titanExecReasonNonRootOwner  = titanexec.ReasonNonRootOwner
	titanExecReasonWorldWritable = titanexec.ReasonWorldWritable
	titanExecReasonMax           = titanexec.ReasonMax

	titanExecProtExec = titanexec.ProtExec
)

type titanExecPolicySyncer = titanexec.PolicySyncer
type titanExecPolicyCore = titanexec.PolicyCore
type titanExecPlanDeps = titanexec.PlanDeps
type TitanExecSyncStatus = titanexec.SyncStatus
type CoreTitanExecEvent = titanexec.CoreTitanExecEvent

func NewTitanExecPolicySyncer(core titanexec.PolicyCore, events state.EventSink, cfg settings.RuntimeSettings, deps titanexec.PlanDeps) *titanexec.PolicySyncer {
	return titanexec.NewPolicySyncer(core, events, cfg, deps)
}

func titanExecUnavailableStatus() titanexec.SyncStatus {
	return titanexec.UnavailableStatus()
}

func boundedTitanExecText(err error) string {
	return titanexec.BoundedText(err)
}

func compileTitanExecPolicyPlan(ctx context.Context, cfg settings.TitanExecFabricSettings, deps titanexec.PlanDeps) (titanexec.PolicyPlan, error) {
	return titanexec.CompilePolicyPlan(ctx, cfg, deps)
}

func parseCoreTitanExecEvents(payload string) ([]titanexec.CoreTitanExecEvent, uint64, error) {
	return titanexec.ParseCoreTitanExecEvents(payload)
}
