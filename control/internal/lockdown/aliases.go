// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package lockdown

// Welle 3D-5 (S4f): engine-local aliases and thin wrappers keep the moved
// source text and Audit-06/07 anchors literal while this Layer-3 package imports
// only Layers 1-2. There is no root import and no Layer-3 peer import.

import (
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Type aliases: the canonical settings, core-IPC, evidence and state DTOs stay
// in their own layers. Alias identity keeps JSON tags, method sets and error
// identity byte-identical to the pre-move engine.
type (
	StorageCipher             = secguard.StorageCipher
	SettingsStore             = settings.SettingsStore
	LockdownFabricSettings    = settings.LockdownFabricSettings
	LockdownPhaseView         = settings.LockdownPhaseView
	LockdownTriggerView       = settings.LockdownTriggerView
	LockdownClearView         = settings.LockdownClearView
	LockdownCooldownView      = settings.LockdownCooldownView
	LockdownSettingsView      = settings.LockdownSettingsView
	LockdownCoreView          = settings.LockdownCoreView
	LockdownStatusView        = settings.LockdownStatusView
	CoreClient                = coreipc.Client
	CoreLockdownStatus        = coreipc.CoreLockdownStatus
	CoreLockdownTriggerResult = coreipc.CoreLockdownTriggerResult
	CoreLockdownHealth        = coreipc.CoreLockdownHealth
	CoreLockdownEvent         = coreipc.CoreLockdownEvent
	CoreLockdownPhaseResult   = coreipc.CoreLockdownPhaseResult
	Event                     = state.Event
	XDRIncident               = state.XDRIncident
	AttackStoryNode           = state.AttackStoryNode
	GaiaCell                  = state.GaiaCell
	EvidenceRecord            = evidence.Record
	TriggerCandidate          = lockdownTriggerCandidate
)

const (
	lockdownModeLocked                = settings.LockdownModeLocked
	lockdownModeUnlocked              = settings.LockdownModeUnlocked
	lockdownCellScopeAll              = settings.LockdownCellScopeAll
	lockdownCellScopeHighRisk         = settings.LockdownCellScopeHighRisk
	lockdownMaxRequireSources         = settings.LockdownMaxRequireSources
	lockdownMaxCooldownSeconds        = settings.LockdownMaxCooldownSeconds
	lockdownMaxTargetsCap             = settings.LockdownMaxTargetsCap
	lockdownMaxDuressPathBytes        = settings.LockdownMaxDuressPathBytes
	lockdownMaxPhaseDetailBytes       = settings.LockdownMaxPhaseDetailBytes
	lockdownMaxTriggerReasonLen       = settings.LockdownMaxTriggerReasonLen
	lockdownMinTriggerReasonLen       = settings.LockdownMinTriggerReasonLen
	lockdownMigrationNote             = settings.LockdownMigrationNote
	lockdownStateDisarmed             = settings.LockdownStateDisarmed
	lockdownStateArmed                = settings.LockdownStateArmed
	lockdownStateTriggering           = settings.LockdownStateTriggering
	lockdownStateActive               = settings.LockdownStateActive
	lockdownStateClearing             = settings.LockdownStateClearing
	lockdownPhaseApplied              = settings.LockdownPhaseApplied
	lockdownPhasePartial              = settings.LockdownPhasePartial
	lockdownPhaseUnavailable          = settings.LockdownPhaseUnavailable
	lockdownPhaseUnsupported          = settings.LockdownPhaseUnsupported
	lockdownPhaseFailed               = settings.LockdownPhaseFailed
	lockdownPhaseNameNet              = settings.LockdownPhaseNameNet
	lockdownPhaseNameUSB              = settings.LockdownPhaseNameUSB
	lockdownPhaseNameTB               = settings.LockdownPhaseNameTB
	lockdownPhaseNameHardening        = settings.LockdownPhaseNameHardening
	lockdownPhaseNameProcesses        = settings.LockdownPhaseNameProcesses
	lockdownPhaseNameBrokers          = settings.LockdownPhaseNameBrokers
	lockdownPhaseNameCells            = settings.LockdownPhaseNameCells
	lockdownPhaseNameParserCells      = settings.LockdownPhaseNameParserCells
	lockdownPhaseNameSessions         = settings.LockdownPhaseNameSessions
	lockdownPhaseNameDM               = settings.LockdownPhaseNameDM
	lockdownPhaseNameKernelLockdown   = settings.LockdownPhaseNameKernelLockdown
	lockdownSourceManual              = settings.LockdownSourceManual
	lockdownSourceUevent              = settings.LockdownSourceUevent
	lockdownSourcePolicy              = settings.LockdownSourcePolicy
	lockdownSourceTimer               = settings.LockdownSourceTimer
	lockdownReasonManual              = settings.LockdownReasonManual
	lockdownReasonUSBUnknown          = settings.LockdownReasonUSBUnknown
	lockdownReasonTBUnknown           = settings.LockdownReasonTBUnknown
	lockdownReasonScreenLock          = settings.LockdownReasonScreenLock
	lockdownReasonTamper              = settings.LockdownReasonTamper
	lockdownReasonXDRCritical         = settings.LockdownReasonXDRCritical
	lockdownReasonBootTrust           = settings.LockdownReasonBootTrust
	lockdownReasonPolicy              = settings.LockdownReasonPolicy
	lockdownReasonWitnessEquivocation = settings.LockdownReasonWitnessEquivocation
	lockdownConfirmationTrigger       = settings.LockdownConfirmationTrigger
	lockdownConfirmationClear         = settings.LockdownConfirmationClear
	cellActionFreeze                  = config.CellActionFreeze
	encryptedStorageSchema            = secguard.EncryptedStorageSchema

	// Boot-trust verdicts are mirrored from the root boot-trust module (no
	// importable Layer-1 constant exists). The root parity test pins them.
	bootTrustStatusVerified     = "VERIFIED"
	bootTrustStatusObserve      = "OBSERVE"
	bootTrustStatusNotSupported = "NOT_SUPPORTED"

	BootTrustStatusVerified     = bootTrustStatusVerified
	BootTrustStatusObserve      = bootTrustStatusObserve
	BootTrustStatusNotSupported = bootTrustStatusNotSupported
)

var (
	lockdownPhaseOrder     = settings.LockdownPhaseOrder
	lockdownCorePhaseNames = settings.LockdownCorePhaseNames

	ErrLockdownDisabled        = errLockdownDisabled
	ErrLockdownLatched         = errLockdownLatched
	ErrLockdownNotLatched      = errLockdownNotLatched
	ErrLockdownBusy            = errLockdownBusy
	ErrLockdownEpochMismatch   = errLockdownEpochMismatch
	ErrLockdownCoreUnavailable = errLockdownCoreUnavailable
	ErrLockdownCapabilityMiss  = errLockdownCapabilityMiss
	ErrLockdownCooldown        = errLockdownCooldown
	ErrLockdownSourcesPending  = errLockdownSourcesPending
	ErrLockdownUnavailable     = coreipc.ErrLockdownUnavailable
)

func defaultLockdownFabricSettings() LockdownFabricSettings {
	return settings.DefaultLockdownFabricSettings()
}

func cloneLockdownFabricSettings(in LockdownFabricSettings) LockdownFabricSettings {
	return settings.CloneLockdownFabricSettings(in)
}

func effectiveLockdownSettings(in settings.RuntimeSettings) LockdownFabricSettings {
	return settings.EffectiveLockdownSettings(in)
}

func lockdownDefaults(defaults settings.RuntimeSettings) LockdownFabricSettings {
	return settings.LockdownDefaults(defaults)
}

func validateLockdownFabricSettings(in *LockdownFabricSettings) error {
	return settings.ValidateLockdownFabricSettings(in)
}

func validateLockdownDuressPath(path string) error {
	return settings.ValidateLockdownDuressPath(path)
}

func lockdownSourceValid(source string) bool   { return settings.LockdownSourceValid(source) }
func lockdownReasonValid(reason string) bool   { return settings.LockdownReasonValid(reason) }
func lockdownCorePhaseValid(phase string) bool { return settings.LockdownCorePhaseValid(phase) }
func lockdownStatusPhaseValid(phase string) bool {
	return settings.LockdownStatusPhaseValid(phase)
}

func lockdownTruncateText(value string, max int) string {
	return settings.LockdownTruncateText(value, max)
}

func lockdownSettingsView(in LockdownFabricSettings) LockdownSettingsView {
	return settings.BuildLockdownSettingsView(in)
}

func lockdownModeToken(mode string) (string, error)     { return coreipc.LockdownModeToken(mode) }
func lockdownReasonToken(reason string) (string, error) { return coreipc.LockdownReasonToken(reason) }
func lockdownSourceToken(source string) (string, error) { return coreipc.LockdownSourceToken(source) }
func validLockdownEpoch(value string) bool              { return coreipc.ValidLockdownEpoch(value) }
func protocolFieldValid(value string) bool              { return coreipc.ProtocolFieldValid(value) }

func readBoundedPrivateFile(path string, max int64) ([]byte, error) {
	return secguard.ReadBoundedPrivateFile(path, max)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return secguard.AtomicWriteFile(path, data, mode)
}

func randomID() string { return state.RandomID() }

// containsString mirrors the root helper word-for-word; no new import edge.
func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

// Fingerprint is the exported spelling of lockdownFingerprint for the root API
// facade. The internal name stays unchanged so Audit-06 anchors remain literal.
func Fingerprint(parts ...string) string { return lockdownFingerprint(parts...) }
