// STATUS: DIAMANT VGT SUPREME
package coreipc

// Exported views of the wire vocabularies that are mirrored from package-main
// settings constants while those namespaces have not migrated (Welle 2B/5).
// They exist for the root compatibility contract test
// (control/coreipc_compat_contract_test.go), which locks the mirrored values
// to their root originals so they cannot drift silently.

import "sort"

const (
	TitanExecSupportedVersion       = titanExecSupportedVersion
	TitanExecGlobalFlagRequireCtime = titanExecGlobalFlagRequireCtime
	TitanExecScopeFlagJitAllow      = titanExecScopeFlagJitAllow
	TitanExecMaxPolicyEntries       = titanExecMaxPolicyEntries
	TitanExecMaxPolicyScopes        = titanExecMaxPolicyScopes
)

const (
	LockdownModeLocked   = lockdownModeLocked
	LockdownModeUnlocked = lockdownModeUnlocked

	LockdownPhaseNameNet       = lockdownPhaseNameNet
	LockdownPhaseNameUSB       = lockdownPhaseNameUSB
	LockdownPhaseNameTB        = lockdownPhaseNameTB
	LockdownPhaseNameHardening = lockdownPhaseNameHardening
	LockdownPhaseNameBrokers   = lockdownPhaseNameBrokers
	LockdownPhaseNameCells     = lockdownPhaseNameCells
	LockdownPhaseNameSessions  = lockdownPhaseNameSessions
	LockdownPhaseNameDM        = lockdownPhaseNameDM

	LockdownSourceManual = lockdownSourceManual
	LockdownSourceUevent = lockdownSourceUevent
	LockdownSourcePolicy = lockdownSourcePolicy
	LockdownSourceTimer  = lockdownSourceTimer

	LockdownReasonManual              = lockdownReasonManual
	LockdownReasonUSBUnknown          = lockdownReasonUSBUnknown
	LockdownReasonTBUnknown           = lockdownReasonTBUnknown
	LockdownReasonScreenLock          = lockdownReasonScreenLock
	LockdownReasonTamper              = lockdownReasonTamper
	LockdownReasonXDRCritical         = lockdownReasonXDRCritical
	LockdownReasonBootTrust           = lockdownReasonBootTrust
	LockdownReasonPolicy              = lockdownReasonPolicy
	LockdownReasonWitnessEquivocation = lockdownReasonWitnessEquivocation
)

// LockdownCorePhaseNames returns the closed core-reported phase list.
func LockdownCorePhaseNames() []string {
	return append([]string(nil), lockdownCorePhaseNames...)
}

func LockdownSourceValid(source string) bool     { return lockdownSourceValid(source) }
func LockdownReasonValid(reason string) bool     { return lockdownReasonValid(reason) }
func LockdownCorePhaseValid(phase string) bool   { return lockdownCorePhaseValid(phase) }
func LockdownStatusPhaseValid(phase string) bool { return lockdownStatusPhaseValid(phase) }

// CanaryTypeTokens returns the sorted closed canary type vocabulary.
func CanaryTypeTokens() []string {
	out := make([]string, 0, len(canaryTypes))
	for token := range canaryTypes {
		out = append(out, token)
	}
	sort.Strings(out)
	return out
}

// CanaryTypeValid reports whether token is in the closed canary type vocabulary.
func CanaryTypeValid(token string) bool { return canaryTypes[token] }
