// STATUS: DIAMANT VGT SUPREME
package coreipc

// Closed LOCKDOWN_* wire vocabulary (POINT 5, docs/POINT5-LOCKDOWN.md §5).
//
// The same tokens are still declared in the package-main settings vocabulary
// (lockdown_settings.go) until that namespace migrates. They are part of the
// core wire contract, so the canonical definitions for the IPC layer live with
// the client. coreipc_compat_contract_test.go in package main locks the root
// constants and validators to this copy so the two cannot drift silently.
const (
	lockdownModeLocked   = "locked"
	lockdownModeUnlocked = "unlocked"

	lockdownPhaseNameNet       = "net"
	lockdownPhaseNameUSB       = "usb"
	lockdownPhaseNameTB        = "tb"
	lockdownPhaseNameHardening = "hardening"
	lockdownPhaseNameBrokers   = "brokers"
	lockdownPhaseNameCells     = "cells"
	lockdownPhaseNameSessions  = "sessions"
	lockdownPhaseNameDM        = "dm"

	lockdownSourceManual = "manual"
	lockdownSourceUevent = "uevent"
	lockdownSourcePolicy = "policy"
	lockdownSourceTimer  = "timer"

	lockdownReasonManual              = "manual"
	lockdownReasonUSBUnknown          = "usb-unknown"
	lockdownReasonTBUnknown           = "tb-unknown"
	lockdownReasonScreenLock          = "screen-lock"
	lockdownReasonTamper              = "tamper"
	lockdownReasonXDRCritical         = "xdr-critical"
	lockdownReasonBootTrust           = "boot-trust-drift"
	lockdownReasonPolicy              = "policy"
	lockdownReasonWitnessEquivocation = "witness-equivocation"
)

// lockdownCorePhaseNames are the phase tokens the core reports in the
// LOCKDOWN_TRIGGER answer (§5/§6). "cells" is delegated to Go on purpose.
var lockdownCorePhaseNames = []string{
	lockdownPhaseNameNet, lockdownPhaseNameUSB, lockdownPhaseNameTB,
	lockdownPhaseNameHardening, lockdownPhaseNameBrokers,
}

func lockdownSourceValid(source string) bool {
	switch source {
	case lockdownSourceManual, lockdownSourceUevent, lockdownSourcePolicy, lockdownSourceTimer:
		return true
	}
	return false
}

func lockdownReasonValid(reason string) bool {
	switch reason {
	case lockdownReasonManual, lockdownReasonUSBUnknown, lockdownReasonTBUnknown,
		lockdownReasonScreenLock, lockdownReasonTamper, lockdownReasonXDRCritical,
		lockdownReasonBootTrust, lockdownReasonPolicy, lockdownReasonWitnessEquivocation:
		return true
	}
	return false
}

// lockdownCorePhaseValid reports the phase tokens the core reports in
// LOCKDOWN_TRIGGER's applied/unsupported csv.
func lockdownCorePhaseValid(phase string) bool {
	for _, candidate := range lockdownCorePhaseNames {
		if candidate == phase {
			return true
		}
	}
	return false
}

// lockdownStatusPhaseValid reports every phase token LOCKDOWN_STATUS may carry:
// the applied kernel phases, the delegated cells phase and the honestly
// unsupported phase-2 facts (sessions, dm).
func lockdownStatusPhaseValid(phase string) bool {
	switch phase {
	case lockdownPhaseNameNet, lockdownPhaseNameUSB, lockdownPhaseNameTB,
		lockdownPhaseNameHardening, lockdownPhaseNameBrokers,
		lockdownPhaseNameCells, lockdownPhaseNameSessions, lockdownPhaseNameDM:
		return true
	}
	return false
}
