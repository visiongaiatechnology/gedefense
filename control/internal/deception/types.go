// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//
// Package deception is the Layer-3 canary deception engine (Welle 3D).
//
// It owns the canary registry, deterministic decoy material, the administrable
// deception policy projection, the symlink-safe local deployment fallback, the
// canary access handling (attack-story node, incident, reversible response) and
// the unprivileged sensor half that polls the privileged core for fanotify
// canary events. The logic moved 1:1 from control/deception.go and
// control/canary_sensor.go; policy order, anti-poisoning, nil semantics, lock
// order, JSON tags and error texts are unchanged.
//
// Layer 3 package: it imports only the standard library plus Layer 1/Layer 2
// packages (internal/state, internal/policy, internal/settings,
// internal/coreipc, internal/secguard). It imports no root symbol, no Layer-3
// peer and no internal/contracts. The root composition layer keeps the XDR
// wiring (xdr.go, xdr_lineage.go), the incident correlator adapter (xdr_dag.go),
// the HTTP handler, the settings projection and the compat facade
// (control/deception_compat.go).
package deception

import (
	"fmt"
	"time"
)

// EdgeCanaryTriggered is the causal edge type of a canary access node. The
// graph edge vocabulary stays in the root composition (S2 decision); this
// Layer-3 copy is contract-locked against the root constant by
// control/deception_compat_test.go, exactly like the coreipc canary-type
// vocabulary.
const EdgeCanaryTriggered = "CANARY_TRIGGERED"

// Typed Deception Error Hierarchy (Section 1.5.A Compliance)
type Exception struct {
	Message string
	Err     error
}

func (e *Exception) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *Exception) Unwrap() error { return e.Err }

type ValidationException struct{ Exception }
type SecurityException struct{ Exception }

func NewValidationException(msg string, err error) *ValidationException {
	return &ValidationException{Exception{Message: msg, Err: err}}
}

func NewSecurityException(msg string, err error) *SecurityException {
	return &SecurityException{Exception{Message: msg, Err: err}}
}

// AccessEvent encapsulates the kernel-level event when a canary is accessed.
type AccessEvent struct {
	CanaryPath         string    `json:"canary_path"`
	AccessorPID        int       `json:"accessor_pid"`
	AccessorStartTicks uint64    `json:"accessor_start_ticks,omitempty"`
	AccessorUID        uint32    `json:"accessor_uid"`
	AccessorComm       string    `json:"accessor_comm"`
	RemoteIP           string    `json:"remote_ip,omitempty"`
	Timestamp          time.Time `json:"timestamp"`
}

// deceptionPolicy is the administrable response posture of the canary grid.
type deceptionPolicy struct {
	enabled             bool
	containment         string
	correlateRemoteIP   bool
	unauthorizedScore   int
	systemAccessorScore int
}

// V6.4.0 AP 5 (B2c): versioned canary MAC domains. The deception master key is
// derived with the KMAC256 storage KDF (v2) in control/xdr.go; the canary
// content/token domains move to V2 with it. Canary tokens live only in memory
// and decoy content is derived deterministically per deployment revision, so
// there is no persisted MAC that would need a dual-verify legacy path: a
// restart re-derives both with the new key/domain.
const (
	canaryContentMACDomain = "VGT-CANARY-CONTENT-V2|"
	canaryTokenMACDomain   = "VGT-CANARY-TOKEN-V2|"
)
