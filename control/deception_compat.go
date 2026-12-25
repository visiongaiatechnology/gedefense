// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D compatibility facade for control/internal/deception.
//
// The canary deception engine (registry, deterministic material, policy
// reconciliation, local deployment fallback, access handling, kernel sensor and
// core transport) moved into the Layer-3 package internal/deception. This file
// keeps every historical package-main name available for the unchanged root
// tests and root callers. It contains no policy, material, deployment, sensor or
// response logic: only aliases and thin delegation wrappers.
//
// SCC note: this file deliberately references no root SCC type (no
// *ResponseEngine, *IncidentCorrelator, XDRIncident, *State or *CoreClient) and
// no port assertions. Its only root edge is CanaryType -> settings_compat.go.
// The correlator adapter lives in xdr_dag.go, so the production compat node
// stays outside the largest root SCC. The historical test-only factory and the
// CanarySensor test facade (now/lastStatus/poll) live in
// deception_compat_test.go and are therefore not part of the production graph.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/deception"
)

// Historical type names: true aliases, so field layout, JSON tags, method sets
// and error identity are those of internal/deception.
type (
	DeceptionException           = deception.Exception
	DeceptionValidationException = deception.ValidationException
	DeceptionSecurityException   = deception.SecurityException
	DeceptionAccessEvent         = deception.AccessEvent
	CanaryEventSource            = deception.CanaryEventSource
	coreCanaryDeployer           = deception.CoreCanaryDeployer
	coreCanaryRemover            = deception.CoreCanaryRemover
)

// Historical constant and sentinel names: the single source of truth is
// internal/deception.
const canaryRootPath = deception.CanaryRootPath

var (
	ErrCanaryOutsideRoot     = deception.ErrCanaryOutsideRoot
	ErrCanaryCoreUnavailable = deception.ErrCanaryCoreUnavailable
)

// DeceptionEngine is the historical package-main engine name. It is a wrapper
// (not a type alias) only because the frozen deception_test.go reads the
// unexported canaryContent seam; every other method is promoted from the
// embedded Layer-3 engine.
type DeceptionEngine struct{ *deception.Engine }

// canaryContent keeps the historical test seam on the root wrapper.
func (d *DeceptionEngine) canaryContent(path string, canaryType CanaryType) []byte {
	return d.Engine.CanaryContent(path, canaryType)
}

func NewDeceptionValidationException(msg string, err error) *DeceptionValidationException {
	return deception.NewValidationException(msg, err)
}

func NewDeceptionSecurityException(msg string, err error) *DeceptionSecurityException {
	return deception.NewSecurityException(msg, err)
}

// DeployCanaryFile deploys a realistic decoy file on disk if it does not exist
// with 0600 permissions (historical local fallback, unchanged semantics).
func DeployCanaryFile(path string, canaryType CanaryType) error {
	return deception.DeployCanaryFile(path, canaryType)
}
