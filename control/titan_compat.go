// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 4 / Titan S1 pure root facade for internal/titan/integrity.
//
// Zero root-outbound references: every alias and wrapper forwards directly to
// internal/titan/integrity, internal/config or internal/state so the root
// composition keeps its historical package-main names without adding SCC edges.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
	titanintegrity "github.com/visiongaiatechnology/gedefense/control/internal/titan/integrity"
)

const (
	titanMaxAllowlist    = titanintegrity.MaxAllowlist
	titanMaxEventIDBytes = titanintegrity.MaxEventIDBytes
	titanMinReasonBytes  = titanintegrity.MinReasonBytes
	titanMaxReasonBytes  = titanintegrity.MaxReasonBytes
	titanDefaultLimit    = titanintegrity.DefaultLimit
	titanMaxLimit        = titanintegrity.MaxLimit
)

type TitanTrustState = titanintegrity.TrustState

const (
	TitanTrustAuthorized  = titanintegrity.TrustAuthorized
	TitanTrustTolerated   = titanintegrity.TrustTolerated
	TitanTrustUnexpected  = titanintegrity.TrustUnexpected
	TitanTrustCompromised = titanintegrity.TrustCompromised
)

type TitanCorrelation = titanintegrity.Correlation

const (
	TitanCorrelationObserved = titanintegrity.CorrelationObserved
	TitanCorrelationTemporal = titanintegrity.CorrelationTemporal
	TitanCorrelationNone     = titanintegrity.CorrelationNone
)

type TitanChangeType = titanintegrity.ChangeType

const (
	TitanChangeCreated     = titanintegrity.ChangeCreated
	TitanChangeModified    = titanintegrity.ChangeModified
	TitanChangeRemoved     = titanintegrity.ChangeRemoved
	TitanChangeAttributes  = titanintegrity.ChangeAttributes
	TitanChangeUnavailable = titanintegrity.ChangeUnavailable
)

const (
	TitanResponseObserved           = titanintegrity.ResponseObserved
	TitanResponseContained          = titanintegrity.ResponseContained
	TitanResponseContainUnavailable = titanintegrity.ResponseContainUnavailable
	TitanResponseContainFailed      = titanintegrity.ResponseContainFailed
	TitanResponseNoAction           = titanintegrity.ResponseNoAction
	TitanResponseReviewRequired     = titanintegrity.ResponseReviewRequired
)

type TitanSensorStatus = statecore.TitanSensorStatus
type TitanTrustCounts = statecore.TitanTrustCounts
type TitanCorrelationCounts = statecore.TitanCorrelationCounts
type TitanStatus = statecore.TitanStatus

type TitanEvent = titanintegrity.Event
type titanQuarantineItem = titanintegrity.QuarantineItem
type TitanQuarantineStatus = titanintegrity.QuarantineStatus
type titanContainResponse = titanintegrity.ContainResponse
type TitanRebaselineAcceptance = titanintegrity.RebaselineAcceptance
type titanPolicy = titanintegrity.Policy
type titanObservation = titanintegrity.Observation
type titanFileIdentity = titanintegrity.FileIdentity

type titanObserver = titanintegrity.Observer
type titanPackageOwner = titanintegrity.PackageOwner
type titanPackageVerifier = titanintegrity.PackageVerifier
type titanContextProvider = titanintegrity.ContextProvider
type titanContainmentResult = titanintegrity.ContainmentResult
type titanContainment = titanintegrity.Containment

type TitanDeps = titanintegrity.Deps
type TitanEngine = titanintegrity.Engine

func NewTitanEngine(cfg config.TitanConfig, deps TitanDeps) (*TitanEngine, error) {
	return titanintegrity.NewEngine(cfg, deps)
}

func newTitanPackageVerifier() titanPackageVerifier {
	return titanintegrity.NewPackageVerifier()
}

func readTitanIdentity(path string, maxBytes int64) titanFileIdentity {
	return titanintegrity.ReadFileIdentity(path, maxBytes)
}

func validateTitanReason(reason string) (string, error) {
	return titanintegrity.ValidateReason(reason)
}

func boundedTitanText(value string, limit int) string {
	return titanintegrity.BoundedText(value, limit)
}
