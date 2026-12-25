// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 4 / L7 pure root facade for control/internal/l7.
//
// Zero root-outbound references: every alias, constant and wrapper forwards
// exclusively to internal/l7, internal/config, internal/settings or
// internal/state so the root composition keeps its historical package-main
// names without adding SCC edges.

import (
	"net"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/l7"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

var (
	ErrL7ResourceLimit       = l7.ErrL7ResourceLimit
	ErrL7Unauthorized        = l7.ErrL7Unauthorized
	ErrL7UnsupportedEncoding = l7.ErrL7UnsupportedEncoding
)

const (
	l7SelfTestTimeout             = l7.SelfTestTimeout
	L7SelfTestPass                = l7.L7SelfTestPass
	L7SelfTestFail                = l7.L7SelfTestFail
	L7SelfTestNotAttached         = l7.L7SelfTestNotAttached
	L7SelfTestDisabled            = l7.L7SelfTestDisabled
	L7SelfTestUpstreamUnreachable = l7.L7SelfTestUpstreamUnreachable

	l7ProtocolVersion            = l7.ProtocolVersion
	l7SelfTestHeaderName         = l7.SelfTestHeaderName
	l7SelfTestPath               = l7.SelfTestPath
	l7SelfTestEvidenceWindow     = l7.SelfTestEvidenceWindow
	l7EdgeClientIPHeader         = l7.EdgeClientIPHeader
	l7EdgeSchemeHeader           = l7.EdgeSchemeHeader
	tlsPolicyUnconfiguredState   = l7.TLSPolicyUnconfigured
	tlsSNIStrikeWindow           = l7.TLSSNIStrikeWindow
	l7RateLimitRetryAfterSeconds = l7.RateLimitRetryAfterSeconds

	l7InlineUpstreamProbeTimeout   = l7.InlineUpstreamProbeTimeout
	l7InlineUpstreamDownEvent      = l7.InlineUpstreamDownEvent
	l7InlineUpstreamRecoveredEvent = l7.InlineUpstreamRecoveredEvent
	l7InlineUpstreamErrTimeout     = l7.InlineUpstreamErrTimeout
	l7InlineUpstreamErrRefused     = l7.InlineUpstreamErrRefused
	l7InlineUpstreamErrMissing     = l7.InlineUpstreamErrMissing
	l7InlineUpstreamErrPermission  = l7.InlineUpstreamErrPermission
	l7InlineUpstreamErrReset       = l7.InlineUpstreamErrReset
	l7InlineUpstreamErrGeneric     = l7.InlineUpstreamErrGeneric
)

type (
	L7Header                 = l7.L7Header
	L7InspectionRequest      = l7.L7InspectionRequest
	L7Finding                = l7.L7Finding
	L7InspectionResponse     = l7.L7InspectionResponse
	L7TLSClientHelloRequest  = l7.L7TLSClientHelloRequest
	L7TLSClientHelloResponse = l7.L7TLSClientHelloResponse
	L7Status                 = statecore.L7Status
	WebSurface               = statecore.WebSurface
	WebServer                = statecore.WebServer
	l7NormalizedRequest      = l7.NormalizedRequest

	L7Engine      = l7.L7Engine
	L7Service     = l7.L7Service
	L7EdgeService = l7.L7EdgeService

	TLSSecurityEngine       = l7.TLSSecurityEngine
	TLSClientHelloSummary   = l7.TLSClientHelloSummary
	TLSBehaviorState        = l7.TLSBehaviorState
	TLSFingerprintSignature = l7.TLSFingerprintSignature
	TLSFingerprintProfile   = l7.TLSFingerprintProfile
	TLSFingerprintSet       = l7.TLSFingerprintSet

	L7SelfTestOutcome   = l7.L7SelfTestOutcome
	L7SelfTestResult    = l7.L7SelfTestResult
	l7FabricApplyResult = l7.FabricApplyResult
	l7RuleView          = l7.RuleView
	l7MemoryBudget      = l7.MemoryBudget
	l7PeerCredentials   = l7.PeerCredentials
)

func NewTLSSecurityEngine(allowedDomains []string, floodThreshold, sniStrikeThreshold int, antiSpoof bool, maxTracked ...int) *TLSSecurityEngine {
	return l7.NewTLSSecurityEngine(allowedDomains, floodThreshold, sniStrikeThreshold, antiSpoof, maxTracked...)
}

func ParseClientHello(payload []byte) (TLSClientHelloSummary, error) {
	return l7.ParseClientHello(payload)
}

func InlinePathVerifiedBySelfTest(status L7Status, now time.Time) bool {
	return l7.InlinePathVerifiedBySelfTest(status, now)
}

func EvaluateL7Coverage(status L7Status, uptimeSeconds int64) string {
	return l7.EvaluateL7Coverage(status, uptimeSeconds)
}

func describeL7Coverage(coverage string) string {
	return l7.DescribeL7Coverage(coverage)
}

func discoverWebSurface() WebSurface {
	return l7.DiscoverWebSurface()
}

func describeWebSurface(surface WebSurface, attached bool) string {
	return l7.DescribeWebSurface(surface, attached)
}

func l7PeerCredentialsFromConn(conn net.Conn) (l7PeerCredentials, error) {
	return l7.PeerCredentialsFromConn(conn)
}

func applyL7FabricSettings(engine *L7Engine, cfg settings.L7FabricSettings, revision uint64) (l7FabricApplyResult, error) {
	return l7.ApplyFabricSettings(engine, cfg, revision)
}

func computeL7MemoryBudget(cfg settings.L7FabricSettings) l7MemoryBudget {
	return l7.ComputeMemoryBudget(cfg)
}

func describeL7RuleCatalog() []l7RuleView {
	return l7.DescribeRuleCatalog()
}

func aggregateL7Findings(findings []L7Finding) (int, int, []L7Finding) {
	return l7.AggregateFindings(findings)
}

func l7FindingSummary(findings []L7Finding) string {
	return l7.FindingSummary(findings)
}

func clampScore(score int) int {
	return l7.ClampScore(score)
}

func parseFlexibleIPv4(host string) net.IP {
	return l7.ParseFlexibleIPv4(host)
}

func minInt(a, b int) int {
	return l7.MinInt(a, b)
}

func maxInt(a, b int) int {
	return l7.MaxInt(a, b)
}

// Keep config import live for future wrapper additions.
var _ config.L7Config
