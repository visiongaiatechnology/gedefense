// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package l7

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Exported protocol and contract constants consumed by root integration tests.
const (
	ProtocolVersion = l7ProtocolVersion

	SelfTestHeaderName     = l7SelfTestHeaderName
	SelfTestPath           = l7SelfTestPath
	SelfTestEvidenceWindow = l7SelfTestEvidenceWindow

	EdgeClientIPHeader    = l7EdgeClientIPHeader
	EdgeSchemeHeader      = l7EdgeSchemeHeader
	TLSPolicyUnconfigured = tlsPolicyUnconfiguredState
	TLSSNIStrikeWindow    = tlsSNIStrikeWindow

	RateLimitRetryAfterSeconds = l7RateLimitRetryAfterSeconds

	InlineUpstreamProbeTimeout   = l7InlineUpstreamProbeTimeout
	InlineUpstreamDownEvent      = l7InlineUpstreamDownEvent
	InlineUpstreamRecoveredEvent = l7InlineUpstreamRecoveredEvent
	InlineUpstreamErrTimeout     = l7InlineUpstreamErrTimeout
	InlineUpstreamErrRefused     = l7InlineUpstreamErrRefused
	InlineUpstreamErrMissing     = l7InlineUpstreamErrMissing
	InlineUpstreamErrPermission  = l7InlineUpstreamErrPermission
	InlineUpstreamErrReset       = l7InlineUpstreamErrReset
	InlineUpstreamErrGeneric     = l7InlineUpstreamErrGeneric
)

// Exported types for root white-box tests.
type (
	PatternDefinition = l7PatternDefinition
	Candidate         = l7Candidate
	RuntimeSnapshot   = l7RuntimeSnapshot
	Runtime           = l7Runtime
	UploadDetector    = l7UploadDetector
)

// PatternDefinitions returns a copy of the read-only built-in signature set.
func PatternDefinitions() []PatternDefinition {
	out := make([]PatternDefinition, len(l7PatternDefinitions))
	copy(out, l7PatternDefinitions)
	return out
}

func (d PatternDefinition) ID() string      { return d.id }
func (d PatternDefinition) Pattern() string { return d.pattern }
func (d PatternDefinition) Score() int      { return d.score }

// NewUploadDetectorForTest constructs an upload detector wired to a test airlock.
func NewUploadDetectorForTest(live *Runtime, airlock AirlockInspector) UploadDetector {
	return UploadDetector{live: live, airlock: airlock}
}

// BlockEligibleForTest exposes the enforce-scope rule gate check for unit tests.
func (r *RuntimeSnapshot) BlockEligibleForTest(ruleID string) bool {
	return r.blockEligible(ruleID)
}

// PrefilterMatches exposes the rule prefilter check for parity tests.
func PrefilterMatches(ruleID, lowered string) bool {
	return l7PrefilterMatches(ruleID, lowered)
}

// NewPatternDetector exposes the pattern detector constructor for unit tests.
func NewPatternDetector() (*l7PatternDetector, error) {
	return newL7PatternDetector()
}

// RawBodyFindingsForTest runs the large-body raw fast-pass scanner directly.
func RawBodyFindingsForTest(body []byte) []L7Finding {
	return l7RawBodyFindings(body)
}

// SharedFastPassDetectorSamePtr reports whether two calls return the cached detector.
func SharedFastPassDetectorForTest() (any, error) {
	return l7SharedFastPassDetector()
}

// Decode helpers exported for root WAF regression tests.
func DecodeTextBase64(value string, maxBytes int) (string, bool) {
	return decodeTextBase64(value, maxBytes)
}

func DecodeL7OverlongUTF8(value string, maxBytes int) (string, bool) {
	return decodeL7OverlongUTF8(value, maxBytes)
}

func DecodeL7NumericEntities(value string, maxBytes int) (string, bool) {
	return decodeL7NumericEntities(value, maxBytes)
}

func TruncateUTF8(value string, maxBytes int) string {
	return truncateUTF8(value, maxBytes)
}

func NewFinding(id, category, severity string, score, confidence int, location, evidence, summary string) L7Finding {
	return newL7Finding(id, category, severity, score, confidence, location, evidence, summary)
}

func BuildRuntimeSnapshot(cfgIn settings.L7FabricSettings, revision uint64) *RuntimeSnapshot {
	return buildL7RuntimeSnapshot(cfgIn, revision)
}

func NewRuntime(cfgIn settings.L7FabricSettings, revision uint64) *Runtime {
	return newL7Runtime(cfgIn, revision)
}

func ReleaseGateAllowsBlock(status state.ReleaseStatus) bool {
	return l7ReleaseGateAllowsBlock(status)
}

func CoverageRequired(mode string, enabled, attached bool) bool {
	return l7CoverageRequired(mode, enabled, attached)
}

func ConnectionLimit(maxConcurrent int) int {
	return l7ConnectionLimit(maxConcurrent)
}

func PrepareSocketPath(path string) error {
	return prepareL7SocketPath(path)
}

func GatewayMetadataHeader(name string) bool {
	return l7GatewayMetadataHeader(name)
}

func HopByHopHeaders(connectionValues []string) []string {
	return l7HopByHopHeaders(connectionValues)
}

func ResponseInspectionPrefix(body io.ReadCloser, contentEncoding string, maxDecoded int) ([]byte, io.ReadCloser, bool) {
	return l7ResponseInspectionPrefix(body, contentEncoding, maxDecoded)
}

func AllowedTLSHostname(allowed map[string]struct{}, host string) bool {
	return allowedTLSHostname(allowed, host)
}

func IsSensitiveSSRFHostWith(host string, classifier func(net.IP) (bool, string)) bool {
	return isSensitiveSSRFHostWith(host, classifier)
}

func SelfTestHeaderValue() string {
	return l7SelfTestHeaderValue()
}

func SelfTestPeerAuthorized(ctx context.Context, request *http.Request) bool {
	return l7SelfTestPeerAuthorized(ctx, request)
}

func PeerAuthorizedWithGroup(cfg config.L7Config, ctx context.Context, socketGID uint32) bool {
	return l7PeerAuthorizedWithGroup(cfg, ctx, socketGID)
}

func WithPeerCredentialsForTest(ctx context.Context, cred PeerCredentials) context.Context {
	return context.WithValue(ctx, l7PeerContextKey{}, cred)
}

func SanitizeInlineUpstreamProbeError(err error) string {
	return sanitizeInlineUpstreamProbeError(err)
}

func StaticAssetBudget(baseRate, baseBurst int) (int, int) {
	return l7StaticAssetBudget(baseRate, baseBurst)
}

func StaticAssetRequest(method, requestURI string) bool {
	return l7StaticAssetRequest(method, requestURI)
}

// Engine test hooks (never called by production code).

func (e *L7Engine) SetCanBlockForTest(fn func() bool) {
	e.canBlock = fn
}

func (e *L7Engine) SetAirlockForTest(a AirlockInspector) {
	e.airlock = a
	for i, d := range e.detectors {
		if up, ok := d.(l7UploadDetector); ok {
			up.airlock = a
			e.detectors[i] = up
		}
	}
}

func (e *L7Engine) RuntimeForTest() *Runtime {
	return e.live
}

func (e *L7Engine) AcquireAdmissionForTest(ctx context.Context) error {
	return e.acquireAdmission(ctx)
}

func (e *L7Engine) ReleaseAdmissionForTest() {
	e.releaseAdmission()
}

// TLSSecurityEngine test hooks.

func (e *TLSSecurityEngine) BehaviorForTest(ip string) (TLSBehaviorState, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	st, ok := e.behavior[ip]
	if !ok || st == nil {
		return TLSBehaviorState{}, false
	}
	return *st, true
}

func (e *TLSSecurityEngine) BehaviorLenForTest() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.behavior)
}

func (e *TLSSecurityEngine) HasBehaviorForTest(ip string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	_, ok := e.behavior[ip]
	return ok
}

func (e *TLSSecurityEngine) SetBehaviorForTest(ip string, st TLSBehaviorState) {
	e.mu.Lock()
	defer e.mu.Unlock()
	cp := st
	e.behavior[ip] = &cp
}

func (e *TLSSecurityEngine) DeleteBehaviorForTest(ip string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.behavior, ip)
}

// L7Service test hooks.

func NewServiceForTest(cfg config.L7Config, host StateHost) *L7Service {
	return &L7Service{cfg: cfg, state: host, errors: make(chan error, 1)}
}

func (s *L7Service) PublishStatusForTest(healthy bool) {
	s.publishStatus(healthy)
}

func (s *L7EdgeService) RuntimeConfigForTest() config.L7Config {
	return s.runtimeConfig()
}

func (s *L7Service) RecordSelfTestEvidenceForTest(result L7SelfTestResult) {
	s.recordSelfTestEvidence(result)
}

func (s *L7Service) ProbeInlineUpstreamForTest(ctx context.Context, result L7SelfTestResult) L7SelfTestResult {
	return s.probeInlineUpstream(ctx, result)
}

// L7EdgeService test hooks.

func NewEdgeServiceForTest(cfg config.L7Config, host StateHost) *L7EdgeService {
	return &L7EdgeService{cfg: cfg, state: host, errors: make(chan error, 1)}
}

func (s *L7EdgeService) StateHostForTest() StateHost {
	return s.state
}

func (s *L7EdgeService) PublishStatusForTest(healthy bool) {
	s.publishStatus(healthy)
}

func (s *L7EdgeService) SetRequestsForTest(v uint64)           { s.requests.Store(v) }
func (s *L7EdgeService) SetBlockedForTest(v uint64)            { s.blocked.Store(v) }
func (s *L7EdgeService) SetFindingsForTest(v uint64)           { s.findings.Store(v) }
func (s *L7EdgeService) SetResponseFindingsForTest(v uint64)   { s.responseFindings.Store(v) }
func (s *L7EdgeService) SetResponsesInspectedForTest(v uint64) { s.responsesInspected.Store(v) }
func (s *L7EdgeService) SetLastRequestUnixForTest(v int64)     { s.lastRequestUnix.Store(v) }

func (s *L7EdgeService) SetCountersForTest(requests, blocked, findings, responseFindings, responsesInspected uint64, lastUnix int64) {
	s.requests.Store(requests)
	s.blocked.Store(blocked)
	s.findings.Store(findings)
	s.responseFindings.Store(responseFindings)
	s.responsesInspected.Store(responsesInspected)
	s.lastRequestUnix.Store(lastUnix)
}

func (s *L7EdgeService) SetUpstreamTargetForTest(network, address string) {
	s.upstreamNetwork = network
	s.upstreamAddress = address
}

func (s *L7EdgeService) SetProbeConfigForTest(probe func(context.Context) error, interval, timeout time.Duration) {
	s.probeUpstream = probe
	s.probeInterval = interval
	s.probeTimeout = timeout
}

func (s *L7EdgeService) ObserveInlineUpstreamProbeForTest(err error, now time.Time) {
	s.observeInlineUpstreamProbe(err, now)
}

func (s *L7EdgeService) ProbeInlineUpstreamForTest(ctx context.Context) error {
	return s.probeInlineUpstream(ctx)
}

func (s *L7EdgeService) StartInlineUpstreamWatchdogForTest() {
	s.startInlineUpstreamWatchdog()
}

func (s *L7EdgeService) StopInlineUpstreamWatchdogForTest(ctx context.Context) {
	s.stopInlineUpstreamWatchdog(ctx)
}

// Runtime / RuntimeSnapshot test helpers for inspection.
func (r *Runtime) CurrentForTest() *RuntimeSnapshot {
	return r.current()
}

func (r *Runtime) ConfigForTest() config.L7Config {
	return r.config()
}

func (r *RuntimeSnapshot) ConfigForTest() settings.L7FabricSettings {
	return r.active
}

func (r *RuntimeSnapshot) SensitivePathForTest(path string) bool {
	return r.sensitivePath(path)
}

func (r *RuntimeSnapshot) ApplyRuleOverridesForTest(findings []L7Finding) ([]L7Finding, []L7Finding) {
	return r.applyRuleOverrides(findings)
}
