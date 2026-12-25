// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"io"
	"net/http"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/l7"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Test-only package-main aliases/wrappers for control/internal/l7 so root
// integration and regression tests keep 100% assertion parity without exposing
// test helpers in production l7_compat.go.

type (
	l7PatternDefinition = l7.PatternDefinition
	l7Candidate         = l7.Candidate
	l7RuntimeSnapshot   = l7.RuntimeSnapshot
	l7UploadDetector    = l7.UploadDetector
)

var l7PatternDefinitions = l7.PatternDefinitions()

func l7PrefilterMatches(ruleID, lowered string) bool {
	return l7.PrefilterMatches(ruleID, lowered)
}

func newL7PatternDetector() (interface {
	Detect(context.Context, l7NormalizedRequest, *l7RuntimeSnapshot) ([]L7Finding, error)
}, error) {
	return l7.NewPatternDetector()
}

func l7RawBodyFindings(body []byte) []L7Finding {
	return l7.RawBodyFindingsForTest(body)
}

func l7SharedFastPassDetector() (any, error) {
	return l7.SharedFastPassDetectorForTest()
}

func NewL7Normalizer(cfg config.L7Config) *l7.L7Normalizer {
	return l7.NewL7Normalizer(cfg)
}

func NewL7RateLimiter(cfg config.L7Config) *l7.L7RateLimiter {
	return l7.NewL7RateLimiter(cfg)
}

func decodeTextBase64(value string, maxBytes int) (string, bool) {
	return l7.DecodeTextBase64(value, maxBytes)
}

func decodeL7OverlongUTF8(value string, maxBytes int) (string, bool) {
	return l7.DecodeL7OverlongUTF8(value, maxBytes)
}

func decodeL7NumericEntities(value string, maxBytes int) (string, bool) {
	return l7.DecodeL7NumericEntities(value, maxBytes)
}

func truncateUTF8(value string, maxBytes int) string {
	return l7.TruncateUTF8(value, maxBytes)
}

func newL7Finding(id, category, severity string, score, confidence int, location, evidence, summary string) L7Finding {
	return l7.NewFinding(id, category, severity, score, confidence, location, evidence, summary)
}

func buildL7RuntimeSnapshot(cfgIn settings.L7FabricSettings, revision uint64) *l7RuntimeSnapshot {
	return l7.BuildRuntimeSnapshot(cfgIn, revision)
}

func newL7Runtime(cfgIn settings.L7FabricSettings, revision uint64) *l7.Runtime {
	return l7.NewRuntime(cfgIn, revision)
}

func l7ReleaseGateAllowsBlock(status statecore.ReleaseStatus) bool {
	return l7.ReleaseGateAllowsBlock(status)
}

func l7CoverageRequired(mode string, enabled, attached bool) bool {
	return l7.CoverageRequired(mode, enabled, attached)
}

func l7ConnectionLimit(maxConcurrent int) int {
	return l7.ConnectionLimit(maxConcurrent)
}

func prepareL7SocketPath(path string) error {
	return l7.PrepareSocketPath(path)
}

func l7GatewayMetadataHeader(name string) bool {
	return l7.GatewayMetadataHeader(name)
}

func l7HopByHopHeaders(connectionValues []string) []string {
	return l7.HopByHopHeaders(connectionValues)
}

func l7ResponseInspectionPrefix(body io.ReadCloser, contentEncoding string, maxDecoded int) ([]byte, io.ReadCloser, bool) {
	return l7.ResponseInspectionPrefix(body, contentEncoding, maxDecoded)
}

func allowedTLSHostname(allowed map[string]struct{}, host string) bool {
	return l7.AllowedTLSHostname(allowed, host)
}

func l7SelfTestHeaderValue() string {
	return l7.SelfTestHeaderValue()
}

func l7SelfTestPeerAuthorized(ctx context.Context, request *http.Request) bool {
	return l7.SelfTestPeerAuthorized(ctx, request)
}

func l7PeerAuthorizedWithGroup(cfg config.L7Config, ctx context.Context, socketGID uint32) bool {
	return l7.PeerAuthorizedWithGroup(cfg, ctx, socketGID)
}

func withL7PeerCredentials(ctx context.Context, cred l7PeerCredentials) context.Context {
	return l7.WithPeerCredentialsForTest(ctx, cred)
}

func sanitizeInlineUpstreamProbeError(err error) string {
	return l7.SanitizeInlineUpstreamProbeError(err)
}

func l7StaticAssetBudget(baseRate, baseBurst int) (int, int) {
	return l7.StaticAssetBudget(baseRate, baseBurst)
}

func l7StaticAssetRequest(method, requestURI string) bool {
	return l7.StaticAssetRequest(method, requestURI)
}

func l7EdgeState(s *L7EdgeService) *State {
	if s == nil {
		return nil
	}
	if a, ok := s.StateHostForTest().(l7StateHostAdapter); ok {
		return a.state
	}
	return nil
}

func newL7ServiceForTest(cfg config.L7Config, state *State) *L7Service {
	return l7.NewServiceForTest(cfg, newL7StateHostAdapter(state))
}

func newL7EdgeServiceForTest(cfg config.L7Config, state *State) *L7EdgeService {
	return l7.NewEdgeServiceForTest(cfg, newL7StateHostAdapter(state))
}

func newL7AirlockAdapterForTest(a *AirlockInspector) l7.AirlockInspector {
	return l7AirlockAdapter{inner: a}
}

func newL7UploadDetectorForTest(live *l7.Runtime, a *AirlockInspector) l7UploadDetector {
	return l7.NewUploadDetectorForTest(live, newL7AirlockAdapterForTest(a))
}
