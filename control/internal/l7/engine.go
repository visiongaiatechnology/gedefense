// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// L7Engine evaluates one application-layer request or TLS handshake against a
// single immutable Fabric settings snapshot. Detection wiring is read from the
// snapshot, so an operator revision takes effect atomically on the next
// inspection and never mid-request.
type L7Engine struct {
	live             *l7Runtime
	normalizer       *L7Normalizer
	detectors        []l7Detector
	limiter          *L7RateLimiter
	xdr              XDRSink
	canBlock         func() bool
	responseDetector *l7ResponseDetector
	tls              *TLSSecurityEngine
	cms              CMSAdapter
	// airlock is the shared malware inspector. It is also used by the multipart
	// upload detector; M1.3 adds the raw-body detector for opaque POST/PUT bodies.
	airlock         AirlockInspector
	admissionSlots  chan struct{}
	inspectionSlots chan struct{}
	httpBlockSinkMu sync.RWMutex
	httpBlockSink   func(clientIP, method, path string, score int, findings []L7Finding, now time.Time)
}

func NewL7Engine(cfg config.L7Config, deps EngineDeps) (*L7Engine, error) {
	if err := validateL7EngineConfig(cfg); err != nil {
		return nil, err
	}
	patternDetector, err := newL7PatternDetector()
	if err != nil {
		return nil, err
	}
	ssrfDetector, err := newL7SSRFDetector(deps.EgressClassifier, deps.SelfCronMatcher)
	if err != nil {
		return nil, err
	}
	responseDetector, err := newL7ResponseDetector()
	if err != nil {
		return nil, err
	}
	var airlock AirlockInspector
	if deps.XDR != nil {
		airlock = deps.XDR.Airlock()
	}
	live := newL7Runtime(settings.DefaultL7FabricSettings(cfg), 0)
	engine := &L7Engine{
		live: live, normalizer: newL7NormalizerWithRuntime(cfg, live), limiter: newL7RateLimiterWithRuntime(cfg),
		xdr: deps.XDR, responseDetector: responseDetector, airlock: airlock,
		admissionSlots:  make(chan struct{}, cfg.MaxConcurrent),
		inspectionSlots: make(chan struct{}, cfg.MaxConcurrent),
		detectors:       []l7Detector{patternDetector, ssrfDetector, l7ProtocolDetector{}, l7EncodingDepthDetector{}, l7UploadDetector{live: live, airlock: airlock, isScriptableExt: deps.IsScriptableExt}},
	}
	engine.detectors = append(engine.detectors, l7RawBodyAirlockDetector{engine: engine})
	if cfg.TLSEnabled {
		engine.tls = NewTLSSecurityEngine(cfg.TLSAllowedDomains, cfg.TLSFloodThreshold, cfg.TLSSNIStrikeThreshold, cfg.TLSAntiSpoof, cfg.MaxTrackedClients)
		if cfg.TLSJA3File != "" {
			if err := engine.tls.LoadFingerprintFile(cfg.TLSJA3File); err != nil {
				return nil, fmt.Errorf("load TLS fingerprint set: %w", err)
			}
		}
	}
	engine.canBlock = func() bool {
		if deps.ReleaseStatus == nil {
			return false
		}
		return l7ReleaseGateAllowsBlock(deps.ReleaseStatus())
	}
	return engine, nil
}

// l7ReleaseGateAllowsBlock is the fail-closed policy for L7 WAF blocking.
//
// The normal enforcing phase blocks while the release is Ready. In a degraded
// phase the kernel enforcement can still be verified and retained (the release
// gate is fail-closed by design); pausing WAF blocking for an unrelated XDR or
// forensic-ledger degradation would turn a transient evidence problem into an
// HTTP-200 bypass for live attack traffic. A degraded phase therefore keeps WAF
// blocking when the kernel enforcement is verified, unless the blocker itself
// says that L7 is unavailable. An emergency stop always wins.
func l7ReleaseGateAllowsBlock(status state.ReleaseStatus) bool {
	if status.EmergencyStop {
		return false
	}
	if status.Phase == "enforce" && status.Ready {
		return true
	}
	if status.Phase != "degraded" ||
		!status.FailSafeVerified ||
		status.KernelPolicyState != "verified-enforce" {
		return false
	}
	for _, blocker := range status.Blockers {
		lower := strings.ToLower(strings.TrimSpace(blocker))
		if strings.HasPrefix(lower, "l7 ") || strings.Contains(lower, "l7 inspection") || strings.Contains(lower, "l7 inline") {
			return false
		}
	}
	return true
}

func validateL7EngineConfig(cfg config.L7Config) error {
	if cfg.MaxConcurrent < 1 || cfg.MaxBodyBytes < 0 || cfg.MaxInspectionBytes < cfg.MaxBodyBytes || cfg.MaxDecodedValues < 1 {
		return fmt.Errorf("%w: invalid engine resource bounds", settings.ErrL7InvalidRequest)
	}
	if cfg.AlertScore < 1 || cfg.BlockScore <= cfg.AlertScore || cfg.BlockScore > 250 {
		return fmt.Errorf("%w: invalid engine score thresholds", settings.ErrL7InvalidRequest)
	}
	if cfg.ClientRatePerMinute < 1 || cfg.ClientRateBurst < 1 || cfg.SensitiveRatePerMinute < 1 || cfg.SensitiveRateBurst < 1 || cfg.SensitiveGlobalRatePerMinute < 1 || cfg.SensitiveGlobalRateBurst < 1 {
		return fmt.Errorf("%w: invalid engine rate limits", settings.ErrL7InvalidRequest)
	}
	if cfg.MaxTrackedClients < 1 {
		return fmt.Errorf("%w: invalid engine tracking bound", settings.ErrL7InvalidRequest)
	}
	return nil
}

// LiveSettings returns the fabric revision that is actually active in the
// running engine. Restart-class keys keep their boot value here until the
// process is restarted, which is what the module API reports.
// AttachCMS wires the optional CMS detector and WordPress bridge. A nil engine
// keeps the historical L7 behavior exactly unchanged.
func (e *L7Engine) AttachCMS(cms CMSAdapter) {
	if e != nil {
		e.cms = cms
	}
}

// ObserveHTTPResponse lets the detector learn a CMS from a real response
// generator/header without making the inspection decision depend on it.
func (e *L7Engine) ObserveHTTPResponse(host string, headers http.Header, bodyPrefix []byte) {
	if e != nil && e.cms != nil {
		e.cms.ObserveResponse(host, headers, bodyPrefix)
	}
}

func (e *L7Engine) LiveSettings() settings.L7FabricSettings {
	if e == nil || e.live == nil {
		return settings.L7FabricSettings{}
	}
	return e.live.activeFabric()
}

// LiveRevision returns the fabric revision projected onto the running engine.
func (e *L7Engine) LiveRevision() uint64 {
	if e == nil || e.live == nil {
		return 0
	}
	snapshot := e.live.current()
	if snapshot == nil {
		return 0
	}
	return snapshot.revision
}

func (e *L7Engine) acquireAdmission(ctx context.Context) error {
	if e == nil || e.admissionSlots == nil {
		return fmt.Errorf("%w: l7 admission gate unavailable", settings.ErrL7InvalidRequest)
	}
	select {
	case e.admissionSlots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (e *L7Engine) releaseAdmission() {
	if e == nil || e.admissionSlots == nil {
		return
	}
	<-e.admissionSlots
}

func (e *L7Engine) Inspect(ctx context.Context, req L7InspectionRequest) (L7InspectionResponse, error) {
	response, _, err := e.inspect(ctx, req, nil, false)
	return response, err
}

func (e *L7Engine) InspectRaw(ctx context.Context, req L7InspectionRequest, body []byte) (L7InspectionResponse, NormalizedRequest, error) {
	return e.inspect(ctx, req, body, true)
}

func (e *L7Engine) inspect(ctx context.Context, req L7InspectionRequest, body []byte, raw bool) (L7InspectionResponse, NormalizedRequest, error) {
	if err := ctx.Err(); err != nil {
		return L7InspectionResponse{}, NormalizedRequest{}, err
	}
	snapshot := e.live.current()
	if snapshot == nil {
		return L7InspectionResponse{}, NormalizedRequest{}, fmt.Errorf("%w: l7 runtime configuration unavailable", settings.ErrL7InvalidRequest)
	}
	select {
	case e.inspectionSlots <- struct{}{}:
		defer func() { <-e.inspectionSlots }()
	case <-ctx.Done():
		return L7InspectionResponse{}, NormalizedRequest{}, ctx.Err()
	}
	// M4.4: a large raw body clearly carrying a signature-level payload is decided
	// on the raw bytes in bounded windows, before the recursive decode expansion.
	// This is what turns the historical inspection timeout (503) into a defined
	// 403/429 for an oversize exploit body.
	if raw && len(body) >= l7FastPassMinBodyBytes {
		if fast, handled := e.l7LargeBodyFastPath(req, body, snapshot); handled {
			return fast, NormalizedRequest{}, nil
		}
	}
	var normalized NormalizedRequest
	var err error
	if raw {
		normalized, err = e.normalizer.NormalizeRawWith(req, body, snapshot)
	} else {
		normalized, err = e.normalizer.NormalizeWith(req, snapshot)
	}
	if err != nil {
		return L7InspectionResponse{}, NormalizedRequest{}, err
	}
	now := time.Now().UTC()
	findings := make([]L7Finding, 0, 12)
	trustedAdmin := false
	relaxClient := false
	trustedEditor := false
	if e.cms != nil {
		e.cms.ObserveRequest(normalized)
		trustedAdmin = e.cms.Trusted(normalized.RemoteIP, normalized.Host, now)
		relaxClient = e.cms.ShouldRelax(normalized)
		trustedEditor = trustedAdmin && e.cms.TrustedEditorSurface(normalized)
	}
	if trustedAdmin {
		// The master lease bypasses only the client bucket; the sensitive-route
		// buckets remain active for login, XML-RPC and other credential surfaces.
		if allowed, scope := e.limiter.EvaluatePolicy(snapshot, normalized.RemoteIP, normalized.Host, normalized.RatePath, normalized.Method, now, true); !allowed {
			findings = append(findings, newL7Finding(
				"L7.RATE_LIMIT."+strings.ToUpper(strings.ReplaceAll(scope, "-", "_")), "rate-limit", "high", 95, 99,
				"request", normalized.RemoteIP+"|"+normalized.Host+"|"+normalized.Path, "Request rate exceeded the configured L7 budget",
			))
		}
	} else {
		clientRate, clientBurst := 0, 0
		if relaxClient && e.cms != nil {
			clientRate, clientBurst = e.cms.RelaxedClientBudget(normalized.Host)
		}
		if allowed, scope := e.limiter.evaluatePolicyWithBudget(snapshot, normalized.RemoteIP, normalized.Host, normalized.RatePath, normalized.Method, now, false, clientRate, clientBurst); !allowed {
			findings = append(findings, newL7Finding(
				"L7.RATE_LIMIT."+strings.ToUpper(strings.ReplaceAll(scope, "-", "_")), "rate-limit", "high", 95, 99,
				"request", normalized.RemoteIP+"|"+normalized.Host+"|"+normalized.Path, "Request rate exceeded the configured L7 budget",
			))
		}
	}
	for _, detector := range e.detectors {
		if err := ctx.Err(); err != nil {
			return L7InspectionResponse{}, NormalizedRequest{}, err
		}
		detected, detectErr := detector.Detect(ctx, normalized, snapshot)
		if detectErr != nil {
			return L7InspectionResponse{}, NormalizedRequest{}, detectErr
		}
		findings = append(findings, detected...)
		if len(findings) >= 64 {
			findings = findings[:64]
			break
		}
	}
	// M4.4: a well-known malware marker in the inspected body is evidence on its
	// own, independent of body size and content type.
	if len(normalized.Body) > 0 && len(findings) < 64 {
		findings = append(findings, l7BodyMarkerFindings(normalized.Body)...)
		if len(findings) > 64 {
			findings = findings[:64]
		}
	}
	if trustedEditor && len(findings) > 0 {
		// Suppress only the XSS false-positive family on exact VGT editor
		// actions. SQLi, LFI, PHP-tag and all other pattern families remain
		// active, as do protocol, encoding, upload and response checks.
		kept := findings[:0]
		for _, finding := range findings {
			if strings.HasPrefix(finding.RuleID, "L7.XSS.") {
				continue
			}
			kept = append(kept, finding)
		}
		findings = kept
	}
	if e.tls != nil && len(findings) < 64 {
		findings = append(findings, e.tls.RecordHTTPRequestForHost(normalized.RemoteIP, normalized.Host, now)...)
		if len(findings) > 64 {
			findings = findings[:64]
		}
	}
	kept, blockable := snapshot.applyRuleOverrides(findings)
	score, confidence, unique := AggregateFindings(kept)
	// Enforcement scope: mode=block is global, but a deployment may restrict which rules are allowed
	// to authorise a block. Findings outside the scope stay visible and still raise the alert score;
	// they simply cannot push a request over the block threshold.
	blockableScoped := make([]L7Finding, 0, len(blockable))
	for _, finding := range blockable {
		if snapshot.blockEligible(finding.RuleID) {
			blockableScoped = append(blockableScoped, finding)
		}
	}
	blockScore, _, _ := AggregateFindings(blockableScoped)
	response := L7InspectionResponse{
		RequestID: normalized.RequestID, Decision: "allow", Score: score, Confidence: confidence,
		Reason: "no finding crossed the alert threshold", BodySHA256: normalized.BodySHA256, Findings: unique,
	}
	if score >= snapshot.cfg.AlertScore && len(unique) > 0 {
		response.Decision = "observe"
		response.Reason = "security findings recorded"
	}
	// Only findings that are not marked alert-only may authorise a block. With
	// an empty operator registry the block score equals the aggregate score and
	// the historical behaviour is preserved exactly.
	if blockScore >= snapshot.cfg.BlockScore && len(unique) > 0 {
		if snapshot.cfg.Mode == "block" && e.releaseGateAllowsBlock() {
			response.Decision = "block"
			response.Enforced = true
			response.Reason = "request blocked by L7 policy"
			if l7OnlyRateLimitFindings(blockableScoped) {
				// M4.5: a pure rate-limit decision is classified separately for the
				// inline consumer (HTTP 429 + Retry-After). The decision string stays
				// "block" so socket producers that only know the block vocabulary
				// cannot fail open on an unknown verdict.
				response.RateLimit = true
				response.Reason = "request rate limit exceeded"
				response.RetryAfterSeconds = l7RateLimitRetryAfterSeconds
			}
		} else {
			response.Decision = "observe"
			response.Reason = "block threshold reached; release gate keeps L7 in observe"
		}
	}
	if e.xdr != nil && len(unique) > 0 {
		e.xdr.RecordL7Inspection(normalized, response)
	}
	e.notifyHTTPBlock(normalized, response)
	return response, normalized, nil
}

// SetHTTPBlockSink wires enforced HTTP L7 WAF blocks (non-rate-limit 403s) into
// downstream Kinetic correlation without introducing a package cycle.
func (e *L7Engine) SetHTTPBlockSink(sink func(clientIP, method, path string, score int, findings []L7Finding, now time.Time)) {
	if e == nil {
		return
	}
	e.httpBlockSinkMu.Lock()
	e.httpBlockSink = sink
	e.httpBlockSinkMu.Unlock()
}

func (e *L7Engine) notifyHTTPBlock(normalized NormalizedRequest, response L7InspectionResponse) {
	if e == nil || !response.Enforced || response.RateLimit || response.Decision != "block" {
		return
	}
	e.httpBlockSinkMu.RLock()
	sink := e.httpBlockSink
	e.httpBlockSinkMu.RUnlock()
	if sink != nil {
		sink(normalized.RemoteIP, normalized.Method, normalized.Path, response.Score, response.Findings, time.Now().UTC())
	}
}

// InspectTLSHandshake evaluates one ClientHello against the active snapshot and
// applies the operator rule registry, including the administrable unknown
// fingerprint behaviour.
func (e *L7Engine) InspectTLSHandshake(clientIP string, payload []byte, now time.Time) (TLSClientHelloSummary, []L7Finding, error) {
	if e == nil || e.tls == nil {
		return TLSClientHelloSummary{}, nil, errors.New("TLS inspection is disabled")
	}
	snapshot := e.live.current()
	if snapshot == nil || !snapshot.cfg.TLSEnabled {
		return TLSClientHelloSummary{}, nil, errors.New("TLS inspection is disabled")
	}
	if len(payload) == 0 || len(payload) > snapshot.cfg.TLSMaxClientHelloBytes {
		return TLSClientHelloSummary{}, nil, fmt.Errorf("%w: TLS ClientHello exceeds configured bound", ErrL7ResourceLimit)
	}
	if net.ParseIP(clientIP) == nil {
		return TLSClientHelloSummary{}, nil, fmt.Errorf("%w: invalid TLS client IP", settings.ErrL7InvalidRequest)
	}
	summary, findings := e.tls.InspectHandshakeDetailed(clientIP, payload, now)
	if len(findings) < 16 && snapshot.unknownFingerprint == "alert" && summary.JA3Hash != "" && !e.tls.KnowsFingerprint(summary.JA3Hash) {
		findings = append(findings, L7Finding{
			RuleID: "TLS.JA3.UNKNOWN", Category: "threat_signature", Severity: "low",
			Score: ClampScore(snapshot.unknownFingerprintScore), Confidence: 70,
			Location: "tls.client_hello.ja3", FingerprintType: "ja3", Fingerprint: summary.JA3Hash,
			Summary: "TLS ClientHello used a structurally valid fingerprint that is not part of the local signature set",
		})
	}
	kept, _ := snapshot.applyRuleOverrides(findings)
	return summary, kept, nil
}

// InspectResponse is implemented in l7_response.go and applies the operator
// rule registry from the active snapshot.

func (e *L7Engine) TLSFingerprintStatus() (version int, source string, signatures, profiles int) {
	if e == nil || e.tls == nil {
		return 0, "", 0, 0
	}
	return e.tls.FingerprintStatus()
}

func (e *L7Engine) releaseGateAllowsBlock() bool {
	return e.canBlock != nil && e.canBlock()
}

func FindingSummary(findings []L7Finding) string {
	if len(findings) == 0 {
		return ""
	}
	ids := make([]string, 0, MinInt(len(findings), 6))
	for i, finding := range findings {
		if i >= 6 {
			break
		}
		ids = append(ids, finding.RuleID)
	}
	return fmt.Sprintf("%d L7 finding(s): %s", len(findings), strings.Join(ids, ","))
}
