// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.1 / AP 6c: gateway edge for the authenticated offline-update upload.
//
// The public upload/reject routes are only reachable with a live server-side
// session and a fresh Argon2id password step-up proof (the existing AP-9 proof
// from gateway/stepup.go). The verified critical claim is attached to exactly
// one request and forwarded over the backend credential; the one-time proof and
// every client-supplied claim header are stripped by the proxy Director.
//
// Uploads are streamed to the control plane (no in-memory buffering), bounded by
// the same 1 GiB bundle cap as the backend plus a small multipart overhead, and
// serialized so one operator can never exhaust gateway memory with parallel
// uploads. Status is session-authenticated but does not need a step-up.

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// gatewayUpdateMaxBodyBytes mirrors the control-plane bundle cap plus multipart
// framing (documented sync point: control/internal/updater MaxBundleBytes and
// control/update_staging.go overhead). It is a variable only so tests can lower
// the bound; production never mutates it.
var gatewayUpdateMaxBodyBytes int64 = (1 << 30) + (1 << 20)

const (
	// gatewayUpdateBackendPath* are the trusted control-plane endpoints. The
	// public paths are mapped here, never taken from the request.
	gatewayUpdateUploadBackendPath = "/api/v1/updates/upload"
	gatewayUpdateStatusBackendPath = "/api/v1/updates/status"
	gatewayUpdateRejectBackendPath = "/api/v1/updates/reject"
	// gatewayUpdateRateRetryAfter is returned when an upload slot is busy.
	gatewayUpdateRateRetryAfter = "5"
)

// gatewayUpdateSlots serializes update uploads at the edge: at most one upload
// is in flight, so the streaming path cannot be turned into a memory/bandwidth
// amplifier. A second attempt is answered with 429 instead of being buffered.
var gatewayUpdateSlots = make(chan struct{}, 1)

// gatewayUpdateLimiter reuses the existing per-source failure limiter for the
// upload surface (bounded brute-force/oversize retries).
var gatewayUpdateLimiter = newLimiter()

// updateUpload handles POST /gateway/updates/upload.
func (g *gateway) updateUpload(w http.ResponseWriter, r *http.Request) {
	g.forwardUpdateRequest(w, r, gatewayUpdateUploadBackendPath, true)
}

// updateReject handles POST /gateway/updates/reject.
func (g *gateway) updateReject(w http.ResponseWriter, r *http.Request) {
	g.forwardUpdateRequest(w, r, gatewayUpdateRejectBackendPath, true)
}

// updateStatus handles GET /gateway/updates/status (no step-up).
func (g *gateway) updateStatus(w http.ResponseWriter, r *http.Request) {
	g.forwardUpdateRequest(w, r, gatewayUpdateStatusBackendPath, false)
}

// forwardUpdateRequest performs the session/step-up/cap gate and proxies exactly
// one request to the fixed backend path.
func (g *gateway) forwardUpdateRequest(w http.ResponseWriter, r *http.Request, backendPath string, critical bool) {
	session, ok := g.validateSession(w, r)
	if !ok {
		w.Header().Set("Cache-Control", "no-store")
		writeGatewayJSONError(w, http.StatusUnauthorized, "authorization required")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !g.sameOriginRequired(r) {
		writeGatewayJSONError(w, http.StatusForbidden, "origin rejected")
		return
	}
	remote := clientIP(r.RemoteAddr)
	now := time.Now()
	if !gatewayUpdateLimiter.allow(remote, now) {
		w.Header().Set("Retry-After", gatewayUpdateRateRetryAfter)
		writeGatewayJSONError(w, http.StatusTooManyRequests, "request limited")
		return
	}
	if r.Method == http.MethodPost {
		if r.ContentLength > gatewayUpdateMaxBodyBytes {
			gatewayUpdateLimiter.fail(remote, now)
			writeGatewayJSONError(w, http.StatusRequestEntityTooLarge, "update upload exceeds the accepted size")
			return
		}
		select {
		case gatewayUpdateSlots <- struct{}{}:
			defer func() { <-gatewayUpdateSlots }()
		default:
			gatewayUpdateLimiter.fail(remote, now)
			w.Header().Set("Retry-After", gatewayUpdateRateRetryAfter)
			writeGatewayJSONError(w, http.StatusTooManyRequests, "another update upload is already in progress")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, gatewayUpdateMaxBodyBytes)
	}

	ctx := context.WithValue(r.Context(), gatewaySessionContextKey{}, session.id)
	if critical {
		proof := strings.TrimSpace(r.Header.Get(gatewayStepUpProofHeader))
		if proof == "" {
			gatewayUpdateLimiter.fail(remote, now)
			writeGatewayJSONError(w, http.StatusForbidden, "critical step-up required")
			return
		}
		claim, handled := g.criticalClaimForRequest(w, r, session)
		if handled {
			if claim.Role == "" {
				gatewayUpdateLimiter.fail(remote, now)
				return
			}
		} else {
			gatewayUpdateLimiter.fail(remote, now)
			writeGatewayJSONError(w, http.StatusForbidden, "critical step-up required")
			return
		}
		ctx = context.WithValue(ctx, gatewayCriticalClaimKey{}, claim)
	}
	gatewayUpdateLimiter.success(remote)
	// The public path never reaches the backend; only the fixed trusted path does.
	r.URL.Path = backendPath
	r.URL.RawPath = ""
	g.proxy.ServeHTTP(w, r.WithContext(ctx))
}
