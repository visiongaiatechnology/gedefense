// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 5 / W5-S1 pure root facade for control/internal/httpapi.
//
// Zero root-outbound references: forwards exclusively to internal/httpapi so
// root handlers and tests keep their historical package-main names while
// migrating into Layer 4.

import (
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

var (
	operatorMessages           = httpapi.OperatorMessages
	requestIDPattern           = httpapi.RequestIDPattern
	errObserverUnavailable     = httpapi.ErrObserverUnavailable
	errCriticalUnavailable     = httpapi.ErrCriticalUnavailable
	errGatewayClaimUnavailable = httpapi.ErrGatewayClaimUnavailable
)

type (
	RateLimiter          = httpapi.RateLimiter
	ReplayGuard          = httpapi.ReplayGuard
	Role                 = httpapi.Role
	criticalStepUpProof  = httpapi.CriticalStepUpProof
	gatewayCriticalClaim = httpapi.GatewayCriticalClaim
	criticalAuthFailure  = httpapi.CriticalAuthFailure
	attemptLockout       = httpapi.AttemptLockout
	nonceReplayCache     = httpapi.NonceReplayCache
	undoEntry            = httpapi.UndoEntry
	confirmationRequest  = httpapi.ConfirmationRequest
)

const (
	undoEntryTTL = httpapi.UndoEntryTTL
	RoleObserver = httpapi.RoleObserver
	RoleOperator = httpapi.RoleOperator
	RoleCritical = httpapi.RoleCritical

	roleObserverName = httpapi.RoleObserverName
	roleOperatorName = httpapi.RoleOperatorName
	roleCriticalName = httpapi.RoleCriticalName

	observerTokenSuffix   = httpapi.ObserverTokenSuffix
	criticalKeySuffix     = httpapi.CriticalKeySuffix
	gatewayClaimKeySuffix = httpapi.GatewayClaimKeySuffix

	rbacCredentialMaxBytes = httpapi.RBACCredentialMaxBytes
	observerTokenRawBytes  = httpapi.ObserverTokenRawBytes
	criticalKeyMinBytes    = httpapi.CriticalKeyMinBytes

	directStepUpHeader    = httpapi.DirectStepUpHeader
	gatewayProxiedHeader  = httpapi.GatewayProxiedHeader
	gatewayProxiedValue   = httpapi.GatewayProxiedValue
	gatewayRoleHeader     = httpapi.GatewayRoleHeader
	gatewayStepUpHeader   = httpapi.GatewayStepUpHeader
	gatewayClaimTsHeader  = httpapi.GatewayClaimTsHeader
	gatewayClaimMACHeader = httpapi.GatewayClaimMACHeader

	criticalStepUpPurpose    = httpapi.CriticalStepUpPurpose
	criticalStepUpTTL        = httpapi.CriticalStepUpTTL
	criticalStepUpMaxTTL     = httpapi.CriticalStepUpMaxTTL
	criticalStepUpNonceBytes = httpapi.CriticalStepUpNonceBytes

	gatewayClaimWindow        = httpapi.GatewayClaimWindow
	gatewayClaimMaxNonceBytes = httpapi.GatewayClaimMaxNonceBytes
	gatewayClaimMinNonceBytes = httpapi.GatewayClaimMinNonceBytes

	nonceReplayCacheMaxEntries = httpapi.NonceReplayCacheMaxEntries
	nonceReplayCacheTTL        = httpapi.NonceReplayCacheTTL

	authLockoutFailureLimit  = httpapi.AuthLockoutFailureLimit
	authLockoutFailureWindow = httpapi.AuthLockoutFailureWindow
	authLockoutDuration      = httpapi.AuthLockoutDuration
	authLockoutMaxEntries    = httpapi.AuthLockoutMaxEntries

	rbacEventCooldown     = httpapi.RBACEventCooldown
	criticalStepUpDomain  = httpapi.CriticalStepUpDomain
	gatewayClaimDomain    = httpapi.GatewayClaimDomain
	directStepUpTokenHead = httpapi.DirectStepUpTokenHead
)

func writePublicError(w http.ResponseWriter, status int, message string) {
	httpapi.WritePublicError(w, status, message)
}
func writeJSON(w http.ResponseWriter, status int, v any) { httpapi.WriteJSON(w, status, v) }
func opaqueFaultMessage(status int) string               { return httpapi.OpaqueFaultMessage(status) }
func apiFault(w http.ResponseWriter, status int, internal error) {
	httpapi.APIFault(w, status, internal)
}
func apiError(w http.ResponseWriter, status int, publicMessage string, internal error) {
	httpapi.APIError(w, status, publicMessage, internal)
}
func decodeStrictJSON(w http.ResponseWriter, r *http.Request, max int64, dst any) error {
	return httpapi.DecodeStrictJSON(w, r, max, dst)
}

func NewRateLimiter(perMinute, burst int) *RateLimiter {
	return httpapi.NewRateLimiter(perMinute, burst)
}
func NewReplayGuard(window time.Duration) *ReplayGuard {
	return httpapi.NewReplayGuard(window)
}
func remoteIdentity(remoteAddr string) string { return httpapi.RemoteIdentity(remoteAddr) }

func RoleFromRequest(r *http.Request) Role              { return httpapi.RoleFromRequest(r) }
func withRole(r *http.Request, role Role) *http.Request { return httpapi.WithRole(r, role) }
func rbacCriticalID(value string) bool                  { return httpapi.RBACCriticalID(value) }
func canonicalCriticalPath(path string) (string, bool) {
	return httpapi.CanonicalCriticalPath(path)
}
func criticalManagementAction(method, path string) (string, bool) {
	return httpapi.CriticalManagementAction(method, path)
}
func requestIsGatewayProxied(r *http.Request) bool { return httpapi.RequestIsGatewayProxied(r) }
func remoteIsLoopback(remoteAddr string) bool      { return httpapi.RemoteIsLoopback(remoteAddr) }
func formatUnix(value int64) string                { return httpapi.FormatUnix(value) }

func newAttemptLockout(limit int, window, duration time.Duration, now func() time.Time) *attemptLockout {
	return httpapi.NewAttemptLockout(limit, window, duration, now)
}
func newNonceReplayCache(max int) *nonceReplayCache { return httpapi.NewNonceReplayCache(max) }
func parseBoundedUnix(value string) (int64, error)  { return httpapi.ParseBoundedUnix(value) }
func isLowerHex(value string, minLen, maxLen int) bool {
	return httpapi.IsLowerHex(value, minLen, maxLen)
}
func newCriticalAuthFailure(reason string, unavailable bool) criticalAuthFailure {
	return httpapi.NewCriticalAuthFailure(reason, unavailable)
}
func readRBACCredentialFile(path string, minBytes, maxBytes int) ([]byte, error) {
	return httpapi.ReadRBACCredentialFile(path, minBytes, maxBytes)
}
func rbacBoundedText(value string, max int) string {
	return httpapi.RBACBoundedText(value, max)
}
func issueCriticalStepUpProof(key []byte, now time.Time) (criticalStepUpProof, string, error) {
	return httpapi.IssueCriticalStepUpProof(key, now)
}
func verifyCriticalStepUpProof(token string, key []byte, now time.Time, nonces *nonceReplayCache) (criticalStepUpProof, error) {
	return httpapi.VerifyCriticalStepUpProof(token, key, now, nonces)
}
func gatewayClaimMAC(claimKey []byte, role, stepUp string, timestamp int64, nonce string) []byte {
	return httpapi.GatewayClaimMAC(claimKey, role, stepUp, timestamp, nonce)
}
