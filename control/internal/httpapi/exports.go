// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"fmt"
	"net/http"
	"time"
)

// Configure republishes the rate limit live without a restart.
func (l *RateLimiter) Configure(perMinute, burst int) error {
	if l == nil {
		return nil
	}
	if perMinute < 1 || burst < 1 || burst > perMinute {
		return fmt.Errorf("rate limit configuration is invalid")
	}
	l.mu.Lock()
	l.rate = float64(perMinute) / 60.0
	l.burst = float64(burst)
	for identity, bucket := range l.visitors {
		if bucket.tokens > l.burst {
			bucket.tokens = l.burst
		}
		l.visitors[identity] = bucket
	}
	l.mu.Unlock()
	return nil
}

// Exported response helpers.
func WritePublicError(w http.ResponseWriter, status int, message string) {
	writePublicError(w, status, message)
}
func WriteJSON(w http.ResponseWriter, status int, v any) { writeJSON(w, status, v) }
func OpaqueFaultMessage(status int) string               { return opaqueFaultMessage(status) }
func APIFault(w http.ResponseWriter, status int, internal error) {
	apiFault(w, status, internal)
}
func APIError(w http.ResponseWriter, status int, publicMessage string, internal error) {
	apiError(w, status, publicMessage, internal)
}
func DecodeStrictJSON(w http.ResponseWriter, r *http.Request, max int64, dst any) error {
	return decodeStrictJSON(w, r, max, dst)
}

// Exported disclosure allowlist.
var OperatorMessages = operatorMessages

// Exported rate-limit / replay helpers.
var RequestIDPattern = requestIDPattern

func RemoteIdentity(remoteAddr string) string { return remoteIdentity(remoteAddr) }

// Exported RBAC constants, types and helpers.
const (
	RoleObserverName = roleObserverName
	RoleOperatorName = roleOperatorName
	RoleCriticalName = roleCriticalName

	ObserverTokenSuffix   = observerTokenSuffix
	CriticalKeySuffix     = criticalKeySuffix
	GatewayClaimKeySuffix = gatewayClaimKeySuffix

	RBACCredentialMaxBytes = rbacCredentialMaxBytes
	ObserverTokenRawBytes  = observerTokenRawBytes
	CriticalKeyMinBytes    = criticalKeyMinBytes

	DirectStepUpHeader    = directStepUpHeader
	GatewayProxiedHeader  = gatewayProxiedHeader
	GatewayProxiedValue   = gatewayProxiedValue
	GatewayRoleHeader     = gatewayRoleHeader
	GatewayStepUpHeader   = gatewayStepUpHeader
	GatewayClaimTsHeader  = gatewayClaimTsHeader
	GatewayClaimMACHeader = gatewayClaimMACHeader

	CriticalStepUpPurpose    = criticalStepUpPurpose
	CriticalStepUpTTL        = criticalStepUpTTL
	CriticalStepUpMaxTTL     = criticalStepUpMaxTTL
	CriticalStepUpNonceBytes = criticalStepUpNonceBytes

	GatewayClaimWindow        = gatewayClaimWindow
	GatewayClaimMaxNonceBytes = gatewayClaimMaxNonceBytes
	GatewayClaimMinNonceBytes = gatewayClaimMinNonceBytes

	NonceReplayCacheMaxEntries = nonceReplayCacheMaxEntries
	NonceReplayCacheTTL        = nonceReplayCacheTTL

	AuthLockoutFailureLimit  = authLockoutFailureLimit
	AuthLockoutFailureWindow = authLockoutFailureWindow
	AuthLockoutDuration      = authLockoutDuration
	AuthLockoutMaxEntries    = authLockoutMaxEntries

	RBACEventCooldown     = rbacEventCooldown
	CriticalStepUpDomain  = criticalStepUpDomain
	GatewayClaimDomain    = gatewayClaimDomain
	DirectStepUpTokenHead = directStepUpTokenHead
)

type (
	CriticalStepUpProof  = criticalStepUpProof
	GatewayCriticalClaim = gatewayCriticalClaim
	CriticalAuthFailure  = criticalAuthFailure
	AttemptLockout       = attemptLockout
	NonceReplayCache     = nonceReplayCache
)

func WithRole(r *http.Request, role Role) *http.Request { return withRole(r, role) }
func RBACCriticalID(value string) bool                  { return rbacCriticalID(value) }
func CanonicalCriticalPath(path string) (string, bool)  { return canonicalCriticalPath(path) }
func CriticalManagementAction(method, path string) (string, bool) {
	return criticalManagementAction(method, path)
}
func RequestIsGatewayProxied(r *http.Request) bool { return requestIsGatewayProxied(r) }
func RemoteIsLoopback(remoteAddr string) bool      { return remoteIsLoopback(remoteAddr) }
func FormatUnix(value int64) string                { return formatUnix(value) }

func NewAttemptLockout(limit int, window, duration time.Duration, now func() time.Time) *AttemptLockout {
	return newAttemptLockout(limit, window, duration, now)
}
func (l *AttemptLockout) Locked(key string) (bool, time.Duration) { return l.locked(key) }
func (l *AttemptLockout) Fail(key string) (bool, time.Duration, bool) {
	return l.fail(key)
}
func (l *AttemptLockout) Success(key string) { l.success(key) }

func NewNonceReplayCache(max int) *NonceReplayCache { return newNonceReplayCache(max) }
func (c *NonceReplayCache) Claim(nonce string, expires, now time.Time) bool {
	return c.claim(nonce, expires, now)
}
func ParseBoundedUnix(value string) (int64, error)     { return parseBoundedUnix(value) }
func IsLowerHex(value string, minLen, maxLen int) bool { return isLowerHex(value, minLen, maxLen) }

func NewCriticalAuthFailure(reason string, unavailable bool) CriticalAuthFailure {
	return criticalAuthFailure{reason: reason, unavailable: unavailable}
}
func (f CriticalAuthFailure) Reason() string    { return f.reason }
func (f CriticalAuthFailure) Unavailable() bool { return f.unavailable }
