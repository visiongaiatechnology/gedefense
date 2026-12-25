// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

var (
	ErrObserverUnavailable     = errors.New("observer credential is not provisioned")
	ErrCriticalUnavailable     = errors.New("critical step-up key is not provisioned")
	ErrGatewayClaimUnavailable = errors.New("gateway critical claim key is not provisioned")
)

// ReadRBACCredentialFile reads one adjacent credential file under the strict
// 0600, regular non-symlink, owner-only policy.
func ReadRBACCredentialFile(path string, minBytes, maxBytes int) ([]byte, error) {
	if path == "" {
		return nil, errors.New("credential path is empty")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("credential path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("credential must be a regular non-symlink file")
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		return nil, fmt.Errorf("credential permissions are %#o, must be 0600", perm)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		owner := int(stat.Uid)
		if euid := os.Geteuid(); euid != 0 && owner != euid && owner != 0 {
			return nil, errors.New("credential must be owned by the control-plane account or root")
		}
	}
	if info.Size() < int64(minBytes) || info.Size() > int64(maxBytes) {
		return nil, errors.New("credential size is outside its bound")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < minBytes || len(raw) > maxBytes {
		return nil, errors.New("credential size is outside its bound")
	}
	return raw, nil
}

// RBACBoundedText clips diagnostic text to max bytes.
func RBACBoundedText(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	if max <= 1 {
		return value[:max]
	}
	return value[:max-1] + "..."
}

// IssueCriticalStepUpProof mints one short-lived, single-purpose direct proof.
func IssueCriticalStepUpProof(key []byte, now time.Time) (CriticalStepUpProof, string, error) {
	if len(key) < criticalKeyMinBytes {
		return CriticalStepUpProof{}, "", ErrCriticalUnavailable
	}
	nonce, err := secguard.RandomBytesHex(criticalStepUpNonceBytes)
	if err != nil {
		return CriticalStepUpProof{}, "", errors.New("step-up nonce could not be generated")
	}
	expires := now.UTC().Add(criticalStepUpTTL)
	payload := directStepUpTokenHead + "|" + formatUnix(expires.Unix()) + "|" + nonce
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(criticalStepUpDomain))
	mac.Write([]byte(payload))
	token := payload + "|" + hex.EncodeToString(mac.Sum(nil))
	return CriticalStepUpProof{Nonce: nonce, ExpiresAt: expires}, token, nil
}

// VerifyCriticalStepUpProof checks authenticity, bounded expiry and single use
// of one direct step-up proof.
func VerifyCriticalStepUpProof(token string, key []byte, now time.Time, nonces *NonceReplayCache) (CriticalStepUpProof, error) {
	if len(key) < criticalKeyMinBytes {
		return CriticalStepUpProof{}, ErrCriticalUnavailable
	}
	token = strings.TrimSpace(token)
	if token == "" || len(token) > 256 {
		return CriticalStepUpProof{}, errors.New("step-up proof is empty or oversized")
	}
	parts := strings.Split(token, "|")
	if len(parts) != 4 || parts[0] != directStepUpTokenHead {
		return CriticalStepUpProof{}, errors.New("step-up proof has an unknown shape")
	}
	expires, err := parseBoundedUnix(parts[1])
	if err != nil {
		return CriticalStepUpProof{}, errors.New("step-up proof expiry is not a timestamp")
	}
	nonce := parts[2]
	if !isLowerHex(nonce, 2*criticalStepUpNonceBytes, 2*criticalStepUpNonceBytes) {
		return CriticalStepUpProof{}, errors.New("step-up proof nonce is malformed")
	}
	if !isLowerHex(parts[3], sha256.Size*2, sha256.Size*2) {
		return CriticalStepUpProof{}, errors.New("step-up proof MAC is malformed")
	}
	expiry := time.Unix(expires, 0).UTC()
	if !now.UTC().Before(expiry) {
		return CriticalStepUpProof{}, errors.New("step-up proof has expired")
	}
	if expiry.After(now.UTC().Add(criticalStepUpMaxTTL)) {
		return CriticalStepUpProof{}, errors.New("step-up proof expiry is outside its bound")
	}
	payload := directStepUpTokenHead + "|" + parts[1] + "|" + nonce
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(criticalStepUpDomain))
	mac.Write([]byte(payload))
	want := mac.Sum(nil)
	got, decodeErr := hex.DecodeString(parts[3])
	if decodeErr != nil || !hmac.Equal(got, want) {
		return CriticalStepUpProof{}, errors.New("step-up proof MAC does not verify")
	}
	if nonces == nil || !nonces.Claim(nonce, expiry, now.UTC()) {
		return CriticalStepUpProof{}, errors.New("step-up proof was already used")
	}
	return CriticalStepUpProof{Nonce: nonce, ExpiresAt: expiry}, nil
}

// GatewayClaimMAC produces the exact HMAC-SHA256 used by both the gateway and
// control plane to authenticate critical role claims.
func GatewayClaimMAC(claimKey []byte, role, stepUp string, timestamp int64, nonce string) []byte {
	mac := hmac.New(sha256.New, claimKey)
	mac.Write([]byte(gatewayClaimDomain))
	mac.Write([]byte(role + "|" + stepUp + "|" + formatUnix(timestamp) + "|" + nonce))
	return mac.Sum(nil)
}

// VerifyGatewayCriticalClaim verifies all four gateway claim headers as one
// authenticated, fresh, non-replayed fact.
func VerifyGatewayCriticalClaim(r *http.Request, claimKey []byte, now time.Time, replays *NonceReplayCache) (GatewayCriticalClaim, CriticalAuthFailure) {
	if r == nil {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim requires a request", false)
	}
	if len(claimKey) < criticalKeyMinBytes {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("gateway claim key is unavailable", true)
	}
	role := strings.TrimSpace(r.Header.Get(gatewayRoleHeader))
	stepUpValue := strings.TrimSpace(r.Header.Get(gatewayStepUpHeader))
	tsValue := strings.TrimSpace(r.Header.Get(gatewayClaimTsHeader))
	macValue := strings.TrimSpace(r.Header.Get(gatewayClaimMACHeader))
	if role != criticalStepUpPurpose || stepUpValue == "" || tsValue == "" || macValue == "" {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim is incomplete", false)
	}
	method, nonce, ok := strings.Cut(stepUpValue, ":")
	if !ok || method != "password" || !isLowerHex(nonce, gatewayClaimMinNonceBytes, gatewayClaimMaxNonceBytes) {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim purpose is not accepted", false)
	}
	timestamp, err := parseBoundedUnix(tsValue)
	if err != nil {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim timestamp is not a timestamp", false)
	}
	skew := now.UTC().Unix() - timestamp
	if skew > int64(gatewayClaimWindow/time.Second) || -skew > int64(gatewayClaimWindow/time.Second) {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim timestamp is outside the accepted window", false)
	}
	if !isLowerHex(macValue, sha256.Size*2, sha256.Size*2) {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim MAC is malformed", false)
	}
	got, decodeErr := hex.DecodeString(macValue)
	want := GatewayClaimMAC(claimKey, role, method, timestamp, nonce)
	if decodeErr != nil || !hmac.Equal(got, want) {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim MAC does not verify", false)
	}
	if replays == nil || !replays.Claim(nonce, now.UTC().Add(gatewayClaimWindow+time.Minute), now.UTC()) {
		return GatewayCriticalClaim{}, NewCriticalAuthFailure("claim nonce was already used", false)
	}
	return GatewayCriticalClaim{Role: role, StepUp: method, Timestamp: timestamp, Nonce: nonce}, CriticalAuthFailure{}
}
