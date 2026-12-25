// STATUS: DIAMANT VGT SUPREME
package main

// V6.3.0 AP-9 (R6): the credential machinery behind the management-API role
// model.
//
// Three claims are proven here and nowhere else:
//
//   1. which role a presented bearer credential carries (operator = the existing
//      dashboard token, observer = the optional adjacent credential file);
//   2. that a direct loopback step-up proof is authentic, fresh and unused;
//   3. that a gateway role claim was produced by the gateway over the backend
//      credential, is fresh and is not a replay.
//
// Every refusal is returned as a typed value; no verification function logs, writes
// or dereferences client-controlled state. The bounded brute-force guards live in
// rbac_guard.go because both the credential check and the step-up check share the
// same bound instead of each inventing one.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

// adjacentCredentialPath derives a convention-based credential location from the
// existing dashboard token path. There is no configuration schema addition: if
// an operator wants an observer role, the file simply exists next to the token.
func (s *APIServer) adjacentCredentialPath(suffix string) (string, error) {
	if s == nil {
		return "", errors.New("server is unavailable")
	}
	base := strings.TrimSpace(s.cfg.Dashboard.TokenFile)
	if base == "" {
		return "", errObserverUnavailable
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("dashboard token path must be absolute")
	}
	bounded := base + suffix
	if len(bounded) > rbacCredentialMaxBytes {
		return "", errors.New("adjacent credential path is oversized")
	}
	return bounded, nil
}

// observerToken returns the validated observer credential, or an error that
// states honestly why the role is unavailable. Absence is the normal, documented
// state and grants nothing.
func (s *APIServer) observerToken() (string, error) {
	path, err := s.adjacentCredentialPath(observerTokenSuffix)
	if err != nil {
		return "", err
	}
	raw, err := readRBACCredentialFile(path, 1, rbacCredentialMaxBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.reportRBACEventOnce("observer-file:"+filepath.Base(path), "warning", "rbac.credential_rejected",
				"The optional observer credential file is present but does not meet the private-file policy; the observer role stays unavailable")
		}
		return "", fmt.Errorf("%w: %v", errObserverUnavailable, err)
	}
	token := strings.TrimSpace(string(raw))
	decoded, decodeErr := base64.RawURLEncoding.DecodeString(token)
	if decodeErr != nil || len(decoded) != observerTokenRawBytes {
		s.reportRBACEventOnce("observer-token:"+filepath.Base(path), "warning", "rbac.credential_rejected",
			"The optional observer credential does not encode the required 256-bit token form; the observer role stays unavailable")
		return "", fmt.Errorf("%w: observer token is not 256 bits", errObserverUnavailable)
	}
	return token, nil
}

// criticalStepUpKey returns the HMAC key of the direct step-up path. Without the
// file the critical role is simply unavailable for direct loopback clients, which
// is an honest fact and not a silent fallback to an operator-only check.
func (s *APIServer) criticalStepUpKey() ([]byte, error) {
	path, err := s.adjacentCredentialPath(criticalKeySuffix)
	if err != nil {
		if errors.Is(err, errObserverUnavailable) {
			return nil, errCriticalUnavailable
		}
		return nil, err
	}
	raw, err := readRBACCredentialFile(path, criticalKeyMinBytes, rbacCredentialMaxBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.reportRBACEventOnce("critical-key:"+filepath.Base(path), "warning", "rbac.credential_rejected",
				"The optional critical step-up key file is present but does not meet the private-file policy; the critical role stays unavailable")
		}
		return nil, fmt.Errorf("%w: %v", errCriticalUnavailable, err)
	}
	key := append([]byte(nil), raw...)
	return key, nil
}

// gatewayClaimKey returns the dedicated HMAC key shared strictly between the
// access gateway and the control plane for authenticating gateway role claims.
// It is kept separate from both the dashboard bearer token and the direct
// critical step-up key.
func (s *APIServer) gatewayClaimKey() ([]byte, error) {
	path, err := s.adjacentCredentialPath(gatewayClaimKeySuffix)
	if err != nil {
		if errors.Is(err, errObserverUnavailable) {
			return nil, errGatewayClaimUnavailable
		}
		return nil, err
	}
	raw, err := readRBACCredentialFile(path, criticalKeyMinBytes, rbacCredentialMaxBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.reportRBACEventOnce("gateway-claim-key:"+filepath.Base(path), "warning", "rbac.credential_rejected",
				"The optional gateway claim key file is present but does not meet the private-file policy; gateway critical unlock stays unavailable")
		}
		return nil, fmt.Errorf("%w: %v", errGatewayClaimUnavailable, err)
	}
	key := append([]byte(nil), raw...)
	return key, nil
}

// rbacClock is the injectable clock of the role subsystem. Production uses
// time.Now, whose readings carry the monotonic clock.
func (s *APIServer) rbacClock() time.Time {
	if s != nil && s.rbacNow != nil {
		return s.rbacNow()
	}
	return time.Now()
}

// ensureRBACGuards lazily creates the bounded guards so a server built as a
// struct literal (several tests and some tooling do) keeps working unchanged.
func (s *APIServer) ensureRBACGuards() {
	s.rbacOnce.Do(func() {
		clock := func() time.Time { return s.rbacClock() }
		s.tokenAuthLockout = newAttemptLockout(authLockoutFailureLimit, authLockoutFailureWindow, authLockoutDuration, clock)
		s.stepUpAuthLockout = newAttemptLockout(authLockoutFailureLimit, authLockoutFailureWindow, authLockoutDuration, clock)
		s.directStepUpNonces = newNonceReplayCache(nonceReplayCacheMaxEntries)
		s.gatewayClaimNonces = newNonceReplayCache(nonceReplayCacheMaxEntries)
		s.rbacReported = make(map[string]time.Time)
	})
}

func (s *APIServer) tokenLockout() *attemptLockout {
	s.ensureRBACGuards()
	return s.tokenAuthLockout
}

func (s *APIServer) stepUpLockout() *attemptLockout {
	s.ensureRBACGuards()
	return s.stepUpAuthLockout
}

func (s *APIServer) directStepUpReplays() *nonceReplayCache {
	s.ensureRBACGuards()
	return s.directStepUpNonces
}

func (s *APIServer) gatewayClaimReplays() *nonceReplayCache {
	s.ensureRBACGuards()
	return s.gatewayClaimNonces
}

// reportRBACEvent writes one bounded operator event. The message never carries a
// credential, a MAC, a nonce or a path; events are the audit trail, not a secret
// store.
func (s *APIServer) reportRBACEvent(severity, kind, message string) {
	if s == nil {
		return
	}
	message = rbacBoundedText(message, 240)
	if s.state == nil {
		log.Printf("rbac event kind=%q severity=%q message=%q", kind, severity, message)
		return
	}
	s.state.AddEvent(Event{Severity: severity, Kind: kind, Source: "access-gateway", Message: message})
}

// reportRBACEventOnce bounds a repeated condition to one event per cooldown. The
// condition itself is never suppressed - only the record of it.
func (s *APIServer) reportRBACEventOnce(key, severity, kind, message string) bool {
	if s == nil {
		return false
	}
	s.ensureRBACGuards()
	now := s.rbacClock()
	s.rbacMu.Lock()
	if last, ok := s.rbacReported[key]; ok && now.Sub(last) < rbacEventCooldown {
		s.rbacMu.Unlock()
		return false
	}
	if len(s.rbacReported) > 256 {
		for existing, at := range s.rbacReported {
			if now.Sub(at) > 2*rbacEventCooldown {
				delete(s.rbacReported, existing)
			}
		}
	}
	s.rbacReported[key] = now
	s.rbacMu.Unlock()
	s.reportRBACEvent(severity, kind, message)
	return true
}

// ------------------------------------------------------- gateway role claim

// verifyGatewayCriticalClaim verifies the four gateway headers as one claimed
// fact. A missing, malformed, stale, forged or replayed claim is refused; there
// is no fallback to the direct proof path, so the two trust boundaries cannot be
// mixed.
func (s *APIServer) verifyGatewayCriticalClaim(r *http.Request, claimKey []byte, now time.Time) (gatewayCriticalClaim, criticalAuthFailure) {
	return httpapi.VerifyGatewayCriticalClaim(r, claimKey, now, s.gatewayClaimReplays())
}
