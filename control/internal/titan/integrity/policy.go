// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

// Titan policy compilation/validation: configuration-to-policy compilation, the
// shared policy normalizer/validator, journal-event validation and the bounded
// reason/digest helpers used by the policy and review paths.

package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func validChangeType(change ChangeType) bool {
	switch change {
	case ChangeCreated, ChangeModified, ChangeRemoved, ChangeAttributes, ChangeUnavailable:
		return true
	default:
		return false
	}
}

func policyFromConfig(cfg config.TitanConfig) (Policy, error) {
	mode := config.TitanMode(strings.ToUpper(strings.TrimSpace(cfg.Mode)))
	if mode == "" {
		mode = config.TitanModeObserve
	}
	policy := Policy{
		Mode: mode, Armed: cfg.Armed, AutoContain: cfg.AutoContain,
		Roots: append([]string(nil), cfg.Roots...), Allowlist: append([]string(nil), cfg.Allowlist...),
		DevelopmentRoots: append([]string(nil), cfg.DevelopmentRoots...), ProtectedPaths: append([]string(nil), cfg.ProtectedPaths...),
		MaxFileBytes: cfg.MaxFileBytes, MaxEvents: cfg.MaxEvents, JournalMaxBytes: cfg.JournalMaxBytes,
	}
	if err := normalizePolicy(&policy); err != nil {
		return Policy{}, err
	}
	return policy, nil
}

// normalizePolicy canonicalizes and validates every policy field. It is used
// for configuration, for the persisted document and for the API request, so all
// three paths share one validator.
func normalizePolicy(policy *Policy) error {
	if policy == nil {
		return errors.New("Titan policy is nil")
	}
	if !config.ValidTitanMode(policy.Mode) {
		return errors.New("Titan mode must be OBSERVE, CONTAIN or STRICT")
	}
	roots, err := config.NormalizeTitanPaths(policy.Roots, config.TitanMaxRoots)
	if err != nil {
		return fmt.Errorf("Titan roots: %w", err)
	}
	if len(roots) == 0 {
		return errors.New("Titan requires at least one configured root")
	}
	allowlist, err := config.NormalizeTitanPaths(policy.Allowlist, MaxAllowlist)
	if err != nil {
		return fmt.Errorf("Titan allowlist: %w", err)
	}
	devRoots, err := config.NormalizeTitanPaths(policy.DevelopmentRoots, config.TitanMaxRoots)
	if err != nil {
		return fmt.Errorf("Titan development roots: %w", err)
	}
	protected, err := config.NormalizeTitanPaths(policy.ProtectedPaths, config.TitanMaxRoots*2)
	if err != nil {
		return fmt.Errorf("Titan protected paths: %w", err)
	}
	if policy.MaxFileBytes == 0 {
		policy.MaxFileBytes = 16 << 20
	}
	if policy.MaxFileBytes < config.TitanMinFileBytes || policy.MaxFileBytes > config.TitanMaxFileBytes {
		return fmt.Errorf("Titan max file bytes must be between %d and %d", config.TitanMinFileBytes, config.TitanMaxFileBytes)
	}
	if policy.MaxEvents == 0 {
		policy.MaxEvents = 500
	}
	if policy.MaxEvents < config.TitanMinJournalEvents || policy.MaxEvents > config.TitanMaxJournalEvents {
		return fmt.Errorf("Titan max journal events must be between %d and %d", config.TitanMinJournalEvents, config.TitanMaxJournalEvents)
	}
	if policy.JournalMaxBytes == 0 {
		policy.JournalMaxBytes = 4 << 20
	}
	if policy.JournalMaxBytes < config.TitanMinJournalBytes || policy.JournalMaxBytes > config.TitanMaxJournalBytes {
		return fmt.Errorf("Titan journal bytes must be between %d and %d", config.TitanMinJournalBytes, config.TitanMaxJournalBytes)
	}
	policy.Roots, policy.Allowlist, policy.DevelopmentRoots, policy.ProtectedPaths = roots, allowlist, devRoots, protected
	return nil
}

func validateEvent(event Event) error {
	if len(event.ID) < 8 || len(event.ID) > MaxEventIDBytes {
		return errors.New("Titan journal event identifier is invalid")
	}
	if event.ObservedUTC.IsZero() || len(event.Path) == 0 || len(event.Path) > config.TitanMaxPathBytes || !filepath.IsAbs(event.Path) {
		return errors.New("Titan journal event path or time is invalid")
	}
	if !validChangeType(event.ChangeType) {
		return errors.New("Titan journal event change type is invalid")
	}
	switch event.TrustState {
	case TrustAuthorized, TrustTolerated, TrustUnexpected, TrustCompromised:
	default:
		return errors.New("Titan journal event trust state is invalid")
	}
	if len(event.AuthorizationReason) > 512 || len(event.Response) > 128 || len(event.SHA256) > 64 {
		return errors.New("Titan journal event text is outside bounds")
	}
	return nil
}

// ApplyPolicy validates and atomically persists an owner policy change.
func (e *Engine) ApplyPolicy(mode config.TitanMode, armed, autoContain bool, reason string) (Status, error) {
	if e == nil {
		return Status{}, errors.New("Titan engine unavailable")
	}
	if _, err := ValidateReason(reason); err != nil {
		return e.Status(), err
	}
	e.mu.Lock()
	next := e.policy
	next.Mode = mode
	next.Armed = armed
	next.AutoContain = autoContain
	next.Revision++
	next.UpdatedUTC = e.now()
	if err := normalizePolicy(&next); err != nil {
		e.mu.Unlock()
		return e.Status(), err
	}
	previous := e.policy
	e.policy = next
	document := policyDocument{Schema: policySchema, Version: 1, Policy: next, SavedUTC: next.UpdatedUTC}
	payload, err := json.Marshal(document)
	e.mu.Unlock()
	if err != nil {
		e.mu.Lock()
		e.policy = previous
		e.mu.Unlock()
		return e.Status(), err
	}
	if err := secguard.AtomicWriteFile(e.policyPath, append(payload, '\n'), 0o600); err != nil {
		e.mu.Lock()
		e.policy = previous
		e.mu.Unlock()
		return e.Status(), err
	}
	e.recordEvidence(evidence.Record{
		Severity: "high", Kind: "titan.policy.updated", Source: "titan",
		Message: fmt.Sprintf("Titan policy set to %s (armed=%t auto_contain=%t); reason-sha256=%s", next.Mode, next.Armed, next.AutoContain, reasonDigest(reason)),
	})
	if next.Mode != previous.Mode || next.Armed != previous.Armed {
		e.emitEvent(state.Event{Severity: "high", Kind: "titan.policy.updated", Source: "titan",
			Message: fmt.Sprintf("Titan policy changed from %s to %s", previous.Mode, next.Mode)})
	}
	e.signalRootsChanged()
	return e.Status(), nil
}

// ValidateReason enforces length, UTF-8 validity and control-character bounds.
func ValidateReason(reason string) (string, error) {
	trimmed := strings.TrimSpace(reason)
	if len(trimmed) < MinReasonBytes || len(trimmed) > MaxReasonBytes {
		return "", fmt.Errorf("reason must be %d-%d bytes", MinReasonBytes, MaxReasonBytes)
	}
	if !utf8Valid(trimmed) {
		return "", errors.New("reason is not valid UTF-8")
	}
	for _, character := range trimmed {
		if character < 0x20 || character == 0x7f {
			return "", errors.New("reason contains control characters")
		}
	}
	return trimmed, nil
}

func reasonDigest(reason string) string {
	digest := sha256.Sum256([]byte(strings.TrimSpace(reason)))
	return hex.EncodeToString(digest[:])
}

// BoundedText truncates value to at most limit bytes.
func BoundedText(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

// utf8Valid reports whether value contains no invalid UTF-8 so the policy and
// review paths share one standard-library check.
func utf8Valid(value string) bool {
	return utf8.ValidString(value)
}
