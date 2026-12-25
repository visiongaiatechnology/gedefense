// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// UndoEntryTTL bounds the server-side reversal window for protection-removing actions.
const UndoEntryTTL = 5 * time.Minute

// UndoEntry is the short-lived, server-side reversal record for a protection-removing
// action. The operator receives an opaque token; only this process can turn it back into
// the removed block or allowlist entry (F-22).
type UndoEntry struct {
	Kind    string
	Block   contracts.PolicyBlock
	Target  string
	Expires time.Time
}

// ConfirmationRequest is the body of a protection-removing action (F-22). The phrase is
// derived from the target, so it proves deliberate intent rather than authority.
type ConfirmationRequest struct {
	Confirmation string `json:"confirmation"`
	Reason       string `json:"reason"`
}

// RequireProtectionRemovalConfirmation enforces the typed phrase and an operator reason
// before a block or allowlist entry can be removed.
func RequireProtectionRemovalConfirmation(w http.ResponseWriter, r *http.Request, expected string) (string, bool) {
	var in ConfirmationRequest
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		writePublicError(w, http.StatusBadRequest, "confirmation required: "+expected)
		return "", false
	}
	reason := strings.TrimSpace(in.Reason)
	if runes := []rune(reason); len(runes) < 8 || len(runes) > 240 {
		writePublicError(w, http.StatusBadRequest, "a reason of 8-240 characters is required")
		return "", false
	}
	if strings.TrimSpace(in.Confirmation) != expected {
		writePublicError(w, http.StatusBadRequest, "confirmation required: "+expected)
		return "", false
	}
	return reason, true
}

// NewUndoToken records a short-lived, server-side undo token inside the caller's map.
func NewUndoToken(mu *sync.Mutex, entries *map[string]UndoEntry, entry UndoEntry) (string, error) {
	token, err := secguard.RandomBytesHex(16)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	mu.Lock()
	if *entries == nil {
		*entries = make(map[string]UndoEntry)
	}
	for key, existing := range *entries {
		if !existing.Expires.After(now) {
			delete(*entries, key)
		}
	}
	if len(*entries) >= 256 {
		mu.Unlock()
		return "", errors.New("undo capacity reached")
	}
	entry.Expires = now.Add(UndoEntryTTL)
	(*entries)[token] = entry
	mu.Unlock()
	return token, nil
}

// TakeUndoToken consumes and removes a live undo token matching kind.
func TakeUndoToken(mu *sync.Mutex, entries map[string]UndoEntry, token, kind string) (UndoEntry, bool) {
	mu.Lock()
	defer mu.Unlock()
	key := strings.TrimSpace(token)
	entry, ok := entries[key]
	if !ok || entry.Kind != kind || !entry.Expires.After(time.Now().UTC()) {
		if ok {
			delete(entries, key)
		}
		return UndoEntry{}, false
	}
	delete(entries, key)
	return entry, true
}

// UndoBlockHost is the narrow Layer-4 port for POST /api/v1/blocks/undo.
type UndoBlockHost interface {
	TakeUndoToken(token, kind string) (UndoEntry, bool)
	NetworkSettings() settings.NetworkRuntimeSettings
	EnforcementMode() string
	CoreAddContainment(target string) error
	CoreDeleteContainment(target string) error
	SetCoreOffline()
	AddBlock(target, reason, source string, ttl time.Duration, enforced bool, maxEntries int) (contracts.PolicyBlock, error)
	RemoveBlockByID(id string)
	PersistPolicy() error
	FailSafe(reason string) error
	AddEvent(ev state.Event)
}

// HandleUndoBlock serves POST /api/v1/blocks/undo.
func HandleUndoBlock(host UndoBlockHost, w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := decodeStrictJSON(w, r, 4<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid undo request", err)
		return
	}
	entry, ok := host.TakeUndoToken(in.Token, "block")
	if !ok {
		writePublicError(w, http.StatusNotFound, "undo token is unknown or expired")
		return
	}
	network := host.NetworkSettings()
	remaining := time.Until(entry.Block.ExpiresAt)
	if remaining < time.Minute {
		remaining = time.Minute
	}
	if remaining > time.Duration(network.MaxTTLSeconds)*time.Second {
		remaining = time.Duration(network.MaxTTLSeconds) * time.Second
	}
	enforced := false
	if host.EnforcementMode() == "enforce" {
		if err := host.CoreAddContainment(entry.Block.Target); err != nil {
			host.SetCoreOffline()
			apiError(w, http.StatusServiceUnavailable, "kernel core unavailable", err)
			return
		}
		enforced = true
	}
	restored, err := host.AddBlock(entry.Block.Target, entry.Block.Reason, "operator.undo", remaining, enforced, network.MaxBlockEntries)
	if err != nil {
		if enforced {
			_ = host.CoreDeleteContainment(entry.Block.Target)
		}
		apiError(w, http.StatusConflict, "undo rejected", err)
		return
	}
	if err := host.PersistPolicy(); err != nil {
		host.RemoveBlockByID(restored.ID)
		if enforced {
			if rollbackErr := host.CoreDeleteContainment(restored.Target); rollbackErr != nil {
				_ = host.FailSafe("block undo policy rollback failed")
				apiError(w, http.StatusServiceUnavailable, "kernel transaction reconciliation failed", errors.Join(err, rollbackErr))
				return
			}
		}
		apiError(w, http.StatusInternalServerError, "signed policy persistence failed", err)
		return
	}
	host.AddEvent(state.Event{Severity: "high", Kind: "block.restored", Source: "operator", Message: "Removed block rule restored through the server-side undo window", Target: restored.Target})
	writeJSON(w, http.StatusCreated, restored)
}
