// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Undo surface for protection-removing actions delegating to internal/httpapi.

import (
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

func (s *APIServer) requireProtectionRemovalConfirmation(w http.ResponseWriter, r *http.Request, expected string) (string, bool) {
	return httpapi.RequireProtectionRemovalConfirmation(w, r, expected)
}

func (s *APIServer) newUndoToken(entry undoEntry) (string, error) {
	return httpapi.NewUndoToken(&s.undoMu, &s.undoEntries, entry)
}

func (s *APIServer) takeUndoToken(token, kind string) (undoEntry, bool) {
	return httpapi.TakeUndoToken(&s.undoMu, s.undoEntries, token, kind)
}

type apiUndoBlockHost struct{ s *APIServer }

func (h apiUndoBlockHost) TakeUndoToken(token, kind string) (httpapi.UndoEntry, bool) {
	return h.s.takeUndoToken(token, kind)
}
func (h apiUndoBlockHost) NetworkSettings() NetworkRuntimeSettings {
	if h.s.settings != nil {
		return h.s.settings.Get().Network
	}
	return NetworkRuntimeSettings{
		DefaultTTLSeconds: h.s.cfg.Defense.DefaultTTLSeconds,
		MaxTTLSeconds:     h.s.cfg.Defense.MaxTTLSeconds,
		MaxBlockEntries:   h.s.cfg.Defense.MaxBlockEntries,
	}
}
func (h apiUndoBlockHost) EnforcementMode() string {
	enforcement, _ := h.s.state.Modes()
	return enforcement
}
func (h apiUndoBlockHost) CoreAddContainment(target string) error {
	return coreAddContainment(h.s.core, target)
}
func (h apiUndoBlockHost) CoreDeleteContainment(target string) error {
	return coreDeleteContainment(h.s.core, target)
}
func (h apiUndoBlockHost) SetCoreOffline() { h.s.state.SetCore(false, "offline") }
func (h apiUndoBlockHost) AddBlock(target, reason, source string, ttl time.Duration, enforced bool, maxEntries int) (BlockEntry, error) {
	return h.s.state.AddBlock(target, reason, source, ttl, enforced, maxEntries)
}
func (h apiUndoBlockHost) RemoveBlockByID(id string) { h.s.state.RemoveBlockByID(id) }
func (h apiUndoBlockHost) PersistPolicy() error      { return persistPolicy(h.s.policy, h.s.cfg, h.s.state) }
func (h apiUndoBlockHost) FailSafe(reason string) error {
	return h.s.release.FailSafe(reason)
}
func (h apiUndoBlockHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) undoBlock(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleUndoBlock(apiUndoBlockHost{s: s}, w, r)
}
