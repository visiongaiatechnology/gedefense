// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/preconfig"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func (s *APIServer) ensurePreconfig() *preconfig.Manager {
	s.preconfigMu.Lock()
	defer s.preconfigMu.Unlock()
	if s.preconfig != nil {
		return s.preconfig
	}
	statePath := ""
	if s.settings != nil && s.settings.Path() != "" {
		statePath = filepath.Join(filepath.Dir(s.settings.Path()), "preconfig-state.json")
	}
	mgr := preconfig.NewManager(statePath, preconfig.Hooks{
		Now: func() time.Time { return time.Now().UTC() },
		GetSettings: func() settings.RuntimeSettings {
			if s.settings == nil {
				return settings.RuntimeSettings{}
			}
			return s.settings.Get()
		},
		ApplySettings: func(next settings.RuntimeSettings, reason string) error {
			if s.settings == nil {
				return nil
			}
			prev := s.settings.Get()
			updated, err := s.settings.Update(next)
			if err != nil {
				return err
			}
			return s.applyRuntimeSettings(prev, updated, reason)
		},
		GetPhase: func() string {
			if s.release == nil {
				return ""
			}
			return s.release.Status().Phase
		},
		SetPhase: func(phase, reason string) error {
			if s.release == nil {
				return nil
			}
			target := strings.ToLower(strings.TrimSpace(phase))
			confirm := "PROMOTE:" + strings.ToUpper(target)
			if target == ReleasePhaseObserve {
				confirm = "RETURN:OBSERVE"
			}
			if len(strings.TrimSpace(reason)) < 8 {
				reason = "preconfig transition: " + target
			}
			_, err := s.release.Transition(target, confirm, reason)
			return err
		},
		EmergencyStop: func() bool {
			if s.release == nil {
				return false
			}
			return s.release.Status().EmergencyStop
		},
		CoreConnected: func() bool {
			if s.state == nil {
				return false
			}
			return s.state.Snapshot().CoreConnected
		},
		RecordAuditLog: func(severity, kind, message string) {
			if s.state != nil {
				s.state.AddEvent(Event{
					Time:     time.Now().UTC(),
					Severity: severity,
					Kind:     kind,
					Source:   "preconfig",
					Message:  message,
				})
			}
		},
	})
	// Immediately evaluate any persisted dead-man's-switch deadline on startup.
	mgr.Tick()
	s.preconfig = mgr
	return mgr
}

func (s *APIServer) startPreconfigLoop() {
	s.preconfigLoopOnce.Do(func() {
		mgr := s.ensurePreconfig()
		go func() {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for range ticker.C {
				mgr.Tick()
			}
		}()
	})
}

func (s *APIServer) preconfigProfiles(w http.ResponseWriter, r *http.Request) {
	mgr := s.ensurePreconfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles":          preconfig.ListProfiles(),
		"os_hints":          preconfig.ValidOSHints,
		"confirm_min":       preconfig.MinConfirmMinutes,
		"confirm_max":       preconfig.MaxConfirmMinutes,
		"confirm_default":   preconfig.DefaultConfirmMinutes,
		"stage_min":         preconfig.MinStageMinutes,
		"stage_max":         preconfig.MaxStageMinutes,
		"stage_default":     preconfig.DefaultStageMinutes,
		"status":            mgr.Status(),
		"no_mcp_guaranteed": true,
	})
}

func (s *APIServer) preconfigApply(w http.ResponseWriter, r *http.Request) {
	var body struct {
		preconfig.ApplyRequest
		Lang string `json:"lang"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid request body"})
		return
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing data"})
		return
	}
	mgr := s.ensurePreconfig()
	status, profile, err := mgr.Apply(body.ApplyRequest)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "status": status})
		return
	}
	prompt := preconfig.BuildAgentPromptWithLang(profile, status.OSHint, status.ActivationMode, body.Lang)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"profile":      profile,
		"status":       status,
		"agent_prompt": prompt,
	})
}

func (s *APIServer) preconfigConfirm(w http.ResponseWriter, r *http.Request) {
	mgr := s.ensurePreconfig()
	status, err := mgr.Confirm()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error(), "status": status})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status})
}

func (s *APIServer) preconfigCancel(w http.ResponseWriter, r *http.Request) {
	mgr := s.ensurePreconfig()
	status, err := mgr.Cancel("cancelled by operator")
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "status": status})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": status})
}

func (s *APIServer) preconfigAgentPrompt(w http.ResponseWriter, r *http.Request) {
	profileID := strings.TrimSpace(r.URL.Query().Get("profile"))
	if profileID == "" {
		profileID = preconfig.ProfileServerSovereign
	}
	profile, ok := preconfig.LookupProfile(profileID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "unknown profile"})
		return
	}
	mode, err := preconfig.ValidateActivationMode(r.URL.Query().Get("mode"))
	if err != nil {
		mode = preconfig.ModeStagedObserve
	}
	osHint := r.URL.Query().Get("os")
	lang := r.URL.Query().Get("lang")
	writeJSON(w, http.StatusOK, preconfig.BuildAgentPromptWithLang(profile, osHint, mode, lang))
}
