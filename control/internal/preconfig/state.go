// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package preconfig

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	// Dead-man's-switch confirmation bounds for direct_enforce (in minutes).
	MinConfirmMinutes     = 2
	MaxConfirmMinutes     = 5
	DefaultConfirmMinutes = 3

	// Staged observe -> canary -> enforce promotion step bounds (in minutes).
	MinStageMinutes     = 1
	MaxStageMinutes     = 1440
	DefaultStageMinutes = 5
)

// PersistedState records the active pre-configuration profile, any armed
// dead-man's-switch rollback snapshot, and any staged auto-promotion schedule.
type PersistedState struct {
	Schema           string                    `json:"schema"`
	ActiveProfileID  string                    `json:"active_profile_id,omitempty"`
	OSHint           string                    `json:"os_hint,omitempty"`
	ActivationMode   string                    `json:"activation_mode,omitempty"`
	AppliedAt        *time.Time                `json:"applied_at,omitempty"`
	ConfirmedAt      *time.Time                `json:"confirmed_at,omitempty"`
	RolledBackAt     *time.Time                `json:"rolled_back_at,omitempty"`
	RollbackReason   string                    `json:"rollback_reason,omitempty"`
	Armed            bool                      `json:"armed"`
	DeadlineAt       *time.Time                `json:"deadline_at,omitempty"`
	ConfirmMinutes   int                       `json:"confirm_minutes,omitempty"`
	PreviousMode     string                    `json:"previous_mode,omitempty"`
	PreviousSettings *settings.RuntimeSettings `json:"previous_settings,omitempty"`
	StageActive      bool                      `json:"stage_active"`
	StageStep        string                    `json:"stage_step,omitempty"` // observe | canary | enforce | done
	StageMinutes     int                       `json:"stage_minutes,omitempty"`
	StageNextAt      *time.Time                `json:"stage_next_at,omitempty"`
	LastError        string                    `json:"last_error,omitempty"`
}

// PublicStatus is the safe API view (never leaks raw previous settings blobs).
type PublicStatus struct {
	ActiveProfileID  string     `json:"active_profile_id,omitempty"`
	OSHint           string     `json:"os_hint,omitempty"`
	ActivationMode   string     `json:"activation_mode,omitempty"`
	AppliedAt        *time.Time `json:"applied_at,omitempty"`
	ConfirmedAt      *time.Time `json:"confirmed_at,omitempty"`
	RolledBackAt     *time.Time `json:"rolled_back_at,omitempty"`
	RollbackReason   string     `json:"rollback_reason,omitempty"`
	Armed            bool       `json:"armed"`
	DeadlineAt       *time.Time `json:"deadline_at,omitempty"`
	RemainingSeconds int        `json:"remaining_seconds"`
	ConfirmMinutes   int        `json:"confirm_minutes,omitempty"`
	StageActive      bool       `json:"stage_active"`
	StageStep        string     `json:"stage_step,omitempty"`
	StageMinutes     int        `json:"stage_minutes,omitempty"`
	StageNextAt      *time.Time `json:"stage_next_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
}

// Hooks connects Manager to the live control-plane settings, release phase,
// persistence, and audit log without importing package main.
type Hooks struct {
	Now            func() time.Time
	GetSettings    func() settings.RuntimeSettings
	ApplySettings  func(next settings.RuntimeSettings, reason string) error
	GetPhase       func() string
	SetPhase       func(phase, reason string) error
	EmergencyStop  func() bool
	CoreConnected  func() bool
	RecordAuditLog func(severity, kind, message string)
}

// Manager coordinates profile application, dead-man's-switch auto-rollback, and
// staged observe -> canary -> enforce promotion.
type Manager struct {
	mu    sync.Mutex
	path  string
	state PersistedState
	hooks Hooks
}

// NewManager creates a Manager persisted atomically to path (optional in tests).
func NewManager(path string, hooks Hooks) *Manager {
	if hooks.Now == nil {
		hooks.Now = func() time.Time { return time.Now().UTC() }
	}
	m := &Manager{
		path:  path,
		state: PersistedState{Schema: "vgt-preconfig-v1"},
		hooks: hooks,
	}
	_ = m.loadLocked()
	return m
}

// ClampConfirmMinutes bounds the dead-man's-switch window to 2..5 minutes.
func ClampConfirmMinutes(minutes int) int {
	if minutes == 0 {
		return DefaultConfirmMinutes
	}
	if minutes < MinConfirmMinutes {
		return MinConfirmMinutes
	}
	if minutes > MaxConfirmMinutes {
		return MaxConfirmMinutes
	}
	return minutes
}

// ClampStageMinutes bounds each staged-promotion interval to 1..1440 minutes.
func ClampStageMinutes(minutes int) int {
	if minutes == 0 {
		return DefaultStageMinutes
	}
	if minutes < MinStageMinutes {
		return MinStageMinutes
	}
	if minutes > MaxStageMinutes {
		return MaxStageMinutes
	}
	return minutes
}

// Status returns the operator-facing public status snapshot.
func (m *Manager) Status() PublicStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.publicLocked(m.hooks.Now())
}

func (m *Manager) publicLocked(now time.Time) PublicStatus {
	rem := 0
	if m.state.Armed && m.state.DeadlineAt != nil {
		d := int(m.state.DeadlineAt.Sub(now).Seconds())
		if d > 0 {
			rem = d
		}
	}
	return PublicStatus{
		ActiveProfileID:  m.state.ActiveProfileID,
		OSHint:           m.state.OSHint,
		ActivationMode:   m.state.ActivationMode,
		AppliedAt:        m.state.AppliedAt,
		ConfirmedAt:      m.state.ConfirmedAt,
		RolledBackAt:     m.state.RolledBackAt,
		RollbackReason:   m.state.RollbackReason,
		Armed:            m.state.Armed,
		DeadlineAt:       m.state.DeadlineAt,
		RemainingSeconds: rem,
		ConfirmMinutes:   m.state.ConfirmMinutes,
		StageActive:      m.state.StageActive,
		StageStep:        m.state.StageStep,
		StageMinutes:     m.state.StageMinutes,
		StageNextAt:      m.state.StageNextAt,
		LastError:        m.state.LastError,
	}
}

// ApplyRequest is the operator payload for POST /api/v1/preconfig/apply.
type ApplyRequest struct {
	ProfileID      string `json:"profile_id"`
	OSHint         string `json:"os_hint"`
	Mode           string `json:"mode"`            // staged_observe | direct_enforce
	ConfirmMinutes int    `json:"confirm_minutes"` // 2..5 for direct_enforce
	StageMinutes   int    `json:"stage_minutes"`   // 1..1440 per step for staged_observe
}

// Apply validates and activates a profile using either staged_observe or
// direct_enforce (with an armed dead-man's-switch rollback).
func (m *Manager) Apply(req ApplyRequest) (PublicStatus, Profile, error) {
	profile, ok := LookupProfile(req.ProfileID)
	if !ok {
		return PublicStatus{}, Profile{}, fmt.Errorf("unknown preconfig profile %q", req.ProfileID)
	}
	mode, err := ValidateActivationMode(req.Mode)
	if err != nil {
		return PublicStatus{}, Profile{}, err
	}
	osHint := NormalizeOSHint(req.OSHint)
	if m.hooks.GetSettings == nil || m.hooks.ApplySettings == nil {
		return PublicStatus{}, Profile{}, errors.New("preconfig settings hooks unavailable")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.hooks.Now()
	prevSettings := m.hooks.GetSettings()
	prevPhase := ""
	if m.hooks.GetPhase != nil {
		prevPhase = m.hooks.GetPhase()
	}

	// Preserve original snapshot if already armed so repeated applies before
	// confirm still roll back to the real pre-wizard baseline.
	if m.state.Armed && m.state.PreviousSettings != nil {
		prevSettings = *m.state.PreviousSettings
		prevPhase = m.state.PreviousMode
	}

	nextSettings := ApplyProfileToSettings(m.hooks.GetSettings(), profile)
	if err := m.hooks.ApplySettings(nextSettings, "preconfig:"+profile.ID+":"+mode); err != nil {
		return m.publicLocked(now), Profile{}, err
	}

	snapCopy := prevSettings
	appliedAt := now
	m.state = PersistedState{
		Schema:           "vgt-preconfig-v1",
		ActiveProfileID:  profile.ID,
		OSHint:           osHint,
		ActivationMode:   mode,
		AppliedAt:        &appliedAt,
		PreviousMode:     prevPhase,
		PreviousSettings: &snapCopy,
	}

	if mode == ModeDirectEnforce {
		confirmMin := ClampConfirmMinutes(req.ConfirmMinutes)
		deadline := now.Add(time.Duration(confirmMin) * time.Minute)
		m.state.Armed = true
		m.state.ConfirmMinutes = confirmMin
		m.state.DeadlineAt = &deadline
		if m.hooks.SetPhase != nil {
			if err := m.hooks.SetPhase("enforce", "preconfig:direct_enforce:"+profile.ID); err != nil {
				m.state.LastError = err.Error()
			}
		}
		m.audit("warn", "preconfig.direct_enforce_armed", fmt.Sprintf(
			"Preconfig profile %s applied in direct_enforce; auto-rollback armed in %dm unless confirmed",
			profile.ID, confirmMin,
		))
	} else {
		stageMin := ClampStageMinutes(req.StageMinutes)
		nextAt := now.Add(time.Duration(stageMin) * time.Minute)
		m.state.StageActive = true
		m.state.StageStep = "observe"
		m.state.StageMinutes = stageMin
		m.state.StageNextAt = &nextAt
		if m.hooks.SetPhase != nil {
			if err := m.hooks.SetPhase("observe", "preconfig:staged_observe:"+profile.ID); err != nil {
				m.state.LastError = err.Error()
			}
		}
		m.audit("info", "preconfig.staged_started", fmt.Sprintf(
			"Preconfig profile %s applied in staged_observe; next step canary in %dm",
			profile.ID, stageMin,
		))
	}

	_ = m.saveLocked()
	return m.publicLocked(now), profile, nil
}

// Confirm disarms the dead-man's-switch timer and keeps the current profile.
func (m *Manager) Confirm() (PublicStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.Now()
	if !m.state.Armed {
		return m.publicLocked(now), errors.New("no direct_enforce rollback timer is currently armed")
	}
	m.state.Armed = false
	m.state.DeadlineAt = nil
	m.state.ConfirmedAt = &now
	m.state.PreviousSettings = nil
	m.state.LastError = ""
	_ = m.saveLocked()
	m.audit("info", "preconfig.confirmed", fmt.Sprintf("Admin confirmed preconfig profile %s; dead-man's-switch disarmed", m.state.ActiveProfileID))
	return m.publicLocked(now), nil
}

// Cancel either rolls back an armed direct_enforce immediately or stops an
// active staged_observe promotion schedule.
func (m *Manager) Cancel(reason string) (PublicStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.Now()
	if reason == "" {
		reason = "cancelled by operator"
	}
	if m.state.Armed {
		if err := m.rollbackLocked(now, reason); err != nil {
			return m.publicLocked(now), err
		}
		return m.publicLocked(now), nil
	}
	if m.state.StageActive {
		m.state.StageActive = false
		m.state.StageStep = "cancelled"
		m.state.StageNextAt = nil
		_ = m.saveLocked()
		m.audit("info", "preconfig.stage_cancelled", fmt.Sprintf("Staged promotion for %s stopped: %s", m.state.ActiveProfileID, reason))
		return m.publicLocked(now), nil
	}
	return m.publicLocked(now), nil
}

// Tick evaluates both the dead-man's-switch rollback timer and the staged
// observe -> canary -> enforce promotion timer. Safe to call at startup and
// periodically from a background goroutine.
func (m *Manager) Tick() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.hooks.Now()

	if m.state.Armed && m.state.DeadlineAt != nil && !now.Before(*m.state.DeadlineAt) {
		_ = m.rollbackLocked(now, "dead-man's-switch expired without admin confirmation")
		return
	}

	if m.state.StageActive && m.state.StageNextAt != nil && !now.Before(*m.state.StageNextAt) {
		if m.hooks.EmergencyStop != nil && m.hooks.EmergencyStop() {
			m.state.LastError = "staged promotion held: emergency stop is active"
			_ = m.saveLocked()
			return
		}
		if m.hooks.CoreConnected != nil && !m.hooks.CoreConnected() {
			m.state.LastError = "staged promotion held: core daemon offline"
			_ = m.saveLocked()
			return
		}
		nextStep := ""
		switch m.state.StageStep {
		case "observe":
			nextStep = "canary"
		case "canary":
			nextStep = "enforce"
		default:
			m.state.StageActive = false
			m.state.StageNextAt = nil
			_ = m.saveLocked()
			return
		}
		if m.hooks.SetPhase != nil {
			if err := m.hooks.SetPhase(nextStep, "preconfig:staged_promote:"+m.state.ActiveProfileID); err != nil {
				m.state.LastError = err.Error()
				_ = m.saveLocked()
				return
			}
		}
		m.state.LastError = ""
		m.state.StageStep = nextStep
		if nextStep == "enforce" {
			m.state.StageActive = false
			m.state.StageNextAt = nil
			m.state.PreviousSettings = nil
			m.audit("info", "preconfig.staged_complete", fmt.Sprintf("Preconfig profile %s reached enforce via staged promotion", m.state.ActiveProfileID))
		} else {
			nextAt := now.Add(time.Duration(ClampStageMinutes(m.state.StageMinutes)) * time.Minute)
			m.state.StageNextAt = &nextAt
			m.audit("info", "preconfig.staged_promoted", fmt.Sprintf("Preconfig profile %s promoted to %s", m.state.ActiveProfileID, nextStep))
		}
		_ = m.saveLocked()
	}
}

func (m *Manager) rollbackLocked(now time.Time, reason string) error {
	if m.state.PreviousSettings != nil && m.hooks.ApplySettings != nil {
		if err := m.hooks.ApplySettings(*m.state.PreviousSettings, "preconfig:rollback:"+reason); err != nil {
			m.state.LastError = "rollback settings failed: " + err.Error()
			_ = m.saveLocked()
			m.audit("critical", "preconfig.rollback_failed", m.state.LastError)
			return err
		}
	}
	if m.state.PreviousMode != "" && m.hooks.SetPhase != nil {
		if err := m.hooks.SetPhase(m.state.PreviousMode, "preconfig:rollback:"+reason); err != nil {
			m.state.LastError = "rollback phase failed: " + err.Error()
		}
	}
	m.state.Armed = false
	m.state.DeadlineAt = nil
	m.state.StageActive = false
	m.state.StageNextAt = nil
	m.state.RolledBackAt = &now
	m.state.RollbackReason = reason
	m.state.PreviousSettings = nil
	_ = m.saveLocked()
	m.audit("warn", "preconfig.auto_rollback", fmt.Sprintf("Preconfig profile %s rolled back: %s", m.state.ActiveProfileID, reason))
	return nil
}

func (m *Manager) audit(severity, kind, message string) {
	if m.hooks.RecordAuditLog != nil {
		m.hooks.RecordAuditLog(severity, kind, message)
	}
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m.state, "", "  ")
	if err != nil {
		return err
	}
	return secguard.AtomicWriteFile(m.path, data, 0o600)
}

func (m *Manager) loadLocked() error {
	if m.path == "" {
		return nil
	}
	data, err := os.ReadFile(m.path)
	if err != nil {
		return err
	}
	var loaded PersistedState
	if err := json.Unmarshal(data, &loaded); err != nil {
		return err
	}
	if loaded.Schema == "" {
		loaded.Schema = "vgt-preconfig-v1"
	}
	m.state = loaded
	return nil
}
