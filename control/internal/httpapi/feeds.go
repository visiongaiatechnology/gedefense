// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/feeds"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// FeedSyncTelemetry is the bounded snapshot needed to compose the sync/apply response.
type FeedSyncTelemetry struct {
	OverallStatus               string
	LastAttemptAt               time.Time
	LastSuccessfulSyncAt        time.Time
	LastPartialSuccessfulSyncAt time.Time
	LastFullySuccessfulSyncAt   time.Time
	Generation                  uint64
	Fingerprint                 string
	KernelApplyStatus           string
	KernelGeneration            uint64
	BlockCount                  int
	CorrelateCount              int
	AnnotateCount               int
	Feeds                       any
	Raw                         any
}

// FeedsHost is the narrow Layer-4 port for threat-intelligence feed HTTP handlers.
type FeedsHost interface {
	Enabled() bool
	Available() bool
	SyncWithLock(ctx context.Context, actor string) (int, int, error)
	AutoApply() bool
	ApplyToKernel() (added, deleted int, err error)
	Telemetry() FeedSyncTelemetry
	DisabledTelemetry() any
	SetFeedState(t FeedSyncTelemetry)
	AddEvent(ev state.Event)
}

// HandleSyncFeeds serves POST /api/v1/feeds/sync.
func HandleSyncFeeds(host FeedsHost, w http.ResponseWriter, r *http.Request) {
	if host == nil || !host.Enabled() {
		apiError(w, http.StatusConflict, "threat intelligence is disabled (100% Opt-In)", nil)
		return
	}
	if !host.Available() {
		apiError(w, http.StatusServiceUnavailable, "threat intelligence manager unavailable", nil)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	host.AddEvent(state.Event{Severity: "info", Kind: "feeds.sync_started", Source: "intelligence", Message: "Threat intelligence synchronization started: fetching and validating configured sources"})
	itemCount, errCount, err := host.SyncWithLock(ctx, "operator")
	if err != nil {
		var lockErr *feeds.ThreatIntelLockException
		if errors.As(err, &lockErr) {
			host.AddEvent(state.Event{Severity: "warning", Kind: "feeds.sync_failed", Source: "intelligence", Message: err.Error()})
			apiFault(w, http.StatusConflict, err)
			return
		}
		host.AddEvent(state.Event{Severity: "error", Kind: "feeds.sync_failed", Source: "intelligence", Message: "Threat intelligence source synchronization failed"})
		apiError(w, http.StatusInternalServerError, "feed synchronization failed", err)
		return
	}

	downloadSeverity := "info"
	downloadKind := "feeds.sources_validated"
	downloadMessage := fmt.Sprintf("Threat intelligence sources validated: %d active block vectors composed", itemCount)
	if errCount > 0 {
		downloadSeverity = "warning"
		downloadKind = "feeds.sources_partial"
		downloadMessage = fmt.Sprintf("Threat intelligence source fetch completed partially: %d source errors; last-known-good data preserved", errCount)
	}
	host.AddEvent(state.Event{Severity: downloadSeverity, Kind: downloadKind, Source: "intelligence", Message: downloadMessage})

	autoApply := host.AutoApply()
	added, deleted := 0, 0
	if autoApply {
		host.AddEvent(state.Event{Severity: "info", Kind: "feeds.kernel_applying", Source: "intelligence", Message: "Applying validated BLOCK feed generation to kernel policy"})
		var applyErr error
		added, deleted, applyErr = host.ApplyToKernel()
		if applyErr != nil {
			host.AddEvent(state.Event{Severity: "error", Kind: "feeds.kernel_apply_failed", Source: "intelligence", Message: "Threat intelligence kernel synchronization failed"})
			apiError(w, http.StatusInternalServerError, "kernel synchronization failed", applyErr)
			return
		}
	} else {
		host.AddEvent(state.Event{Severity: "info", Kind: "feeds.kernel_pending", Source: "intelligence", Message: "Validated generation held in userspace: automatic kernel publication is disabled, apply explicitly to enforce it"})
	}

	telemetry := host.Telemetry()
	host.SetFeedState(telemetry)
	severity := "info"
	message := fmt.Sprintf("Threat intelligence synchronized [gen=%d fp=%.12s]: %d vectors (block=%d, correlate=%d, annotate=%d, kernel: +%d/-%d)",
		telemetry.Generation, telemetry.Fingerprint, itemCount, telemetry.BlockCount, telemetry.CorrelateCount, telemetry.AnnotateCount, added, deleted)
	if errCount > 0 {
		severity = "warning"
		message += fmt.Sprintf("; %d source errors", errCount)
	}
	host.AddEvent(state.Event{Severity: severity, Kind: "feeds.synced", Source: "intelligence", Message: message})
	writeJSON(w, http.StatusOK, map[string]any{
		"vectors":                         itemCount,
		"generation":                      telemetry.Generation,
		"fingerprint":                     telemetry.Fingerprint,
		"overall_status":                  telemetry.OverallStatus,
		"last_attempt_at":                 telemetry.LastAttemptAt,
		"last_successful_sync_at":         telemetry.LastSuccessfulSyncAt,
		"last_partial_successful_sync_at": telemetry.LastPartialSuccessfulSyncAt,
		"last_fully_successful_sync_at":   telemetry.LastFullySuccessfulSyncAt,
		"block_vectors":                   telemetry.BlockCount,
		"correlate_vectors":               telemetry.CorrelateCount,
		"annotate_vectors":                telemetry.AnnotateCount,
		"source_errors":                   errCount,
		"kernel_added":                    added,
		"kernel_deleted":                  deleted,
		"kernel_apply_status":             telemetry.KernelApplyStatus,
		"kernel_generation":               telemetry.KernelGeneration,
		"feeds":                           telemetry.Feeds,
		"auto_apply":                      autoApply,
		"lock":                            feeds.ThreatIntelLockKey,
		"note":                            "Threat intelligence active at kernel speed (XDP + cgroup_skb egress).",
	})
}

// HandleApplyFeeds serves POST /api/v1/feeds/apply.
func HandleApplyFeeds(host FeedsHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.Available() {
		apiError(w, http.StatusServiceUnavailable, "threat intelligence manager unavailable", nil)
		return
	}
	added, deleted, err := host.ApplyToKernel()
	if err != nil {
		host.AddEvent(state.Event{Severity: "error", Kind: "feeds.kernel_apply_failed", Source: "intelligence", Message: "Explicit threat intelligence kernel publication failed"})
		apiError(w, http.StatusInternalServerError, "kernel synchronization failed", err)
		return
	}
	telemetry := host.Telemetry()
	host.SetFeedState(telemetry)
	host.AddEvent(state.Event{Severity: "info", Kind: "feeds.kernel_applied", Source: "intelligence",
		Message: fmt.Sprintf("Operator published threat intelligence generation %d to the kernel: +%d/-%d", telemetry.Generation, added, deleted)})
	writeJSON(w, http.StatusOK, map[string]any{
		"kernel_added":        added,
		"kernel_deleted":      deleted,
		"kernel_apply_status": telemetry.KernelApplyStatus,
		"kernel_generation":   telemetry.KernelGeneration,
		"generation":          telemetry.Generation,
		"fingerprint":         telemetry.Fingerprint,
	})
}

// HandleGetFeedStatus serves GET /api/v1/feeds/status.
func HandleGetFeedStatus(host FeedsHost, w http.ResponseWriter, _ *http.Request) {
	if host == nil || !host.Available() {
		writeJSON(w, http.StatusOK, host.DisabledTelemetry())
		return
	}
	writeJSON(w, http.StatusOK, host.Telemetry().Raw)
}
