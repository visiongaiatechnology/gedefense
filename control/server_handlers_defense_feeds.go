// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Threat-intelligence feed handlers delegating to internal/httpapi.

import (
	"context"
	"net/http"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type apiFeedsHost struct{ s *APIServer }

func (h apiFeedsHost) Enabled() bool {
	return h.s != nil && h.s.settings != nil && h.s.settings.Get().FeedsEnabled
}
func (h apiFeedsHost) Available() bool { return h.s != nil && h.s.feeds != nil }
func (h apiFeedsHost) SyncWithLock(ctx context.Context, actor string) (int, int, error) {
	items, errs, err := h.s.feeds.SyncWithLock(ctx, actor)
	return len(items), len(errs), err
}
func (h apiFeedsHost) AutoApply() bool {
	return effectiveThreatIntelSettings(h.s.settings.Get()).Kernel.AutoApply
}
func (h apiFeedsHost) ApplyToKernel() (int, int, error) {
	var allowlist []string
	if h.s.settings != nil {
		allowlist = h.s.settings.Get().ManagementAllowlist
	}
	return h.s.feeds.ApplyToKernel(h.s.core, allowlist)
}
func (h apiFeedsHost) Telemetry() httpapi.FeedSyncTelemetry {
	t := h.s.feeds.Telemetry()
	return httpapi.FeedSyncTelemetry{
		OverallStatus:               t.OverallStatus,
		LastAttemptAt:               t.LastAttemptAt,
		LastSuccessfulSyncAt:        t.LastSuccessfulSyncAt,
		LastPartialSuccessfulSyncAt: t.LastPartialSuccessfulSyncAt,
		LastFullySuccessfulSyncAt:   t.LastFullySuccessfulSyncAt,
		Generation:                  t.Generation,
		Fingerprint:                 t.Fingerprint,
		KernelApplyStatus:           t.KernelApplyStatus,
		KernelGeneration:            t.KernelGeneration,
		BlockCount:                  h.s.feeds.BlockIndex().Count(),
		CorrelateCount:              h.s.feeds.CorrelateIndex().Count(),
		AnnotateCount:               h.s.feeds.AnnotateIndex().Count(),
		Feeds:                       t.Feeds,
		Raw:                         t,
	}
}
func (h apiFeedsHost) DisabledTelemetry() any {
	return ThreatIntelTelemetry{OverallStatus: "DISABLED", KernelApplyStatus: "NOT_APPLIED"}
}
func (h apiFeedsHost) SetFeedState(t httpapi.FeedSyncTelemetry) {
	h.s.state.SetFeedState(
		t.BlockCount, t.CorrelateCount, t.AnnotateCount,
		t.Generation, t.Fingerprint, t.OverallStatus,
		t.LastAttemptAt, t.LastSuccessfulSyncAt, t.LastFullySuccessfulSyncAt,
	)
}
func (h apiFeedsHost) AddEvent(ev Event) { h.s.state.AddEvent(ev) }

func (s *APIServer) syncFeeds(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleSyncFeeds(apiFeedsHost{s: s}, w, r)
}
func (s *APIServer) applyFeeds(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleApplyFeeds(apiFeedsHost{s: s}, w, r)
}
func (s *APIServer) getFeedStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetFeedStatus(apiFeedsHost{s: s}, w, r)
}
