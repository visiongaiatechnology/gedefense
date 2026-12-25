// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"fmt"
	"io"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// MetricsInput carries the bounded snapshot values emitted on /metrics.
type MetricsInput struct {
	CoreConnected      bool
	PolicyVerified     bool
	PolicyGeneration   uint64
	BlocksActive       int
	FeedVectors        int
	CPUPercent         float64
	MemoryPercent      float64
	XDR                state.XDRStatus
	XDRDegraded        bool
	Kinetic            state.KineticTelemetry
	TestModeSuppressed uint64
	HasTestMode        bool
	L7                 state.L7Status
	ReleaseReady       bool
	ReleaseCoreMisses  int
}

func boolGauge(b bool) int {
	if b {
		return 1
	}
	return 0
}

// WritePrometheusMetrics writes the exact Prometheus 0.0.4 exposition text for /metrics.
func WritePrometheusMetrics(w io.Writer, in MetricsInput) {
	core := boolGauge(in.CoreConnected)
	xdrDegraded := boolGauge(in.XDRDegraded)
	policyVerified := boolGauge(in.PolicyVerified)
	fmt.Fprintf(w, "# HELP gedefense_up Control plane health.\n# TYPE gedefense_up gauge\ngedefense_up 1\n")
	fmt.Fprintf(w, "# TYPE gedefense_core_connected gauge\ngedefense_core_connected %d\n", core)
	fmt.Fprintf(w, "# TYPE gedefense_policy_verified gauge\ngedefense_policy_verified %d\n", policyVerified)
	fmt.Fprintf(w, "# TYPE gedefense_policy_generation gauge\ngedefense_policy_generation %d\n", in.PolicyGeneration)
	fmt.Fprintf(w, "# TYPE gedefense_blocks_active gauge\ngedefense_blocks_active %d\n", in.BlocksActive)
	fmt.Fprintf(w, "# TYPE gedefense_feed_vectors gauge\ngedefense_feed_vectors %d\n", in.FeedVectors)
	fmt.Fprintf(w, "# TYPE gedefense_cpu_percent gauge\ngedefense_cpu_percent %.2f\n", in.CPUPercent)
	fmt.Fprintf(w, "# TYPE gedefense_memory_percent gauge\ngedefense_memory_percent %.2f\n", in.MemoryPercent)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_incidents_total counter\ngedefense_xdr_incidents_total %d\n", in.XDR.IncidentsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_actions_total counter\ngedefense_xdr_actions_total %d\n", in.XDR.ActionsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_degraded gauge\ngedefense_xdr_degraded %d\n", xdrDegraded)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_processes gauge\ngedefense_xdr_processes %d\n", in.XDR.Processes)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_external_connections gauge\ngedefense_xdr_external_connections %d\n", in.XDR.OpenConnections)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_evaluations_total counter\ngedefense_xdr_evaluations_total %d\n", in.XDR.EvaluationsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_evaluation_drops_total counter\ngedefense_xdr_evaluation_drops_total %d\n", in.XDR.EvaluationDrops)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_anomalies_total counter\ngedefense_xdr_anomalies_total %d\n", in.XDR.AnomaliesTotal)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_queue_depth gauge\ngedefense_xdr_queue_depth %d\n", in.XDR.QueueDepth)
	fmt.Fprintf(w, "# TYPE gedefense_xdr_behavior_profiles gauge\ngedefense_xdr_behavior_profiles %d\n", in.XDR.Behavior.Profiles)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_hits_total counter\ngedefense_kinetic_hits_total %d\n", in.Kinetic.HitsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_velocity_bursts_total counter\ngedefense_kinetic_velocity_bursts_total %d\n", in.Kinetic.VelocityBurstsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_portscans_total counter\ngedefense_kinetic_portscans_total %d\n", in.Kinetic.PortscansTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_subnet_strikes_total counter\ngedefense_kinetic_subnet_strikes_total %d\n", in.Kinetic.SubnetStrikesTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_active_tracking_ips gauge\ngedefense_kinetic_active_tracking_ips %d\n", in.Kinetic.ActiveTrackingIPs)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_tracking_drops_total counter\ngedefense_kinetic_tracking_drops_total %d\n", in.Kinetic.TrackingDropsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_tracking_evictions_total counter\ngedefense_kinetic_tracking_evictions_total %d\n", in.Kinetic.TrackingEvictionsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_aggregate_evictions_total counter\ngedefense_kinetic_aggregate_evictions_total %d\n", in.Kinetic.AggregateEvictionsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_kernel_ring_drops_total counter\ngedefense_kinetic_kernel_ring_drops_total %d\n", in.Kinetic.KernelRingDrops)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_kernel_track_insert_failures_total counter\ngedefense_kinetic_kernel_track_insert_failures_total %d\n", in.Kinetic.KernelTrackInsertFailures)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_bans_enforced_total counter\ngedefense_kinetic_bans_enforced_total %d\n", in.Kinetic.BansEnforcedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_bans_expired_total counter\ngedefense_kinetic_bans_expired_total %d\n", in.Kinetic.BansExpiredTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_response_applied_total counter\ngedefense_kinetic_response_applied_total %d\n", in.Kinetic.ResponseAppliedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_response_suppressed_total counter\ngedefense_kinetic_response_suppressed_total %d\n", in.Kinetic.ResponseSuppressedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_kinetic_response_failed_total counter\ngedefense_kinetic_response_failed_total %d\n", in.Kinetic.ResponseFailedTotal)
	if in.HasTestMode {
		fmt.Fprintf(w, "# TYPE gedefense_test_mode_suppressed_bans_total counter\ngedefense_test_mode_suppressed_bans_total %d\n", in.TestModeSuppressed)
	}
	fmt.Fprintf(w, "# TYPE gedefense_l7_healthy gauge\ngedefense_l7_healthy %d\n", boolGauge(in.L7.Healthy))
	fmt.Fprintf(w, "# TYPE gedefense_l7_requests_total counter\ngedefense_l7_requests_total %d\n", in.L7.RequestsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_findings_total counter\ngedefense_l7_findings_total %d\n", in.L7.FindingsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_blocked_total counter\ngedefense_l7_blocked_total %d\n", in.L7.BlockedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_rate_limited_total counter\ngedefense_l7_rate_limited_total %d\n", in.L7.RateLimitedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_rejected_total counter\ngedefense_l7_rejected_total %d\n", in.L7.RejectedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_active_requests gauge\ngedefense_l7_active_requests %d\n", in.L7.ActiveConnections)
	fmt.Fprintf(w, "# TYPE gedefense_l7_inline_healthy gauge\ngedefense_l7_inline_healthy %d\n", boolGauge(in.L7.InlineHealthy))
	fmt.Fprintf(w, "# HELP gedefense_l7_inline_requests_total Inline-edge subset of gedefense_l7_requests_total counter\n# TYPE gedefense_l7_inline_requests_total counter\ngedefense_l7_inline_requests_total %d\n", in.L7.InlineRequestsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_inline_blocked_total counter\ngedefense_l7_inline_blocked_total %d\n", in.L7.InlineBlockedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_inline_upstream_errors_total counter\ngedefense_l7_inline_upstream_errors_total %d\n", in.L7.InlineUpstreamErrorsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_responses_inspected_total counter\ngedefense_l7_responses_inspected_total %d\n", in.L7.ResponsesInspectedTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_response_findings_total counter\ngedefense_l7_response_findings_total %d\n", in.L7.ResponseFindingsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_l7_response_inspection_errors_total counter\ngedefense_l7_response_inspection_errors_total %d\n", in.L7.ResponseInspectionErrorsTotal)
	fmt.Fprintf(w, "# TYPE gedefense_release_ready gauge\ngedefense_release_ready %d\n", boolGauge(in.ReleaseReady))
	fmt.Fprintf(w, "# TYPE gedefense_release_core_misses gauge\ngedefense_release_core_misses %d\n", in.ReleaseCoreMisses)
}
