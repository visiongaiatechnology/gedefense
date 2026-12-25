package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestB14MetricsExposeKineticPressureAndResponseTruth(t *testing.T) {
	t.Parallel()
	cfg := defaultConfig()
	state := NewState("4.1.0", cfg)
	state.UpdateKineticTelemetry(func(k *KineticTelemetry) {
		k.HitsTotal = 1234
		k.ActiveTrackingIPs = 17
		k.TrackingDropsTotal = 2
		k.TrackingEvictionsTotal = 3
		k.AggregateEvictionsTotal = 4
		k.KernelRingDrops = 5
		k.KernelTrackInsertFailures = 6
		k.BansEnforcedTotal = 7
		k.BansExpiredTotal = 8
		k.ResponseAppliedTotal = 9
		k.ResponseSuppressedTotal = 10
		k.ResponseFailedTotal = 11
	})
	server := NewAPIServer(cfg, state, nil, nil, nil, nil, nil, nil, "0123456789abcdef0123456789abcdef")
	req := httptest.NewRequest("GET", "http://127.0.0.1:9844/metrics", nil)
	req.RemoteAddr = "127.0.0.1:4242"
	rr := httptest.NewRecorder()
	server.metrics(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", rr.Code, rr.Body.String())
	}
	body := rr.Body.String()
	expected := []string{
		"gedefense_kinetic_hits_total 1234",
		"gedefense_kinetic_active_tracking_ips 17",
		"gedefense_kinetic_tracking_drops_total 2",
		"gedefense_kinetic_tracking_evictions_total 3",
		"gedefense_kinetic_aggregate_evictions_total 4",
		"gedefense_kinetic_kernel_ring_drops_total 5",
		"gedefense_kinetic_kernel_track_insert_failures_total 6",
		"gedefense_kinetic_bans_enforced_total 7",
		"gedefense_kinetic_bans_expired_total 8",
		"gedefense_kinetic_response_applied_total 9",
		"gedefense_kinetic_response_suppressed_total 10",
		"gedefense_kinetic_response_failed_total 11",
	}
	for _, line := range expected {
		if !strings.Contains(body, line) {
			t.Fatalf("missing Kinetic metric %q in:\n%s", line, body)
		}
	}
}
