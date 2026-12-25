package state

// Internal tests for the Web/L7 DTOs moved in Wave 3 / State-Hub S3d
// (l7_status.go, l7_attach.go): exact JSON wire contract of the custom
// L7Status.MarshalJSON, declaration order, omitempty, nil-vs-empty and pointer
// semantics, round-trip, determinism, WebSurface/WebServer shape and the
// baseline goldens for every aggregation/attachment case.
//
// The goldens were captured from the pre-move baseline (S3c HEAD 7483ecb, root
// types before the declarations left the control package) with json.Marshal of
// the actual root values; see
// 7.0-verification/welle3/s3d-baseline/goldens.txt. Attachment derivation and
// aggregation helpers are pinned separately in l7_attach_test.go; the root
// compatibility facade is covered by control/state_s3d_compat_test.go.

import (
	"encoding/json"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type s3dGolden struct {
	name  string
	value any
	want  string
}

func s3dTimes() (time.Time, time.Time) {
	at := time.Date(2026, 12, 24, 10, 15, 30, 0, time.UTC)
	earlier := time.Date(2026, 12, 24, 9, 45, 0, 0, time.UTC)
	return at, earlier
}

func s3dMarshal(t *testing.T, name string, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return string(raw)
}

func s3dAssertKeyOrder(t *testing.T, name, raw string, keys []string) {
	t.Helper()
	prev := -1
	for _, key := range keys {
		token := `"` + key + `":`
		idx := strings.Index(raw, token)
		if idx < 0 {
			t.Errorf("%s JSON is missing key %q: %s", name, key, raw)
			continue
		}
		if idx <= prev {
			t.Errorf("%s key %q appears out of declaration order at byte %d (previous %d): %s", name, key, idx, prev, raw)
		}
		prev = idx
	}
}

func s3dFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3dWebSurfaceFull() WebSurface {
	return WebSurface{
		Servers:     []WebServer{{Name: "nginx", Count: 2}, {Name: "php-fpm", Count: 4}},
		WebPorts:    []int{80, 443, 8080},
		AllPorts:    []int{22, 80, 443, 8080},
		Detected:    true,
		Scanned:     true,
		Reason:      "proc socket and process tables read",
		Listeners:   4,
		ExpectsHTTP: true,
	}
}

func s3dWebSurfaceEmpty() WebSurface {
	return WebSurface{
		Servers:  []WebServer{},
		WebPorts: []int{},
		AllPorts: []int{},
		Scanned:  true,
	}
}

func s3dStatusFull() L7Status {
	at, earlier := s3dTimes()
	return L7Status{
		Enabled: true, Mode: "block", Healthy: true,
		Socket:        "/run/vgt-gedefense-l7/l7.sock",
		RequestsTotal: 23, FindingsTotal: 10, BlockedTotal: 5, RateLimitedTotal: 6,
		RejectedTotal: 3, ActiveConnections: 12,
		LastInspection: &at, LastError: "listener probe: transient accept failure",
		InlineEnabled: true, InlineHealthy: true,
		SelfTestOutcome: "pass", SelfTestAt: &at,
		InlineSocket:        "/run/vgt-gedefense-l7/edge.sock",
		InlineRequestsTotal: 16, InlineBlockedTotal: 3, InlineRateLimitedTotal: 2,
		InlineUpstreamErrorsTotal: 1, InlineLastError: "inline request: client reset",
		InlineUpstreamHealthy: false, InlineUpstreamLastError: "probe: connection refused",
		InlineUpstreamDownSince: &earlier,
		InlineFindingsTotal:     5, InlineLastRequestAt: &at, InlineProducerAttached: true,
		ResponsesInspectedTotal: 16, ResponseFindingsTotal: 4, ResponseInspectionErrorsTotal: 1,
		Coverage: "TRAFFIC_ACTIVE", TrafficPathAttached: true, CoverageRequired: true,
		ProducerAttached: true, LastProducerSeen: &at, RequestsSeen: 42, LastRequestAt: &at,
		WebSurface: s3dWebSurfaceFull(), WebSurfaceNote: "detected via /proc socket and process tables",
		CoverageReason: "inline and socket traffic observed", TrafficPathVerified: true,
		TLSEnabled: true, TLSPathVerified: true, TLSHandshakesTotal: 9, TLSFindingsTotal: 2,
		TLSLastHandshake: &earlier, TLSLastError: "client hello: truncated record",
		TLSFingerprintVersion: 2, TLSFingerprintSource: "ja4",
		TLSFingerprintSignatures: 17, TLSFingerprintProfiles: 4,
	}
}

func s3dStatusInlineOnly() L7Status {
	at, _ := s3dTimes()
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: true, InlineHealthy: true,
		InlineSocket:        "/run/vgt-gedefense-l7/edge.sock",
		InlineRequestsTotal: 16, InlineBlockedTotal: 3, InlineFindingsTotal: 5,
		InlineLastRequestAt: &at, ResponsesInspectedTotal: 16, ResponseFindingsTotal: 4,
		Coverage: "TRAFFIC_ACTIVE",
	}
}

func s3dStatusInlineAwaiting() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: true, InlineHealthy: true,
		Coverage: "HEALTHY_AWAITING_TRAFFIC", TrafficPathAttached: true,
	}
}

func s3dStatusInlineUnhealthyStale() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: true, InlineHealthy: false,
		InlineRequestsTotal: 4, InlineBlockedTotal: 1,
		Coverage: "TRAFFIC_ACTIVE", TrafficPathAttached: true, TrafficPathVerified: true,
	}
}

func s3dStatusSocketOnly() L7Status {
	return L7Status{Enabled: true, Healthy: true, RequestsTotal: 7, FindingsTotal: 2, Coverage: "TRAFFIC_ACTIVE"}
}

func s3dStatusTLSOnly() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, TLSEnabled: true, TLSPathVerified: true,
		TLSHandshakesTotal: 1, TLSFindingsTotal: 1, Coverage: "TLS_TELEMETRY_ONLY",
	}
}

func s3dStatusMixedAggregated() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: true, InlineHealthy: true,
		InlineRequestsTotal: 16, InlineBlockedTotal: 3, InlineFindingsTotal: 5, ResponseFindingsTotal: 4,
		RequestsTotal: 23, BlockedTotal: 5, FindingsTotal: 10,
		Coverage: "TRAFFIC_ACTIVE", TrafficPathVerified: true,
	}
}

func s3dStatusMixedRaw() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: true, InlineHealthy: true,
		InlineRequestsTotal: 16, InlineBlockedTotal: 3, InlineFindingsTotal: 5,
		RequestsTotal: 7, BlockedTotal: 2, FindingsTotal: 1,
	}
}

func s3dStatusInlineDisabledStale() L7Status {
	return L7Status{
		Enabled: true, Healthy: true, InlineEnabled: false, InlineHealthy: false,
		InlineRequestsTotal: 5, InlineBlockedTotal: 2, InlineFindingsTotal: 1,
		RequestsTotal: 5, BlockedTotal: 2, FindingsTotal: 1,
		InlineProducerAttached: true, ProducerAttached: true,
		TrafficPathAttached: true, TrafficPathVerified: true, Coverage: "TRAFFIC_ACTIVE",
		InlineAttachmentReason: "inline listener has inspected request traffic (5 request(s) inspected)",
		Miswired:               true,
	}
}

func TestL7StatusJSONContract(t *testing.T) {
	t.Parallel()
	cases := []s3dGolden{
		{
			"L7Status zero", L7Status{},
			`{"enabled":false,"mode":"","healthy":false,"requests_total":0,"findings_total":0,"blocked_total":0,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":false,"inline_healthy":false,"inline_requests_total":0,"inline_blocked_total":0,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":0,"inline_producer_attached":false,"inline_attachment_reason":"inline edge is disabled by configuration","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"","traffic_path_attached":false,"coverage_required":false,"producer_attached":false,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":false,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status full", s3dStatusFull(),
			`{"enabled":true,"mode":"block","healthy":true,"socket":"/run/vgt-gedefense-l7/l7.sock","requests_total":23,"findings_total":10,"blocked_total":5,"rate_limited_total":6,"rejected_total":3,"active_connections":12,"last_inspection":"2026-12-24T10:15:30Z","last_error":"listener probe: transient accept failure","inline_enabled":true,"inline_healthy":true,"self_test_outcome":"pass","self_test_at":"2026-12-24T10:15:30Z","inline_socket":"/run/vgt-gedefense-l7/edge.sock","inline_requests_total":16,"inline_blocked_total":3,"inline_rate_limited_total":2,"inline_upstream_errors_total":1,"inline_last_error":"inline request: client reset","inline_upstream_healthy":false,"inline_upstream_last_error":"probe: connection refused","inline_upstream_down_since":"2026-12-24T09:45:00Z","inline_findings_total":5,"inline_last_request_at":"2026-12-24T10:15:30Z","inline_producer_attached":true,"inline_attachment_reason":"inline listener has inspected request traffic (16 request(s) inspected)","responses_inspected_total":16,"response_findings_total":4,"response_inspection_errors_total":1,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":true,"coverage_required":true,"producer_attached":true,"last_producer_seen":"2026-12-24T10:15:30Z","requests_seen":42,"last_request_at":"2026-12-24T10:15:30Z","web_surface":{"servers":[{"name":"nginx","count":2},{"name":"php-fpm","count":4}],"web_ports":[80,443,8080],"all_ports":[22,80,443,8080],"detected":true,"scanned":true,"reason":"proc socket and process tables read","listeners":4,"expects_http":true},"web_surface_note":"detected via /proc socket and process tables","miswired":false,"coverage_reason":"inline and socket traffic observed","traffic_path_verified":true,"tls_enabled":true,"tls_path_verified":true,"tls_handshakes_total":9,"tls_findings_total":2,"tls_last_handshake":"2026-12-24T09:45:00Z","tls_last_error":"client hello: truncated record","tls_fingerprint_version":2,"tls_fingerprint_source":"ja4","tls_fingerprint_signatures":17,"tls_fingerprint_profiles":4}`,
		},
		{
			"L7Status inline only", s3dStatusInlineOnly(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":16,"findings_total":9,"blocked_total":3,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":true,"inline_healthy":true,"inline_socket":"/run/vgt-gedefense-l7/edge.sock","inline_requests_total":16,"inline_blocked_total":3,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":5,"inline_last_request_at":"2026-12-24T10:15:30Z","inline_producer_attached":true,"inline_attachment_reason":"inline listener has inspected request traffic (16 request(s) inspected)","responses_inspected_total":16,"response_findings_total":4,"response_inspection_errors_total":0,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":true,"coverage_required":false,"producer_attached":true,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":true,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status inline awaiting", s3dStatusInlineAwaiting(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":0,"findings_total":0,"blocked_total":0,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":true,"inline_healthy":true,"inline_requests_total":0,"inline_blocked_total":0,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":0,"inline_producer_attached":false,"inline_attachment_reason":"inline listener is attached and healthy, awaiting the first inspected request","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"HEALTHY_AWAITING_TRAFFIC","traffic_path_attached":true,"coverage_required":false,"producer_attached":false,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":false,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status inline unhealthy stale", s3dStatusInlineUnhealthyStale(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":4,"findings_total":0,"blocked_total":1,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":true,"inline_healthy":false,"inline_requests_total":4,"inline_blocked_total":1,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":0,"inline_producer_attached":false,"inline_attachment_reason":"inline listener is not healthy and has not been verified","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":false,"coverage_required":false,"producer_attached":false,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":false,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status socket only", s3dStatusSocketOnly(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":7,"findings_total":2,"blocked_total":0,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":false,"inline_healthy":false,"inline_requests_total":0,"inline_blocked_total":0,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":0,"inline_producer_attached":false,"inline_attachment_reason":"inline edge is disabled by configuration","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":true,"coverage_required":false,"producer_attached":true,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":true,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status tls only", s3dStatusTLSOnly(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":0,"findings_total":0,"blocked_total":0,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":false,"inline_healthy":false,"inline_requests_total":0,"inline_blocked_total":0,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":0,"inline_producer_attached":false,"inline_attachment_reason":"inline edge is disabled by configuration","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"TLS_TELEMETRY_ONLY","traffic_path_attached":true,"coverage_required":false,"producer_attached":false,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":true,"tls_enabled":true,"tls_path_verified":true,"tls_handshakes_total":1,"tls_findings_total":1,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status mixed aggregated", s3dStatusMixedAggregated(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":23,"findings_total":10,"blocked_total":5,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":true,"inline_healthy":true,"inline_requests_total":16,"inline_blocked_total":3,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":5,"inline_producer_attached":true,"inline_attachment_reason":"inline listener has inspected request traffic (16 request(s) inspected)","responses_inspected_total":0,"response_findings_total":4,"response_inspection_errors_total":0,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":true,"coverage_required":false,"producer_attached":true,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":true,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status mixed raw", s3dStatusMixedRaw(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":23,"findings_total":6,"blocked_total":5,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":true,"inline_healthy":true,"inline_requests_total":16,"inline_blocked_total":3,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":5,"inline_producer_attached":true,"inline_attachment_reason":"inline listener has inspected request traffic (16 request(s) inspected)","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"","traffic_path_attached":true,"coverage_required":false,"producer_attached":true,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":false,"traffic_path_verified":true,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
		{
			"L7Status inline disabled stale", s3dStatusInlineDisabledStale(),
			`{"enabled":true,"mode":"","healthy":true,"requests_total":5,"findings_total":1,"blocked_total":2,"rate_limited_total":0,"rejected_total":0,"active_connections":0,"inline_enabled":false,"inline_healthy":false,"inline_requests_total":5,"inline_blocked_total":2,"inline_rate_limited_total":0,"inline_upstream_errors_total":0,"inline_upstream_healthy":false,"inline_findings_total":1,"inline_producer_attached":false,"inline_attachment_reason":"inline edge is disabled by configuration","responses_inspected_total":0,"response_findings_total":0,"response_inspection_errors_total":0,"coverage":"TRAFFIC_ACTIVE","traffic_path_attached":false,"coverage_required":false,"producer_attached":false,"requests_seen":0,"web_surface":{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false},"miswired":true,"traffic_path_verified":false,"tls_enabled":false,"tls_path_verified":false,"tls_handshakes_total":0,"tls_findings_total":0,"tls_fingerprint_version":0,"tls_fingerprint_signatures":0,"tls_fingerprint_profiles":0}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3dMarshal(t, tc.name, tc.value)
			if got != tc.want {
				t.Errorf("%s JSON drift:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
			roundTrip := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal([]byte(got), roundTrip.Interface()); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.name, err)
			}
			again, err := json.Marshal(roundTrip.Interface())
			if err != nil {
				t.Fatalf("re-marshal %s: %v", tc.name, err)
			}
			if string(again) != tc.want {
				t.Errorf("%s round-trip drift:\n got: %s\nwant: %s", tc.name, again, tc.want)
			}
			if pointer, err := json.Marshal(roundTrip.Interface()); err != nil || string(pointer) != tc.want {
				t.Errorf("%s pointer marshal drift: %v %s", tc.name, err, pointer)
			}
		})
	}
}

func TestL7WebSurfaceJSONContract(t *testing.T) {
	t.Parallel()
	cases := []s3dGolden{
		{"WebSurface zero", WebSurface{}, `{"servers":null,"web_ports":null,"all_ports":null,"detected":false,"scanned":false,"listeners":0,"expects_http":false}`},
		{
			"WebSurface full", s3dWebSurfaceFull(),
			`{"servers":[{"name":"nginx","count":2},{"name":"php-fpm","count":4}],"web_ports":[80,443,8080],"all_ports":[22,80,443,8080],"detected":true,"scanned":true,"reason":"proc socket and process tables read","listeners":4,"expects_http":true}`,
		},
		{
			"WebSurface empty lists", s3dWebSurfaceEmpty(),
			`{"servers":[],"web_ports":[],"all_ports":[],"detected":false,"scanned":true,"listeners":0,"expects_http":false}`,
		},
		{"WebServer zero", WebServer{}, `{"name":"","count":0}`},
		{"WebServer full", WebServer{Name: "nginx", Count: 2}, `{"name":"nginx","count":2}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := s3dMarshal(t, tc.name, tc.value)
			if got != tc.want {
				t.Errorf("%s JSON drift:\n got: %s\nwant: %s", tc.name, got, tc.want)
			}
			roundTrip := reflect.New(reflect.TypeOf(tc.value))
			if err := json.Unmarshal([]byte(got), roundTrip.Interface()); err != nil {
				t.Fatalf("unmarshal %s: %v", tc.name, err)
			}
			again, err := json.Marshal(roundTrip.Interface())
			if err != nil {
				t.Fatalf("re-marshal %s: %v", tc.name, err)
			}
			if string(again) != tc.want {
				t.Errorf("%s round-trip drift:\n got: %s\nwant: %s", tc.name, again, tc.want)
			}
		})
	}
}

func TestL7StatusFieldOrderOptionalFieldsAndShape(t *testing.T) {
	t.Parallel()
	typ := reflect.TypeOf(L7Status{})
	if typ.NumField() != 54 {
		t.Fatalf("L7Status must keep 54 fields, got %d", typ.NumField())
	}
	optional := map[string]bool{}
	order := make([]string, 0, typ.NumField())
	for i := 0; i < typ.NumField(); i++ {
		field := typ.Field(i)
		if field.PkgPath != "" {
			t.Errorf("L7Status field %q is unexported", field.Name)
		}
		tag := field.Tag.Get("json")
		name, _, _ := strings.Cut(tag, ",")
		if name == "" || name == "-" {
			t.Errorf("L7Status field %q has no JSON name: %q", field.Name, tag)
			continue
		}
		order = append(order, name)
		if strings.Contains(tag, ",omitempty") {
			optional[name] = true
		}
	}
	if len(optional) != 18 {
		t.Fatalf("L7Status must keep 18 omitempty fields, got %d: %v", len(optional), optional)
	}
	full := s3dMarshal(t, "L7Status full", s3dStatusFull())
	s3dAssertKeyOrder(t, "L7Status full", full, order)
	for name := range optional {
		if !strings.Contains(full, `"`+name+`":`) {
			t.Errorf("full L7Status JSON is missing optional key %q", name)
		}
	}
	zero := s3dMarshal(t, "L7Status zero", L7Status{})
	for name := range optional {
		if name == "inline_attachment_reason" {
			// Derived on the wire even for the zero value: the disabled explanation
			// is published instead of being omitted.
			if !strings.Contains(zero, `"inline_attachment_reason":"`+L7InlineAttachmentDisabled+`"`) {
				t.Errorf("zero L7Status must publish the derived disabled reason: %s", zero)
			}
			continue
		}
		if strings.Contains(zero, `"`+name+`":`) {
			t.Errorf("zero L7Status must omit optional key %q: %s", name, zero)
		}
	}

	for _, name := range []string{
		"LastInspection", "SelfTestAt", "InlineUpstreamDownSince", "InlineLastRequestAt",
		"LastProducerSeen", "LastRequestAt", "TLSLastHandshake",
	} {
		if got, want := s3dFieldType(t, typ, name), reflect.TypeOf((*time.Time)(nil)); got != want {
			t.Errorf("L7Status.%s type = %v, want %v", name, got, want)
		}
	}
	if got, want := s3dFieldType(t, typ, "WebSurface"), reflect.TypeOf(WebSurface{}); got != want {
		t.Errorf("L7Status.WebSurface type = %v, want %v", got, want)
	}
	if got := s3dFieldType(t, typ, "ActiveConnections").Kind(); got != reflect.Int32 {
		t.Errorf("L7Status.ActiveConnections kind = %v, want int32", got)
	}

	// nil pointers are omitted; a set pointer serialises RFC3339; a non-nil zero
	// time is still emitted rather than treated as absent.
	at, _ := s3dTimes()
	for name, mutate := range map[string]func(*L7Status){
		"last_inspection":    func(s *L7Status) { s.LastInspection = &at },
		"self_test_at":       func(s *L7Status) { s.SelfTestAt = &at },
		"last_request_at":    func(s *L7Status) { s.LastRequestAt = &at },
		"tls_last_handshake": func(s *L7Status) { s.TLSLastHandshake = &at },
	} {
		status := L7Status{}
		mutate(&status)
		raw := s3dMarshal(t, name, status)
		if !strings.Contains(raw, `"`+name+`":"2026-12-24T10:15:30Z"`) {
			t.Errorf("%s pointer was not serialised as RFC3339: %s", name, raw)
		}
		zeroTime := time.Time{}
		status = L7Status{}
		mutate(&status)
		switch name {
		case "last_inspection":
			status.LastInspection = &zeroTime
		case "self_test_at":
			status.SelfTestAt = &zeroTime
		case "last_request_at":
			status.LastRequestAt = &zeroTime
		case "tls_last_handshake":
			status.TLSLastHandshake = &zeroTime
		}
		raw = s3dMarshal(t, name+" zero time", status)
		if !strings.Contains(raw, `"`+name+`":"0001-01-01T00:00:00Z"`) {
			t.Errorf("%s non-nil zero time must still be emitted: %s", name, raw)
		}
	}

	surfaceType := reflect.TypeOf(WebSurface{})
	if surfaceType.NumField() != 8 {
		t.Errorf("WebSurface must keep 8 fields, got %d", surfaceType.NumField())
	}
	if got, want := s3dFieldType(t, surfaceType, "Servers"), reflect.TypeOf([]WebServer(nil)); got != want {
		t.Errorf("WebSurface.Servers type = %v, want %v", got, want)
	}
	for _, name := range []string{"WebPorts", "AllPorts"} {
		if got, want := s3dFieldType(t, surfaceType, name), reflect.TypeOf([]int(nil)); got != want {
			t.Errorf("WebSurface.%s type = %v, want %v", name, got, want)
		}
	}
	serverType := reflect.TypeOf(WebServer{})
	if serverType.NumField() != 2 {
		t.Errorf("WebServer must keep 2 fields, got %d", serverType.NumField())
	}
	if got := s3dFieldType(t, serverType, "Name").Kind(); got != reflect.String {
		t.Errorf("WebServer.Name kind = %v, want string", got)
	}
	if got := s3dFieldType(t, serverType, "Count").Kind(); got != reflect.Int {
		t.Errorf("WebServer.Count kind = %v, want int", got)
	}
}

func TestL7StatusMarshalJSONDeterministic(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		status L7Status
	}{
		{"full", s3dStatusFull()},
		{"inline_only", s3dStatusInlineOnly()},
		{"mixed_raw", s3dStatusMixedRaw()},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := s3dMarshal(t, tc.name, tc.status)
			for i := 0; i < 64; i++ {
				if got := s3dMarshal(t, tc.name, tc.status); got != want {
					t.Fatalf("marshal run %d drifted:\n got: %s\nwant: %s", i, got, want)
				}
			}
			var wg sync.WaitGroup
			failures := make(chan string, 8)
			for worker := 0; worker < 8; worker++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := 0; i < 32; i++ {
						raw, err := json.Marshal(tc.status)
						if err != nil {
							failures <- err.Error()
							return
						}
						if string(raw) != want {
							failures <- string(raw)
							return
						}
					}
				}()
			}
			wg.Wait()
			close(failures)
			for failure := range failures {
				t.Fatalf("concurrent marshal drifted: %s", failure)
			}
		})
	}
}
