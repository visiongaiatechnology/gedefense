// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3 / State-Hub S3d compatibility contract: L7Status, WebSurface and WebServer
// moved to internal/state and keep their package-main names as type aliases in the
// defining files (l7_types.go, l7_discovery_linux.go; !linux: l7_discovery_other.go;
// anchor A, NOT state_compat.go). Reflect identity, PkgPath, byte-identical JSON,
// the method set, nested field types and bidirectional assignment prove the alias;
// L7Header/L7Inspection*/L7Finding/L7TLS* and the discovery functions stay root.

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Compile-time proof that the historical root names are aliases, not defined
// copies, that the custom marshaler and the exported attachment method are
// reachable through the root spelling, and that the root discovery functions
// use the moved types.
var (
	_ L7Status                                = statecore.L7Status{}
	_ statecore.L7Status                      = L7Status{}
	_ WebSurface                              = statecore.WebSurface{}
	_ statecore.WebSurface                    = WebSurface{}
	_ WebServer                               = statecore.WebServer{}
	_ statecore.WebServer                     = WebServer{}
	_ json.Marshaler                          = L7Status{}
	_ json.Marshaler                          = &L7Status{}
	_ func(*L7Status)                         = (*L7Status).ApplyAttachmentSemantics
	_ func(*statecore.L7Status)               = (*statecore.L7Status).ApplyAttachmentSemantics
	_ func() WebSurface                       = discoverWebSurface
	_ func() statecore.WebSurface             = discoverWebSurface
	_ func(WebSurface, bool) string           = describeWebSurface
	_ func(statecore.WebSurface, bool) string = describeWebSurface
)

const s3dInternalPkgPath = "github.com/visiongaiatechnology/gedefense/control/internal/state"

func s3dCompatTimes() (time.Time, time.Time) {
	return time.Date(2026, 12, 24, 10, 15, 30, 0, time.UTC), time.Date(2026, 12, 24, 9, 45, 0, 0, time.UTC)
}

func s3dCompatJSON(t *testing.T, name string, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatalf("marshal %s: %v", name, err)
	}
	return raw
}

func s3dCompatFieldType(t *testing.T, typ reflect.Type, name string) reflect.Type {
	t.Helper()
	field, ok := typ.FieldByName(name)
	if !ok {
		t.Fatalf("%s has no field %q", typ, name)
	}
	return field.Type
}

func s3dCompatFullRoot() L7Status {
	at, earlier := s3dCompatTimes()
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
		WebSurface: s3dCompatFullSurfaceRoot(), WebSurfaceNote: "detected via /proc socket and process tables",
		CoverageReason: "inline and socket traffic observed", TrafficPathVerified: true,
		TLSEnabled: true, TLSPathVerified: true, TLSHandshakesTotal: 9, TLSFindingsTotal: 2,
		TLSLastHandshake: &earlier, TLSLastError: "client hello: truncated record",
		TLSFingerprintVersion: 2, TLSFingerprintSource: "ja4",
		TLSFingerprintSignatures: 17, TLSFingerprintProfiles: 4,
	}
}

func s3dCompatFullState() statecore.L7Status {
	at, earlier := s3dCompatTimes()
	return statecore.L7Status{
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
		WebSurface: s3dCompatFullSurfaceState(), WebSurfaceNote: "detected via /proc socket and process tables",
		CoverageReason: "inline and socket traffic observed", TrafficPathVerified: true,
		TLSEnabled: true, TLSPathVerified: true, TLSHandshakesTotal: 9, TLSFindingsTotal: 2,
		TLSLastHandshake: &earlier, TLSLastError: "client hello: truncated record",
		TLSFingerprintVersion: 2, TLSFingerprintSource: "ja4",
		TLSFingerprintSignatures: 17, TLSFingerprintProfiles: 4,
	}
}

func s3dCompatFullSurfaceRoot() WebSurface {
	return WebSurface{
		Servers:  []WebServer{{Name: "nginx", Count: 2}, {Name: "php-fpm", Count: 4}},
		WebPorts: []int{80, 443, 8080}, AllPorts: []int{22, 80, 443, 8080},
		Detected: true, Scanned: true, Reason: "proc socket and process tables read", Listeners: 4, ExpectsHTTP: true,
	}
}

func s3dCompatFullSurfaceState() statecore.WebSurface {
	return statecore.WebSurface{
		Servers:  []statecore.WebServer{{Name: "nginx", Count: 2}, {Name: "php-fpm", Count: 4}},
		WebPorts: []int{80, 443, 8080}, AllPorts: []int{22, 80, 443, 8080},
		Detected: true, Scanned: true, Reason: "proc socket and process tables read", Listeners: 4, ExpectsHTTP: true,
	}
}

// s3dCompatPair builds the same attachment scenario independently in both
// spellings, so the parity test never compares a value with itself.
func s3dCompatPair(inlineEnabled, inlineHealthy bool, inlineRequests, socketRequests, tlsHandshakes uint64) (L7Status, statecore.L7Status) {
	root := L7Status{
		Enabled: true, Healthy: true,
		InlineEnabled: inlineEnabled, InlineHealthy: inlineHealthy,
		InlineRequestsTotal: inlineRequests, InlineBlockedTotal: 2, InlineFindingsTotal: 3, ResponseFindingsTotal: 2,
		RequestsTotal: socketRequests + inlineRequests, BlockedTotal: 2, FindingsTotal: 3,
		TLSHandshakesTotal: tlsHandshakes,
	}
	state := statecore.L7Status{
		Enabled: true, Healthy: true,
		InlineEnabled: inlineEnabled, InlineHealthy: inlineHealthy,
		InlineRequestsTotal: inlineRequests, InlineBlockedTotal: 2, InlineFindingsTotal: 3, ResponseFindingsTotal: 2,
		RequestsTotal: socketRequests + inlineRequests, BlockedTotal: 2, FindingsTotal: 3,
		TLSHandshakesTotal: tlsHandshakes,
	}
	return root, state
}

func s3dCompatStalePair(inlineEnabled bool, inlineRequests uint64) (L7Status, statecore.L7Status) {
	root, state := s3dCompatPair(inlineEnabled, false, inlineRequests, 0, 0)
	root.Coverage, root.TrafficPathAttached, root.TrafficPathVerified = "TRAFFIC_ACTIVE", true, true
	root.InlineProducerAttached, root.ProducerAttached = true, true
	root.InlineAttachmentReason = "stale reason from a previous publisher"
	state.Coverage, state.TrafficPathAttached, state.TrafficPathVerified = "TRAFFIC_ACTIVE", true, true
	state.InlineProducerAttached, state.ProducerAttached = true, true
	state.InlineAttachmentReason = "stale reason from a previous publisher"
	return root, state
}

func TestStateS3DRootAliases(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		root      any
		moved     any
		pkgPath   string
		numFields int
	}{
		{"L7Status", L7Status{}, statecore.L7Status{}, s3dInternalPkgPath, 54},
		{"WebSurface", WebSurface{}, statecore.WebSurface{}, s3dInternalPkgPath, 8},
		{"WebServer", WebServer{}, statecore.WebServer{}, s3dInternalPkgPath, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootType := reflect.TypeOf(tc.root)
			movedType := reflect.TypeOf(tc.moved)
			if rootType != movedType {
				t.Fatalf("%s root type %v is not the internal/state type %v", tc.name, rootType, movedType)
			}
			if got := rootType.PkgPath(); got != tc.pkgPath {
				t.Fatalf("%s PkgPath = %q, want %q", tc.name, got, tc.pkgPath)
			}
			if got := rootType.NumField(); got != tc.numFields {
				t.Fatalf("%s NumField = %d, want %d", tc.name, got, tc.numFields)
			}
			if rootType.Kind() != reflect.Struct {
				t.Fatalf("%s kind = %v, want struct", tc.name, rootType.Kind())
			}
		})
	}

	// The rest of the L7 wire cluster stayed root-defined; only the S3d types moved.
	for _, value := range []any{
		L7Header{}, L7InspectionRequest{}, L7Finding{}, L7InspectionResponse{},
		L7TLSClientHelloRequest{}, L7TLSClientHelloResponse{},
	} {
		if got := reflect.TypeOf(value).PkgPath(); got == s3dInternalPkgPath || got == "" {
			t.Errorf("%T must stay root-defined, PkgPath = %q", value, got)
		}
	}

	statusType := reflect.TypeOf(L7Status{})
	if got, want := s3dCompatFieldType(t, statusType, "WebSurface"), reflect.TypeOf(WebSurface{}); got != want {
		t.Errorf("L7Status.WebSurface type = %v, want %v", got, want)
	}
	for _, name := range []string{
		"LastInspection", "SelfTestAt", "InlineUpstreamDownSince", "InlineLastRequestAt",
		"LastProducerSeen", "LastRequestAt", "TLSLastHandshake",
	} {
		if got, want := s3dCompatFieldType(t, statusType, name), reflect.TypeOf((*time.Time)(nil)); got != want {
			t.Errorf("L7Status.%s type = %v, want %v", name, got, want)
		}
	}
	if got := s3dCompatFieldType(t, statusType, "ActiveConnections").Kind(); got != reflect.Int32 {
		t.Errorf("L7Status.ActiveConnections kind = %v, want int32", got)
	}
	surfaceType := reflect.TypeOf(WebSurface{})
	if got, want := s3dCompatFieldType(t, surfaceType, "Servers"), reflect.TypeOf([]WebServer(nil)); got != want {
		t.Errorf("WebSurface.Servers type = %v, want %v", got, want)
	}
	for _, name := range []string{"WebPorts", "AllPorts"} {
		if got, want := s3dCompatFieldType(t, surfaceType, name), reflect.TypeOf([]int(nil)); got != want {
			t.Errorf("WebSurface.%s type = %v, want %v", name, got, want)
		}
	}
	serverType := reflect.TypeOf(WebServer{})
	if got := s3dCompatFieldType(t, serverType, "Name").Kind(); got != reflect.String {
		t.Errorf("WebServer.Name kind = %v, want string", got)
	}
	if got := s3dCompatFieldType(t, serverType, "Count").Kind(); got != reflect.Int {
		t.Errorf("WebServer.Count kind = %v, want int", got)
	}

	// Bidirectional assignment through both spellings: compile-time alias proof, runtime identity.
	root := s3dCompatFullRoot()
	state := statecore.L7Status(root)
	if back := L7Status(state); !reflect.DeepEqual(root, back) || reflect.TypeOf(back) != reflect.TypeOf(root) {
		t.Fatal("L7Status assignment through both spellings is not the same value/type")
	}
	surface := s3dCompatFullSurfaceRoot()
	if !reflect.DeepEqual(surface, WebSurface(state.WebSurface)) {
		t.Fatal("WebSurface assignment through both spellings is not the same value")
	}
	server := WebServer{Name: "nginx", Count: 2}
	if server != statecore.WebServer(server) {
		t.Fatal("WebServer assignment through both spellings is not the same value")
	}
}

func TestStateS3DMethodSets(t *testing.T) {
	t.Parallel()
	statusType := reflect.TypeOf(L7Status{})
	pointerType := reflect.PointerTo(statusType)

	if !statusType.Implements(reflect.TypeOf((*json.Marshaler)(nil)).Elem()) {
		t.Fatal("L7Status must implement json.Marshaler on the value receiver")
	}
	if !pointerType.Implements(reflect.TypeOf((*json.Marshaler)(nil)).Elem()) {
		t.Fatal("*L7Status must implement json.Marshaler")
	}
	marshal, ok := statusType.MethodByName("MarshalJSON")
	if !ok || marshal.Type.NumIn() != 1 || marshal.Type.In(0) != statusType || marshal.Type.NumOut() != 2 {
		t.Fatalf("L7Status value method set is missing/skewed MarshalJSON: %v", marshal.Type)
	}
	if _, ok := statusType.MethodByName("ApplyAttachmentSemantics"); ok {
		t.Fatal("ApplyAttachmentSemantics must keep the pointer receiver, found on the value method set")
	}
	apply, ok := pointerType.MethodByName("ApplyAttachmentSemantics")
	if !ok || apply.Type.NumIn() != 1 || apply.Type.In(0) != pointerType || apply.Type.NumOut() != 0 {
		t.Fatalf("*L7Status method set is missing/skewed ApplyAttachmentSemantics: %v", apply.Type)
	}
	if got, want := statusType.NumMethod(), 1; got != want {
		t.Errorf("L7Status exported method count = %d, want %d (MarshalJSON only)", got, want)
	}
	if got, want := pointerType.NumMethod(), 2; got != want {
		t.Errorf("*L7Status exported method count = %d, want %d (MarshalJSON, ApplyAttachmentSemantics)", got, want)
	}

	// The same method set is visible through the internal/state spelling.
	movedType := reflect.TypeOf(statecore.L7Status{})
	if movedType.NumMethod() != 1 || reflect.PointerTo(movedType).NumMethod() != 2 {
		t.Fatalf("internal/state L7Status method set changed: %d/%d", movedType.NumMethod(), reflect.PointerTo(movedType).NumMethod())
	}
	if _, ok := reflect.PointerTo(movedType).MethodByName("ApplyAttachmentSemantics"); !ok {
		t.Fatal("internal/state *L7Status is missing ApplyAttachmentSemantics")
	}
	if _, ok := movedType.MethodByName("MarshalJSON"); !ok {
		t.Fatal("internal/state L7Status is missing MarshalJSON")
	}

	// WebSurface and WebServer stay plain data: no custom methods on either.
	for name, typ := range map[string]reflect.Type{
		"WebSurface": reflect.TypeOf(WebSurface{}), "WebServer": reflect.TypeOf(WebServer{}),
	} {
		if typ.NumMethod() != 0 || reflect.PointerTo(typ).NumMethod() != 0 {
			t.Errorf("%s must stay method-free: %d/%d", name, typ.NumMethod(), reflect.PointerTo(typ).NumMethod())
		}
	}
}

func TestStateS3DJSONParity(t *testing.T) {
	t.Parallel()
	rootZero, stateZero := L7Status{}, statecore.L7Status{}
	rootInline, stateInline := s3dCompatPair(true, true, 16, 0, 0)
	rootAwaiting, stateAwaiting := s3dCompatPair(true, true, 0, 0, 0)
	rootUnhealthy, stateUnhealthy := s3dCompatStalePair(true, 4)
	rootDisabledStale, stateDisabledStale := s3dCompatStalePair(false, 5)
	rootSocket, stateSocket := s3dCompatPair(false, false, 0, 7, 0)
	rootTLS, stateTLS := s3dCompatPair(false, false, 0, 0, 1)
	rootMixed, stateMixed := s3dCompatPair(true, true, 16, 7, 0)
	rootUnhealthySocket, stateUnhealthySocket := s3dCompatPair(true, false, 4, 7, 1)
	rootUnhealthyTLS, stateUnhealthyTLS := s3dCompatPair(true, false, 4, 0, 1)
	cases := []struct {
		name  string
		root  L7Status
		state statecore.L7Status
	}{
		{"zero", rootZero, stateZero},
		{"full", s3dCompatFullRoot(), s3dCompatFullState()},
		{"inline_verified", rootInline, stateInline},
		{"inline_awaiting", rootAwaiting, stateAwaiting},
		{"inline_unhealthy_stale", rootUnhealthy, stateUnhealthy},
		{"inline_disabled_stale", rootDisabledStale, stateDisabledStale},
		{"socket_only", rootSocket, stateSocket},
		{"tls_only", rootTLS, stateTLS},
		{"mixed_verified", rootMixed, stateMixed},
		{"unhealthy_with_socket_and_tls", rootUnhealthySocket, stateUnhealthySocket},
		{"unhealthy_with_tls_only", rootUnhealthyTLS, stateUnhealthyTLS},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootRaw := s3dCompatJSON(t, "root "+tc.name, tc.root)
			stateRaw := s3dCompatJSON(t, "state "+tc.name, tc.state)
			if !bytes.Equal(rootRaw, stateRaw) {
				t.Fatalf("root-vs-state JSON drift for %s:\n root: %s\nstate: %s", tc.name, rootRaw, stateRaw)
			}
			var object map[string]any
			if err := json.Unmarshal(rootRaw, &object); err != nil || object["web_surface"] == nil {
				t.Fatalf("%s wire is not a JSON object with the nested web_surface: %v", tc.name, err)
			}
			// Cross-spelling round-trips: root bytes decode as the internal/state
			// alias and vice versa, and re-marshal to the same wire bytes.
			var viaState statecore.L7Status
			if err := json.Unmarshal(rootRaw, &viaState); err != nil {
				t.Fatalf("root bytes do not decode as state L7Status: %v", err)
			}
			if again := s3dCompatJSON(t, "state re-marshal "+tc.name, viaState); !bytes.Equal(again, rootRaw) {
				t.Errorf("state round-trip drift for %s:\n got: %s\nwant: %s", tc.name, again, rootRaw)
			}
			var viaRoot L7Status
			if err := json.Unmarshal(stateRaw, &viaRoot); err != nil {
				t.Fatalf("state bytes do not decode as root L7Status: %v", err)
			}
			if again := s3dCompatJSON(t, "root re-marshal "+tc.name, viaRoot); !bytes.Equal(again, stateRaw) {
				t.Errorf("root round-trip drift for %s:\n got: %s\nwant: %s", tc.name, again, stateRaw)
			}
		})
	}
}

func TestStateS3DWebSurfaceParity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		root  WebSurface
		state statecore.WebSurface
	}{
		{"zero", WebSurface{}, statecore.WebSurface{}},
		{"full", s3dCompatFullSurfaceRoot(), s3dCompatFullSurfaceState()},
		{
			"empty_lists",
			WebSurface{Servers: []WebServer{}, WebPorts: []int{}, AllPorts: []int{}, Scanned: true},
			statecore.WebSurface{Servers: []statecore.WebServer{}, WebPorts: []int{}, AllPorts: []int{}, Scanned: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rootRaw := s3dCompatJSON(t, "root WebSurface "+tc.name, tc.root)
			stateRaw := s3dCompatJSON(t, "state WebSurface "+tc.name, tc.state)
			if !bytes.Equal(rootRaw, stateRaw) {
				t.Fatalf("WebSurface JSON drift for %s:\n root: %s\nstate: %s", tc.name, rootRaw, stateRaw)
			}
			var viaState statecore.WebSurface
			if err := json.Unmarshal(rootRaw, &viaState); err != nil {
				t.Fatalf("root WebSurface bytes do not decode as state WebSurface: %v", err)
			}
			if again := s3dCompatJSON(t, "state WebSurface re-marshal", viaState); !bytes.Equal(again, rootRaw) {
				t.Errorf("WebSurface round-trip drift for %s: %s", tc.name, again)
			}
			if tc.name == "empty_lists" && !strings.Contains(string(rootRaw), `"servers":[]`) {
				t.Errorf("non-nil empty Servers must marshal as []: %s", rootRaw)
			}
			if tc.name == "zero" && !strings.Contains(string(rootRaw), `"servers":null`) {
				t.Errorf("nil Servers must marshal as null: %s", rootRaw)
			}
		})
	}
	servers := []WebServer{{Name: "nginx", Count: 2}, {Name: "php-fpm", Count: 4}}
	serversRaw := s3dCompatJSON(t, "root WebServer list", servers)
	stateServersRaw := s3dCompatJSON(t, "state WebServer list", []statecore.WebServer{{Name: "nginx", Count: 2}, {Name: "php-fpm", Count: 4}})
	if !bytes.Equal(serversRaw, stateServersRaw) {
		t.Fatalf("WebServer list JSON drift: %s vs %s", serversRaw, stateServersRaw)
	}
	if got := string(serversRaw); got != `[{"name":"nginx","count":2},{"name":"php-fpm","count":4}]` {
		t.Fatalf("WebServer wire drifted: %s", got)
	}
}

func TestStateS3DAttachmentHelpersAndWire(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		status   L7Status
		inline   bool
		producer bool
		attached bool
	}{
		{"inline_verified", L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 2}, true, true, true},
		{"inline_awaiting", L7Status{InlineEnabled: true, InlineHealthy: true}, false, false, true},
		{"inline_unhealthy", L7Status{InlineEnabled: true, InlineRequestsTotal: 2}, false, false, false},
		{"socket_producer", L7Status{RequestsTotal: 3}, false, true, true},
		{"tls_telemetry", L7Status{TLSHandshakesTotal: 1}, false, false, true},
		{"disabled", L7Status{}, false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			inline, producer, attached := statecore.L7AttachmentFlags(tc.status)
			if inline != tc.inline || producer != tc.producer || attached != tc.attached {
				t.Fatalf("state.L7AttachmentFlags = %v/%v/%v, want %v/%v/%v", inline, producer, attached, tc.inline, tc.producer, tc.attached)
			}
			// The root alias and the internal spelling see the same value.
			if ai, ap, aa := statecore.L7AttachmentFlags(L7Status(tc.status)); ai != inline || ap != producer || aa != attached {
				t.Fatalf("root alias disagrees with state helper: %v/%v/%v", ai, ap, aa)
			}
			if got := statecore.L7InlineTrafficVerified(tc.status); got != inline {
				t.Errorf("L7InlineTrafficVerified = %v, want %v", got, inline)
			}
			clone := tc.status
			clone.ApplyAttachmentSemantics()
			if clone.InlineProducerAttached != inline || clone.ProducerAttached != producer || clone.TrafficPathAttached != attached {
				t.Fatalf("root ApplyAttachmentSemantics = %v/%v/%v, want %v/%v/%v",
					clone.InlineProducerAttached, clone.ProducerAttached, clone.TrafficPathAttached, inline, producer, attached)
			}
			if clone.InlineAttachmentReason != statecore.L7InlineAttachmentReason(tc.status) {
				t.Fatalf("reason mismatch: %q vs %q", clone.InlineAttachmentReason, statecore.L7InlineAttachmentReason(tc.status))
			}
			if clone.InlineAttachmentReason == "" {
				t.Fatal("attachment reason is empty")
			}
			// The wire verdict published by the root spelling must agree with the
			// helper verdict, never a stale input flag.
			wire := s3dCompatJSON(t, tc.name, tc.status)
			var published L7Status
			if err := json.Unmarshal(wire, &published); err != nil {
				t.Fatalf("unmarshal wire: %v", err)
			}
			if published.InlineProducerAttached != inline || published.ProducerAttached != producer || published.TrafficPathAttached != attached {
				t.Fatalf("wire verdict = %v/%v/%v, want %v/%v/%v",
					published.InlineProducerAttached, published.ProducerAttached, published.TrafficPathAttached, inline, producer, attached)
			}
			if published.InlineAttachmentReason != clone.InlineAttachmentReason {
				t.Fatalf("wire reason %q, ApplyAttachmentSemantics reason %q", published.InlineAttachmentReason, clone.InlineAttachmentReason)
			}
		})
	}

	const verifiedPrefix = "inline listener has inspected request traffic"
	reasonCases := []struct {
		status L7Status
		want   string
	}{
		{L7Status{}, "inline edge is disabled by configuration"},
		{L7Status{InlineEnabled: true}, "inline listener is not healthy and has not been verified"},
		{L7Status{InlineEnabled: true, InlineHealthy: true}, "inline listener is attached and healthy, awaiting the first inspected request"},
		{L7Status{InlineEnabled: true, InlineHealthy: true, InlineRequestsTotal: 16}, verifiedPrefix + " (16 request(s) inspected)"},
	}
	for _, tc := range reasonCases {
		if got := statecore.L7InlineAttachmentReason(tc.status); got != tc.want {
			t.Errorf("attachment reason for %#v = %q, want %q", tc.status, got, tc.want)
		}
	}
	if statecore.L7InlineAttachmentDisabled != "inline edge is disabled by configuration" ||
		statecore.L7InlineAttachmentUnhealthy != "inline listener is not healthy and has not been verified" ||
		statecore.L7InlineAttachmentAwaiting != "inline listener is attached and healthy, awaiting the first inspected request" ||
		statecore.L7InlineAttachmentVerified != verifiedPrefix {
		t.Fatal("exported attachment reason constants drifted from the pre-move baseline")
	}
}
