// STATUS: DIAMANT VGT SUPREME
package main

// AP 6c gateway edge tests: session/RBAC + Argon2id step-up enforcement, fixed
// backend path mapping, streamed body pass-through, edge body cap and upload
// serialization. The control plane is a local httptest backend; no real keys and
// no external network are used.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type updateGatewayBackendCall struct {
	method string
	path   string
	header http.Header
	body   []byte
}

type updateGatewayFixture struct {
	g       *gateway
	backend *httptest.Server
	front   *httptest.Server
	client  *http.Client

	mu    sync.Mutex
	calls []updateGatewayBackendCall
}

func newUpdateGatewayFixture(t *testing.T) *updateGatewayFixture {
	t.Helper()
	fixture := &updateGatewayFixture{}
	fixture.backend = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		fixture.mu.Lock()
		fixture.calls = append(fixture.calls, updateGatewayBackendCall{method: r.Method, path: r.URL.Path, header: r.Header.Clone(), body: body})
		fixture.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"status":"staged","job_id":"test.vgtupdate"}`)
			return
		}
		_, _ = io.WriteString(w, `{"schema":"vgt.gedefense.updates.status.v1","jobs":[]}`)
	}))
	backendURL, err := url.Parse(fixture.backend.URL)
	if err != nil {
		t.Fatalf("backend URL: %v", err)
	}
	sessionKey := sha256.Sum256([]byte("gateway-update-test-session-key"))
	g := &gateway{
		backend:      backendURL,
		sessionKey:   sessionKey[:],
		backendToken: rbacGatewayBackendToken,
		claimKey:     rbacGatewayClaimKey,
		limiter:      newLimiter(),
	}
	g.proxy = g.newProxy()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /gateway/updates/upload", g.updateUpload)
	mux.HandleFunc("GET /gateway/updates/status", g.updateStatus)
	mux.HandleFunc("POST /gateway/updates/reject", g.updateReject)
	fixture.front = httptest.NewTLSServer(mux)
	frontURL := mustURL(t, fixture.front.URL)
	g.publicHost = frontURL.Host
	g.publicOrigin = fixture.front.URL
	fixture.g = g
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	fixture.client = fixture.front.Client()
	fixture.client.Jar = jar
	fixture.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	gatewayUpdateLimiter = newLimiter()
	t.Cleanup(func() {
		fixture.front.Close()
		fixture.backend.Close()
	})
	return fixture
}

func (f *updateGatewayFixture) grantSession(t *testing.T) *gatewaySession {
	t.Helper()
	f.g.ensureSessions()
	session, err := f.g.sessions.create(time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("create session: %v", err)
	}
	cookie := f.g.sessionCookie(session)
	frontURL := mustURL(t, f.front.URL)
	f.client.Jar.SetCookies(frontURL, []*http.Cookie{{Name: cookie.Name, Value: cookie.Value, Path: "/", Secure: true}})
	return session
}

func (f *updateGatewayFixture) stepUpProof(t *testing.T, session *gatewaySession) string {
	t.Helper()
	f.g.ensureStepUp()
	proof, _, err := f.g.stepUp.issue(session.id)
	if err != nil {
		t.Fatalf("issue step-up proof: %v", err)
	}
	return proof
}

func (f *updateGatewayFixture) do(t *testing.T, method, path string, body []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	request, err := http.NewRequest(method, f.front.URL+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	request.Header.Set("Origin", f.front.URL)
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/gzip")
	}
	response, err := f.client.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer response.Body.Close()
	payload, _ := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	return response.StatusCode, payload
}

func (f *updateGatewayFixture) backendCalls() []updateGatewayBackendCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	result := make([]updateGatewayBackendCall, len(f.calls))
	copy(result, f.calls)
	return result
}

func TestUpdateGatewayRequiresSession(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	status, body := fixture.do(t, http.MethodPost, "/gateway/updates/upload", []byte("bundle"), nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("no session: status=%d body=%q", status, body)
	}
	if calls := fixture.backendCalls(); len(calls) != 0 {
		t.Fatalf("unauthenticated request reached the backend: %+v", calls)
	}
}

func TestUpdateGatewayRequiresStepUpProof(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	fixture.grantSession(t)
	status, body := fixture.do(t, http.MethodPost, "/gateway/updates/upload", []byte("bundle"), nil)
	if status != http.StatusForbidden {
		t.Fatalf("missing proof: status=%d body=%q", status, body)
	}
	if calls := fixture.backendCalls(); len(calls) != 0 {
		t.Fatalf("request without step-up reached the backend: %+v", calls)
	}
	// A syntactically plausible but unknown proof is refused as well.
	status, body = fixture.do(t, http.MethodPost, "/gateway/updates/upload", []byte("bundle"), map[string]string{
		gatewayStepUpProofHeader: "not-a-real-proof",
	})
	if status != http.StatusForbidden {
		t.Fatalf("invalid proof: status=%d body=%q", status, body)
	}
	if calls := fixture.backendCalls(); len(calls) != 0 {
		t.Fatalf("request with invalid step-up reached the backend: %+v", calls)
	}
}

func TestUpdateGatewayUploadForwardsCriticalClaim(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	session := fixture.grantSession(t)
	proof := fixture.stepUpProof(t, session)
	payload := bytes.Repeat([]byte("bundle-bytes"), 64)
	status, body := fixture.do(t, http.MethodPost, "/gateway/updates/upload", payload, map[string]string{
		gatewayStepUpProofHeader: proof,
	})
	if status != http.StatusCreated {
		t.Fatalf("upload: status=%d body=%q", status, body)
	}
	var response map[string]any
	if err := json.Unmarshal(body, &response); err != nil || response["status"] != "staged" {
		t.Fatalf("forwarded response: %v %q", err, body)
	}
	calls := fixture.backendCalls()
	if len(calls) != 1 {
		t.Fatalf("backend calls: %+v", calls)
	}
	call := calls[0]
	if call.method != http.MethodPost || call.path != gatewayUpdateUploadBackendPath {
		t.Fatalf("backend target: %s %s", call.method, call.path)
	}
	if got := call.header.Get("Authorization"); got != "Bearer "+rbacGatewayBackendToken {
		t.Fatalf("backend credential not injected: %q", got)
	}
	if got := call.header.Get(gatewayRoleHeader); got != gatewayCriticalRole {
		t.Fatalf("role claim: %q", got)
	}
	if got := call.header.Get(gatewayStepUpHeader); !strings.HasPrefix(got, gatewayStepUpMethodPassword+":") {
		t.Fatalf("step-up claim: %q", got)
	}
	if call.header.Get(gatewayClaimMACHeader) == "" || call.header.Get(gatewayClaimTsHeader) == "" {
		t.Fatalf("claim MAC/timestamp missing: %+v", call.header)
	}
	// The one-time proof and browser credential never reach the backend.
	for _, header := range []string{gatewayStepUpProofHeader, "Cookie", "Origin", "X-Forwarded-For"} {
		if value := call.header.Get(header); value != "" {
			t.Fatalf("backend received forbidden header %q=%q", header, value)
		}
	}
	if !bytes.Equal(call.body, payload) {
		t.Fatalf("body was not streamed unchanged: got %d bytes want %d", len(call.body), len(payload))
	}
}

func TestUpdateGatewayStatusAndReject(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	session := fixture.grantSession(t)

	status, body := fixture.do(t, http.MethodGet, "/gateway/updates/status", nil, nil)
	if status != http.StatusOK {
		t.Fatalf("status: status=%d body=%q", status, body)
	}
	if calls := fixture.backendCalls(); len(calls) != 1 || calls[0].path != gatewayUpdateStatusBackendPath || calls[0].method != http.MethodGet {
		t.Fatalf("status backend call: %+v", calls)
	}

	// Reject is a critical mutation and needs the proof.
	status, body = fixture.do(t, http.MethodPost, "/gateway/updates/reject", []byte(`{"job_id":"test.vgtupdate"}`), nil)
	if status != http.StatusForbidden {
		t.Fatalf("reject without proof: status=%d body=%q", status, body)
	}
	proof := fixture.stepUpProof(t, session)
	status, body = fixture.do(t, http.MethodPost, "/gateway/updates/reject", []byte(`{"job_id":"test.vgtupdate"}`), map[string]string{
		gatewayStepUpProofHeader: proof,
	})
	if status != http.StatusCreated {
		t.Fatalf("reject with proof: status=%d body=%q", status, body)
	}
	calls := fixture.backendCalls()
	if len(calls) != 2 || calls[1].path != gatewayUpdateRejectBackendPath {
		t.Fatalf("reject backend call: %+v", calls)
	}
}

func TestUpdateGatewayBodyCapAndSerialization(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	session := fixture.grantSession(t)
	proof := fixture.stepUpProof(t, session)
	previousLimit := gatewayUpdateMaxBodyBytes
	gatewayUpdateMaxBodyBytes = 1024
	t.Cleanup(func() { gatewayUpdateMaxBodyBytes = previousLimit })

	oversize := bytes.Repeat([]byte("x"), 4096)
	status, body := fixture.do(t, http.MethodPost, "/gateway/updates/upload", oversize, map[string]string{
		gatewayStepUpProofHeader: proof,
	})
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("edge body cap: status=%d body=%q", status, body)
	}
	if calls := fixture.backendCalls(); len(calls) != 0 {
		t.Fatalf("oversize request reached the backend: %+v", calls)
	}

	// A second concurrent upload is refused instead of buffered.
	gatewayUpdateSlots <- struct{}{}
	defer func() { <-gatewayUpdateSlots }()
	freshProof := fixture.stepUpProof(t, session)
	status, body = fixture.do(t, http.MethodPost, "/gateway/updates/upload", []byte("tiny"), map[string]string{
		gatewayStepUpProofHeader: freshProof,
	})
	if status != http.StatusTooManyRequests {
		t.Fatalf("busy upload slot: status=%d body=%q", status, body)
	}
}

func TestUpdateGatewayOriginRejected(t *testing.T) {
	fixture := newUpdateGatewayFixture(t)
	session := fixture.grantSession(t)
	proof := fixture.stepUpProof(t, session)
	request, err := http.NewRequest(http.MethodPost, fixture.front.URL+"/gateway/updates/upload", bytes.NewReader([]byte("bundle")))
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	request.Header.Set("Origin", "https://evil.example")
	request.Header.Set(gatewayStepUpProofHeader, proof)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	response, err := fixture.client.Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin upload: status=%d", response.StatusCode)
	}
	if calls := fixture.backendCalls(); len(calls) != 0 {
		t.Fatalf("cross-origin request reached the backend: %+v", calls)
	}
}
