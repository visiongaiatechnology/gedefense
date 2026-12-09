// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4 worker window-coordination tests: pure client contract plus full apply
// pipelines against an injected fake control plane (open -> commit -> finalize,
// health rollback -> abort close, finalize failure -> exit code 8).

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeWindowCoordinator is the injectable control-plane double.
type fakeWindowCoordinator struct {
	mu              sync.Mutex
	openCalls       int
	finalizeCalls   int
	closeCalls      int
	lastOpen        windowOpenRequest
	lastFinalize    windowFinalizeRequest
	lastCloseReason string
	lastCloseAbort  bool
	status          windowStatusSummary
	openErr         error
	finalizeErr     error
	closeErr        error
	statusErr       error
}

func (fake *fakeWindowCoordinator) Open(_ context.Context, request windowOpenRequest) (windowOpenResponse, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.openCalls++
	fake.lastOpen = request
	if fake.openErr != nil {
		return windowOpenResponse{}, fake.openErr
	}
	return windowOpenResponse{
		Active:         true,
		Version:        request.Version,
		ManifestSHA256: strings.Repeat("a", 64),
		ExpiresAt:      time.Now().Add(15 * time.Minute).UTC().Format(time.RFC3339),
		CommitToken:    strings.Repeat("b", 32),
		TTLSeconds:     request.TTLSeconds,
		OpenedBy:       request.OpenedBy,
	}, nil
}

func (fake *fakeWindowCoordinator) Finalize(_ context.Context, request windowFinalizeRequest) (windowFinalizeResponse, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.finalizeCalls++
	fake.lastFinalize = request
	if fake.finalizeErr != nil {
		return windowFinalizeResponse{}, fake.finalizeErr
	}
	return windowFinalizeResponse{Status: "finalized", Version: request.Version, ManifestSHA256: request.ManifestSHA256}, nil
}

func (fake *fakeWindowCoordinator) Close(_ context.Context, reason string, abort bool) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.closeCalls++
	fake.lastCloseReason = reason
	fake.lastCloseAbort = abort
	return fake.closeErr
}

func (fake *fakeWindowCoordinator) Status(context.Context) (windowStatusSummary, error) {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return fake.status, fake.statusErr
}

// enableWindowCoordination wires the fake into the existing worker test env.
func (env *workerTestEnv) enableWindowCoordination(t *testing.T, fake *fakeWindowCoordinator) {
	t.Helper()
	env.deps.newWindowClient = func(string, string) (windowCoordinator, error) { return fake, nil }
}

func TestWorkerApplyOpensAndFinalizesWindow(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	fake := &fakeWindowCoordinator{}
	env.enableWindowCoordination(t, fake)
	bundle := env.buildBundle(t, "6.4.0", "bundle-window.tar.gz")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), bundle)...), env.deps); code != exitOK {
		t.Fatalf("apply: exit=%d stderr=%s", code, env.stderr.String())
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.openCalls != 1 || fake.finalizeCalls != 1 || fake.closeCalls != 0 {
		t.Fatalf("window calls open=%d finalize=%d close=%d", fake.openCalls, fake.finalizeCalls, fake.closeCalls)
	}
	if !strings.HasSuffix(fake.lastOpen.ManifestPath, "release-manifest.signed.json") {
		t.Fatalf("opened with manifest path %q", fake.lastOpen.ManifestPath)
	}
	if fake.lastOpen.Version != "6.4.0" || fake.lastOpen.TTLSeconds <= 0 {
		t.Fatalf("open request: %+v", fake.lastOpen)
	}
	if fake.lastFinalize.Version != "6.4.0" || fake.lastFinalize.CommitToken == "" || len(fake.lastFinalize.ManifestSHA256) != 64 {
		t.Fatalf("finalize request: %+v", fake.lastFinalize)
	}
	if !strings.Contains(env.stdout.String(), "window.open") || !strings.Contains(env.stdout.String(), "window.finalize") {
		t.Fatalf("audit lines missing: %s", env.stdout.String())
	}
}

func TestWorkerHealthRollbackClosesWindowAbort(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	fake := &fakeWindowCoordinator{}
	env.enableWindowCoordination(t, fake)
	first := env.buildBundle(t, "6.4.0", "bundle-first.tar.gz")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), first)...), env.deps); code != exitOK {
		t.Fatalf("first apply: exit=%d stderr=%s", code, env.stderr.String())
	}
	env.poller = degradedTestPoller
	second := env.buildBundle(t, "6.4.1", "bundle-second.tar.gz")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), second)...), env.deps); code != exitHealthRollback {
		t.Fatalf("degraded apply: exit=%d, want %d (stderr=%s)", code, exitHealthRollback, env.stderr.String())
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.finalizeCalls != 1 || fake.closeCalls != 1 || !fake.lastCloseAbort {
		t.Fatalf("rollback window calls open=%d finalize=%d close=%d abort=%t", fake.openCalls, fake.finalizeCalls, fake.closeCalls, fake.lastCloseAbort)
	}
	if !strings.Contains(fake.lastCloseReason, "health gate") {
		t.Fatalf("close reason: %q", fake.lastCloseReason)
	}
	if current := env.currentVersion(t); current != "6.4.0" {
		t.Fatalf("rollback target current=%q", current)
	}
}

func TestWorkerFinalizeFailureExitCodeWindow(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	fake := &fakeWindowCoordinator{finalizeErr: errors.New("control finalize unavailable")}
	env.enableWindowCoordination(t, fake)
	bundle := env.buildBundle(t, "6.4.0", "bundle-finalize.tar.gz")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), bundle)...), env.deps); code != exitWindow {
		t.Fatalf("finalize failure: exit=%d, want %d (stderr=%s)", code, exitWindow, env.stderr.String())
	}
	// The release is healthy and stays active; only the FIM/Titan finalize is open.
	if current := env.currentVersion(t); current != "6.4.0" {
		t.Fatalf("healthy release was rolled back on finalize failure: %q", current)
	}
	if !strings.Contains(env.stdout.String(), "window.finalize.failed") {
		t.Fatalf("missing finalize audit: %s", env.stdout.String())
	}
}

func TestWorkerOpenFailureDoesNotCommit(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	fake := &fakeWindowCoordinator{openErr: errors.New("control window refused")}
	env.enableWindowCoordination(t, fake)
	bundle := env.buildBundle(t, "6.4.0", "bundle-open-error.tar.gz")
	if code := run(append([]string{"--apply"}, append(env.commonArgs(), bundle)...), env.deps); code != exitWindow {
		t.Fatalf("open failure: exit=%d, want %d (stderr=%s)", code, exitWindow, env.stderr.String())
	}
	if current := env.currentVersion(t); current != "" {
		t.Fatalf("window-open failure activated a release: %q", current)
	}
}

func TestWorkerStatusProjectsWindow(t *testing.T) {
	t.Parallel()
	env := newWorkerTestEnv(t)
	fake := &fakeWindowCoordinator{status: windowStatusSummary{Active: true, Version: "6.4.0", ManifestSHA256: strings.Repeat("c", 64)}}
	env.enableWindowCoordination(t, fake)
	args := append([]string{"--status"}, env.commonArgs()...)
	if code := run(args, env.deps); code != exitOK {
		t.Fatalf("status: exit=%d stderr=%s", code, env.stderr.String())
	}
	if !strings.Contains(env.stdout.String(), `"window"`) || !strings.Contains(env.stdout.String(), "6.4.0") {
		t.Fatalf("status output missing window projection: %s", env.stdout.String())
	}
}

func TestLoopbackWindowClientContract(t *testing.T) {
	t.Parallel()
	requests := make(chan *http.Request, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests <- r.Clone(context.Background())
		switch r.URL.Path {
		case "/api/v1/updates/window/open":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"active":true,"version":"6.4.0","manifest_sha256":"` + strings.Repeat("a", 64) + `","commit_token":"` + strings.Repeat("b", 32) + `"}`))
		case "/api/v1/updates/window/close":
			_, _ = w.Write([]byte(`{"active":false}`))
		case "/api/v1/updates/finalize":
			_, _ = w.Write([]byte(`{"status":"finalized"}`))
		case "/api/v1/updates/status":
			_, _ = w.Write([]byte(`{"update_window":{"active":true,"version":"6.4.0"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	client, err := newLoopbackWindowClient(server.URL, testToken)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	ctx := context.Background()
	open, err := client.Open(ctx, windowOpenRequest{ManifestPath: "/tmp/x", ArtifactDir: "/tmp", Version: "6.4.0", Reason: "reason long enough", TTLSeconds: 600})
	if err != nil || !open.Active || open.CommitToken == "" {
		t.Fatalf("open: %+v err=%v", open, err)
	}
	if _, err := client.Finalize(ctx, windowFinalizeRequest{Version: "6.4.0", ManifestSHA256: strings.Repeat("a", 64), CommitToken: open.CommitToken, Reason: "green health gate"}); err != nil {
		t.Fatalf("finalize: %v", err)
	}
	if err := client.Close(ctx, "rollback abort", true); err != nil {
		t.Fatalf("close: %v", err)
	}
	summary, err := client.Status(ctx)
	if err != nil || !summary.Active || summary.Version != "6.4.0" {
		t.Fatalf("status: %+v err=%v", summary, err)
	}
	request := <-requests
	if request.Header.Get("Authorization") != "Bearer "+testToken || request.Header.Get("X-VGT-Request-ID") == "" {
		t.Fatalf("request headers: %+v", request.Header)
	}
}

func TestLoopbackWindowClientRejectsFailures(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "http://127.0.0.1:65535/", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"error":"refused"}`))
	}))
	defer server.Close()
	client, err := newLoopbackWindowClient(server.URL, testToken)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	if _, err := client.Open(context.Background(), windowOpenRequest{}); err == nil {
		t.Fatal("non-2xx control answer was accepted")
	}
	// Redirects are refused by the client, not followed.
	if _, err := client.Finalize(context.Background(), windowFinalizeRequest{}); err == nil {
		t.Fatal("non-2xx finalize was accepted")
	}
}

func TestValidateLoopbackControlURL(t *testing.T) {
	t.Parallel()
	valid := []string{"http://127.0.0.1:9844", "http://[::1]:9844", "http://127.0.0.1:9844/"}
	for _, raw := range valid {
		if _, err := validateLoopbackControlURL(raw); err != nil {
			t.Fatalf("valid URL %q: %v", raw, err)
		}
	}
	invalid := []string{
		"https://127.0.0.1:9844",
		"http://localhost:9844",
		"http://10.0.0.1:9844",
		"http://127.0.0.1",
		"http://127.0.0.1:9844/api/v1/status",
		"http://user:pass@127.0.0.1:9844",
		"http://127.0.0.1:9844?x=1",
	}
	for _, raw := range invalid {
		if _, err := validateLoopbackControlURL(raw); err == nil {
			t.Fatalf("invalid URL %q accepted", raw)
		}
	}
}
