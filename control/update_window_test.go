// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4 update-window coordination tests. They use the existing signed-release
// test signer and XDR test engine; no production release key and no network are
// involved.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// updateWindowTestFixture builds a signed release staging tree (with VERSION),
// a pinned XDR engine and an APIServer bound to it.
type updateWindowTestFixture struct {
	api          *APIServer
	engine       *XDREngine
	state        *State
	artifactDir  string
	manifestPath string
	publicPath   string
	version      string
}

func newUpdateWindowTestFixture(t *testing.T) *updateWindowTestFixture {
	t.Helper()
	root := t.TempDir()
	artifactDir := filepath.Join(root, "staged")
	if err := os.MkdirAll(artifactDir, 0o700); err != nil {
		t.Fatalf("mkdir staged: %v", err)
	}
	artifacts := map[string]string{
		"gedefense-control":     "signed-control-v2",
		"gedefense-access":      "signed-access-v2",
		"gedefense-core":        "signed-core-v2",
		"gedefense-cell-helper": "signed-cell-helper-v2",
		"gedefense-ebpf":        "signed-ebpf-v2",
		"sbom.spdx.json":        `{"spdx":"v2"}`,
		"build-provenance.json": `{"builder":"test"}`,
		// The release signer stamps document.Envelope.Version from the compiled
		// release identity; the staged VERSION must carry the same value so a
		// window can never open on two conflicting release identities.
		"VERSION": version + "\n",
	}
	for name, content := range artifacts {
		if err := os.WriteFile(filepath.Join(artifactDir, name), []byte(content), 0o600); err != nil {
			t.Fatalf("write artifact %s: %v", name, err)
		}
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	privatePath := filepath.Join(root, "release.key")
	publicPath := filepath.Join(root, "release.pub")
	if err := os.WriteFile(privatePath, privateKey, 0o600); err != nil {
		t.Fatalf("write private key: %v", err)
	}
	if err := os.WriteFile(publicPath, publicKey, 0o644); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	t.Setenv("SOURCE_DATE_EPOCH", "1784246400")
	manifestPath := filepath.Join(artifactDir, "release-manifest.signed.json")
	if err := SignReleaseDirectory(artifactDir, privatePath, publicPath, manifestPath); err != nil {
		t.Fatalf("sign release directory: %v", err)
	}
	engine, state := newUpdateWindowEnginePinned(t, publicPath)
	apiServer := &APIServer{xdr: engine, state: state}
	previousRoots := updateWindowAllowedRootsOverride
	updateWindowAllowedRootsOverride = []string{artifactDir}
	t.Cleanup(func() { updateWindowAllowedRootsOverride = previousRoots })
	return &updateWindowTestFixture{
		api:          apiServer,
		engine:       engine,
		state:        state,
		artifactDir:  artifactDir,
		manifestPath: manifestPath,
		publicPath:   publicPath,
		version:      version,
	}
}

func (f *updateWindowTestFixture) windowBody(extra map[string]any) map[string]any {
	body := map[string]any{
		"manifest_path": f.manifestPath,
		"artifact_dir":  f.artifactDir,
		"version":       f.version,
		"reason":        "A/B offline release update rehearsal",
		"ttl_seconds":   600,
	}
	for key, value := range extra {
		body[key] = value
	}
	return body
}

// call invokes one handler as the direct loopback operator.
func (f *updateWindowTestFixture) call(t *testing.T, handler http.HandlerFunc, body any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9844/api/v1/updates/window/open", bytes.NewReader(raw))
	request.RemoteAddr = "127.0.0.1:54321"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-VGT-Request-ID", "req-update-window-test")
	request = withRole(request, RoleOperator)
	recorder := httptest.NewRecorder()
	handler(recorder, request)
	var payload map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &payload)
	return recorder.Code, payload
}

func (f *updateWindowTestFixture) open(t *testing.T) map[string]any {
	t.Helper()
	status, payload := f.call(t, f.api.updatesWindowOpen, f.windowBody(nil))
	if status != http.StatusOK {
		t.Fatalf("open window: status=%d body=%+v", status, payload)
	}
	return payload
}

func TestUpdateWindowOpenHappyPath(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	payload := fixture.open(t)
	commitToken, _ := payload["commit_token"].(string)
	if len(commitToken) != 2*updateWindowCommitTokenBytes {
		t.Fatalf("commit token shape: %q", commitToken)
	}
	if payload["version"] != fixture.version || payload["active"] != true {
		t.Fatalf("open response: %+v", payload)
	}
	info := fixture.engine.UpdateWindowInfo()
	if !info.Active || info.Version != fixture.version || info.ManifestSHA256 == "" || info.OpenedBy == "" {
		t.Fatalf("window info: %+v", info)
	}
	if expired, _ := time.Parse(time.RFC3339, payload["expires_at"].(string)); !expired.After(time.Now()) {
		t.Fatalf("window expiry not in the future: %v", expired)
	}
	// A second open while one is active is refused and never replaces the window.
	status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
	if status != http.StatusConflict {
		t.Fatalf("second open: status=%d body=%+v", status, body)
	}
	if fixture.engine.UpdateWindowInfo().Version != fixture.version {
		t.Fatal("second open replaced the active window")
	}
}

func TestUpdateWindowOpenRefusalPaths(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)

	// Manifest path outside the allowed update roots.
	outsideManifest := filepath.Join(t.TempDir(), "release-manifest.signed.json")
	if err := os.WriteFile(outsideManifest, []byte("{}"), 0o600); err != nil {
		t.Fatalf("write outside manifest: %v", err)
	}
	status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(map[string]any{"manifest_path": outsideManifest}))
	if status != http.StatusBadRequest {
		t.Fatalf("outside manifest: status=%d body=%+v", status, body)
	}
	// Traversal/relative path.
	status, body = fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(map[string]any{"manifest_path": "../escape/release-manifest.signed.json"}))
	if status != http.StatusBadRequest {
		t.Fatalf("relative manifest: status=%d body=%+v", status, body)
	}
	// TTL bounds.
	for _, ttl := range []int64{10, updateWindowMaxTTLSeconds + 1, -5} {
		status, body = fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(map[string]any{"ttl_seconds": ttl}))
		if status != http.StatusBadRequest {
			t.Fatalf("ttl %d: status=%d body=%+v", ttl, status, body)
		}
	}
	// Version mismatch against the staged VERSION file.
	status, body = fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(map[string]any{"version": "9.9.9"}))
	if status != http.StatusBadRequest {
		t.Fatalf("version mismatch: status=%d body=%+v", status, body)
	}
	if fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("refused opens left a window active")
	}
}

func TestUpdateWindowOpenRefusesInvalidManifest(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	raw, err := os.ReadFile(fixture.manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	raw[len(raw)-12] ^= 0xff
	if err := os.WriteFile(fixture.manifestPath, raw, 0o600); err != nil {
		t.Fatalf("tamper manifest: %v", err)
	}
	status, body := fixture.call(t, fixture.api.updatesWindowOpen, fixture.windowBody(nil))
	if status != http.StatusBadRequest {
		t.Fatalf("tampered manifest: status=%d body=%+v", status, body)
	}
	if fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("tampered manifest opened a window")
	}
}

func TestUpdateWindowWorkerAuth(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	raw, _ := json.Marshal(fixture.windowBody(nil))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/updates/window/open", bytes.NewReader(raw))
	request.RemoteAddr = "127.0.0.1:54321"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-VGT-Request-ID", "req-auth-test")
	recorder := httptest.NewRecorder()
	fixture.api.updatesWindowOpen(recorder, request) // no role in context
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("observer/no role: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	request = withRole(request, RoleOperator)
	request.Header.Set(gatewayProxiedHeader, gatewayProxiedValue)
	recorder = httptest.NewRecorder()
	fixture.api.updatesWindowOpen(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("gateway-proxied: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestUpdateWindowCloseSemantics(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	fixture.open(t)
	status, body := fixture.call(t, fixture.api.updatesWindowClose, map[string]any{"reason": "rollback abort of the release", "abort": true})
	if status != http.StatusOK || body["active"] != false || body["already_closed"] != false {
		t.Fatalf("close: status=%d body=%+v", status, body)
	}
	if fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("window still active after close")
	}
	status, body = fixture.call(t, fixture.api.updatesWindowClose, map[string]any{"reason": "second close is idempotent"})
	if status != http.StatusOK || body["already_closed"] != true {
		t.Fatalf("second close: status=%d body=%+v", status, body)
	}
}

func TestUpdateWindowConcurrentOpen(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	body := fixture.windowBody(nil)
	codes := make([]int, 4)
	var wait sync.WaitGroup
	for index := range codes {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			status, _ := fixture.call(t, fixture.api.updatesWindowOpen, body)
			codes[index] = status
		}(index)
	}
	wait.Wait()
	okCount, conflictCount := 0, 0
	for _, code := range codes {
		switch code {
		case http.StatusOK:
			okCount++
		case http.StatusConflict:
			conflictCount++
		default:
			t.Fatalf("unexpected concurrent open status: %v", codes)
		}
	}
	if okCount != 1 || conflictCount != len(codes)-1 {
		t.Fatalf("concurrent open codes=%v", codes)
	}
	if !fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("no window active after concurrent opens")
	}
}

func TestUpdateWindowXDRSelfGuardCoordination(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	installRoot := t.TempDir()
	installed := filepath.Join(installRoot, "bin", "gedefense-control")
	if err := os.MkdirAll(filepath.Dir(installed), 0o755); err != nil {
		t.Fatalf("mkdir installed: %v", err)
	}
	if err := os.WriteFile(installed, []byte("old-control"), 0o755); err != nil {
		t.Fatalf("write installed: %v", err)
	}
	t.Setenv("VGT_RELEASE_ROOT", installRoot)

	rawManifest, err := os.ReadFile(fixture.manifestPath)
	if err != nil {
		t.Fatalf("read signed manifest: %v", err)
	}
	var document SignedReleaseManifest
	if err := json.Unmarshal(rawManifest, &document); err != nil {
		t.Fatalf("decode signed manifest: %v", err)
	}
	releaseDigest := document.Envelope.Artifacts["gedefense-control"].SHA256
	if releaseDigest == "" {
		t.Fatal("signed manifest does not name gedefense-control")
	}

	fixture.open(t)
	identity := resolveBaselinePath(installed)
	if !fixture.engine.updateWindowCovers(identity, strings.ToLower(releaseDigest), false) {
		t.Fatal("the verified release digest must be covered while the window is open")
	}
	if fixture.engine.updateWindowCovers(identity, strings.Repeat("0", 64), false) {
		t.Fatal("arbitrary bytes must not be covered by the signed window")
	}
	if !fixture.engine.SignedUpdateWindowActive() {
		t.Fatal("window must be active during the update")
	}
	if _, body := fixture.call(t, fixture.api.updatesWindowClose, map[string]any{"reason": "close self-guard test window"}); body["active"] != false {
		t.Fatalf("close failed: %+v", body)
	}
	if fixture.engine.SignedUpdateWindowActive() {
		t.Fatal("window must be closed before the self-guard sharpens again")
	}
	if fixture.engine.updateWindowCovers(identity, strings.ToLower(releaseDigest), false) {
		t.Fatal("the closed window must no longer cover own-component changes")
	}
}
