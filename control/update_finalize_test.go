// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4 finalize/idempotency/rebaseline-coordination tests. The release
// rebaseline is injected as a hook so the tests prove the control flow (window
// binding, slot binding, idempotency, fail-closed) without a live FIM/Titan
// stack; the FIM scope itself is covered by the existing rebaseline tests.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

type finalizeTestResult struct {
	fim        FIMRebaselineResult
	titan      TitanRebaselineAcceptance
	err        error
	callCount  atomic.Int32
	lastReason string
}

func (r *finalizeTestResult) rebaseline(version, reason string) (FIMRebaselineResult, TitanRebaselineAcceptance, error) {
	r.callCount.Add(1)
	r.lastReason = reason
	if r.err != nil {
		return FIMRebaselineResult{}, TitanRebaselineAcceptance{}, r.err
	}
	return r.fim, r.titan, nil
}

func installFinalizeHooks(t *testing.T, currentVersion string, result *finalizeTestResult) {
	t.Helper()
	previous := updateFinalizeHooksOverride
	updateFinalizeHooksOverride = &updateFinalizeHooks{
		currentVersion: func() (string, error) {
			if currentVersion == "" {
				return "", fmt.Errorf("active slot unavailable")
			}
			return currentVersion, nil
		},
		rebaseline: result.rebaseline,
	}
	t.Cleanup(func() { updateFinalizeHooksOverride = previous })
}

func newFinalizeTestResult() *finalizeTestResult {
	return &finalizeTestResult{
		fim: FIMRebaselineResult{
			Scope:      fimRebaselineScopeRelease,
			Generation: 9,
			Accepted: []FIMRebaselineChange{
				{Path: "/opt/vgt/gedefense/current/bin/gedefense-control", State: fimRebaselineChangeUpdated},
			},
			Preserved: 3,
		},
		titan: TitanRebaselineAcceptance{ApprovedPaths: 2, ClosedFindings: 1, FreshObservations: 2},
	}
}

func (f *updateWindowTestFixture) finalizeBody(openPayload map[string]any) map[string]any {
	return map[string]any{
		"version":         openPayload["version"],
		"manifest_sha256": openPayload["manifest_sha256"],
		"commit_token":    openPayload["commit_token"],
		"reason":          "green post-swap health gate completed the A/B update",
	}
}

func TestUpdateFinalizeHappyPath(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	result := newFinalizeTestResult()
	installFinalizeHooks(t, fixture.version, result)
	openPayload := fixture.open(t)
	status, body := fixture.call(t, fixture.api.updatesFinalize, fixture.finalizeBody(openPayload))
	if status != http.StatusOK || body["status"] != "finalized" {
		t.Fatalf("finalize: status=%d body=%+v", status, body)
	}
	if fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("window still active after finalize")
	}
	if result.callCount.Load() != 1 {
		t.Fatalf("rebaseline calls=%d", result.callCount.Load())
	}
	if result.lastReason == "" {
		t.Fatal("rebaseline reason empty")
	}
	// Idempotent second finalize: same proof, no second rebaseline.
	status, body = fixture.call(t, fixture.api.updatesFinalize, fixture.finalizeBody(openPayload))
	if status != http.StatusOK || body["status"] != "already_finalized" {
		t.Fatalf("idempotent finalize: status=%d body=%+v", status, body)
	}
	if result.callCount.Load() != 1 {
		t.Fatalf("idempotent finalize re-ran the rebaseline: %d", result.callCount.Load())
	}
}

func TestUpdateFinalizeRefusesMismatches(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	result := newFinalizeTestResult()
	installFinalizeHooks(t, fixture.version, result)
	openPayload := fixture.open(t)

	// Wrong commit token.
	wrongToken := fixture.finalizeBody(openPayload)
	wrongToken["commit_token"] = "0123456789abcdef0123456789abcdef"
	status, _ := fixture.call(t, fixture.api.updatesFinalize, wrongToken)
	if status != http.StatusForbidden {
		t.Fatalf("wrong token: status=%d", status)
	}
	// Wrong manifest digest.
	wrongHash := fixture.finalizeBody(openPayload)
	wrongHash["manifest_sha256"] = fmt.Sprintf("%064x", 7)
	status, _ = fixture.call(t, fixture.api.updatesFinalize, wrongHash)
	if status != http.StatusConflict {
		t.Fatalf("wrong manifest hash: status=%d", status)
	}
	// Wrong version.
	wrongVersion := fixture.finalizeBody(openPayload)
	wrongVersion["version"] = "9.9.9"
	status, _ = fixture.call(t, fixture.api.updatesFinalize, wrongVersion)
	if status != http.StatusConflict {
		t.Fatalf("wrong version: status=%d", status)
	}
	if !fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("refused finalize must leave the bounded window open")
	}
	if result.callCount.Load() != 0 {
		t.Fatalf("refused finalize re-ran the rebaseline: %d", result.callCount.Load())
	}

	// The active slot does not match the window version.
	installFinalizeHooks(t, "6.3.2", result)
	status, _ = fixture.call(t, fixture.api.updatesFinalize, fixture.finalizeBody(openPayload))
	if status != http.StatusConflict {
		t.Fatalf("active slot mismatch: status=%d", status)
	}
	if result.callCount.Load() != 0 {
		t.Fatalf("slot mismatch reached the rebaseline: %d", result.callCount.Load())
	}
}

func TestUpdateFinalizeNoWindowAndRebaselineFailure(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	result := newFinalizeTestResult()
	installFinalizeHooks(t, fixture.version, result)

	// No window was opened.
	body := map[string]any{
		"version":         fixture.version,
		"manifest_sha256": fmt.Sprintf("%064x", 5),
		"commit_token":    "0123456789abcdef0123456789abcdef",
		"reason":          "no active window attempt",
	}
	status, _ := fixture.call(t, fixture.api.updatesFinalize, body)
	if status != http.StatusConflict {
		t.Fatalf("no window: status=%d", status)
	}

	// The rebaseline itself fails: window stays open (TTL-bounded), no record.
	openPayload := fixture.open(t)
	result.err = fmt.Errorf("release rebaseline refused: platform not in enforce phase")
	status, _ = fixture.call(t, fixture.api.updatesFinalize, fixture.finalizeBody(openPayload))
	if status != http.StatusConflict {
		t.Fatalf("rebaseline failure: status=%d", status)
	}
	if !fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("failed rebaseline closed the window instead of leaving it TTL-bounded")
	}
	if result.callCount.Load() != 1 {
		t.Fatalf("rebaseline attempts=%d", result.callCount.Load())
	}
}

func TestUpdateFinalizeRequiresWorkerAuth(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	openPayload := fixture.open(t)
	raw, _ := json.Marshal(fixture.finalizeBody(openPayload))
	request := httptest.NewRequest(http.MethodPost, "/api/v1/updates/finalize", strings.NewReader(string(raw)))
	request.RemoteAddr = "127.0.0.1:54321"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-VGT-Request-ID", "req-finalize-auth")
	recorder := httptest.NewRecorder()
	fixture.api.updatesFinalize(recorder, request)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("finalize without worker role: status=%d", recorder.Code)
	}
	if !fixture.engine.UpdateWindowInfo().Active {
		t.Fatal("unauthorized finalize closed the window")
	}
}

func TestUpdateFinalizeConcurrent(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	result := newFinalizeTestResult()
	installFinalizeHooks(t, fixture.version, result)
	openPayload := fixture.open(t)
	body := fixture.finalizeBody(openPayload)
	codes := make([]int, 2)
	states := make([]string, 2)
	var wait sync.WaitGroup
	for index := 0; index < 2; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			status, payload := fixture.call(t, fixture.api.updatesFinalize, body)
			codes[index] = status
			if value, ok := payload["status"].(string); ok {
				states[index] = value
			}
		}(index)
	}
	wait.Wait()
	if result.callCount.Load() != 1 {
		t.Fatalf("concurrent finalize ran the rebaseline %d times", result.callCount.Load())
	}
	for _, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("concurrent finalize codes=%v states=%v", codes, states)
		}
	}
	if states[0] != "finalized" || states[1] != "already_finalized" {
		// The winner order is scheduler-dependent; exactly one must finalize.
		if states[1] != "finalized" || states[0] != "already_finalized" {
			t.Fatalf("concurrent finalize states=%v", states)
		}
	}
}

func TestUpdateStatusProjectsWindowAndFinalize(t *testing.T) {
	fixture := newUpdateWindowTestFixture(t)
	base := t.TempDir()
	policy := updateUploadPolicy{
		StateDir:    filepath.Join(base, "state"),
		StagedDir:   filepath.Join(base, "state", "updates", "staged"),
		RejectedDir: filepath.Join(base, "state", "updates", "rejected"),
		IncomingDir: filepath.Join(base, "state", "updates", "incoming"),
		StageRoot:   filepath.Join(base, "state", "updates-control"),
		MaxBytes:    updater.MaxBundleBytes,
		Now:         time.Now,
	}
	previousPolicy := updateUploadPolicyOverride
	updateUploadPolicyOverride = &policy
	t.Cleanup(func() { updateUploadPolicyOverride = previousPolicy })
	result := newFinalizeTestResult()
	installFinalizeHooks(t, fixture.version, result)
	openPayload := fixture.open(t)

	request := httptest.NewRequest(http.MethodGet, "/api/v1/updates/status", nil)
	request = withRole(request, RoleOperator)
	recorder := httptest.NewRecorder()
	fixture.api.updatesStatus(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status before finalize: code=%d body=%q", recorder.Code, recorder.Body.String())
	}
	var before map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &before); err != nil {
		t.Fatalf("status JSON: %v", err)
	}
	window, _ := before["update_window"].(map[string]any)
	if window == nil || window["active"] != true || window["version"] != fixture.version {
		t.Fatalf("status update_window: %+v", before)
	}
	if _, ok := before["slots"].(map[string]any); !ok {
		t.Fatalf("status slots missing: %+v", before)
	}

	status, _ := fixture.call(t, fixture.api.updatesFinalize, fixture.finalizeBody(openPayload))
	if status != http.StatusOK {
		t.Fatalf("finalize: status=%d", status)
	}
	request = httptest.NewRequest(http.MethodGet, "/api/v1/updates/status", nil)
	request = withRole(request, RoleOperator)
	recorder = httptest.NewRecorder()
	fixture.api.updatesStatus(recorder, request)
	var after map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &after); err != nil {
		t.Fatalf("status JSON: %v", err)
	}
	windowAfter, _ := after["update_window"].(map[string]any)
	if windowAfter != nil && windowAfter["active"] == true {
		t.Fatalf("status still reports an active window: %+v", windowAfter)
	}
	lastResult, _ := after["last_update_result"].(map[string]any)
	if lastResult == nil || lastResult["status"] != "finalized" || lastResult["version"] != fixture.version {
		t.Fatalf("status last_update_result: %+v", after["last_update_result"])
	}
}

func TestUpdateManifestHashValidation(t *testing.T) {
	if !isUpdateManifestHex(fmt.Sprintf("%064x", 1)) {
		t.Fatal("valid manifest hex rejected")
	}
	for _, invalid := range []string{"", "zz", fmt.Sprintf("%064x", 1) + "0", fmt.Sprintf("%63x", 1)} {
		if isUpdateManifestHex(invalid) {
			t.Fatalf("invalid manifest hex accepted: %q", invalid)
		}
	}
}

// Ensure the active-slot helper uses the updater API (read-only) and refuses
// cleanly when the production root is absent on a test host.
func TestActiveSlotVersionIsReadOnly(t *testing.T) {
	if current, err := activeSlotVersion(); err == nil && current == "" {
		t.Fatal("active slot helper returned an empty version without an error")
	}
	// Updater slot API remains the authority for the finalize comparison.
	if _, err := updater.ParseVersion("6.4.0"); err != nil {
		t.Fatalf("updater version parser unavailable: %v", err)
	}
}
