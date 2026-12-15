// STATUS: DIAMANT VGT SUPREME
package main

// AP 6c handler/staging tests: authenticated upload, fail-closed verification,
// traversal/oversize/conflict/idempotency, reject and status.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

func TestUpdateUploadValidMultipart(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	body, contentType := fixture.multipartBody(t, "VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz", fixture.archive)
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("upload status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	payload := decodeUpdateResponse(t, recorder)
	for _, key := range []string{"job_id", "version", "sha256"} {
		if value, _ := payload[key].(string); value == "" {
			t.Fatalf("upload response misses %q: %+v", key, payload)
		}
	}
	if payload["status"] != "staged" {
		t.Fatalf("upload status: %+v", payload)
	}
	jobPath := filepath.Join(fixture.policy.StagedDir, payload["job_id"].(string))
	if info, err := os.Lstat(jobPath); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("job file mode: info=%v err=%v", info, err)
	}
	bundlePath := filepath.Join(fixture.policy.StagedDir, payload["bundle"].(string))
	if info, err := os.Lstat(bundlePath); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("bundle file: info=%v err=%v", info, err)
	}
	rawJob, err := os.ReadFile(jobPath)
	if err != nil {
		t.Fatalf("read job: %v", err)
	}
	var jobDocument map[string]any
	if err := json.Unmarshal(rawJob, &jobDocument); err != nil {
		t.Fatalf("job JSON: %v", err)
	}
	for _, forbidden := range []string{"sha256", "actor", "request_id"} {
		if _, present := jobDocument[forbidden]; present {
			t.Fatalf("worker-strict job must not carry extra field %q: %s", forbidden, string(rawJob))
		}
	}
	statusRequest := fixture.newUpdateRequest(http.MethodGet, "/api/v1/updates/status", nil, "", false)
	statusRecorder := httptest.NewRecorder()
	fixture.server.updatesStatus(statusRecorder, statusRequest)
	if statusRecorder.Code != http.StatusOK {
		t.Fatalf("status code=%d body=%q", statusRecorder.Code, statusRecorder.Body.String())
	}
	statusPayload := decodeUpdateResponse(t, statusRecorder)
	jobs, _ := statusPayload["jobs"].([]any)
	if len(jobs) != 1 {
		t.Fatalf("status jobs: %+v", statusPayload)
	}
}

func TestUpdateUploadRequiresCriticalStepUp(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	body, contentType := fixture.multipartBody(t, "bundle.tar.gz", fixture.archive)

	noProof := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, false)
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, noProof)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("missing proof: status=%d body=%q", recorder.Code, recorder.Body.String())
	}

	wrongProof := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, false)
	wrongProof.Header.Set(directStepUpHeader, "critical|1|deadbeef|deadbeef")
	wrongRecorder := httptest.NewRecorder()
	fixture.server.updatesUpload(wrongRecorder, wrongProof)
	if wrongRecorder.Code != http.StatusForbidden {
		t.Fatalf("invalid proof: status=%d body=%q", wrongRecorder.Code, wrongRecorder.Body.String())
	}

	observer := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	observer = withRole(observer, RoleObserver)
	observerRecorder := httptest.NewRecorder()
	fixture.server.updatesUpload(observerRecorder, observer)
	if observerRecorder.Code != http.StatusForbidden {
		t.Fatalf("observer role: status=%d body=%q", observerRecorder.Code, observerRecorder.Body.String())
	}
	if jobs, _ := listStagedUpdateJobs(fixture.policy); len(jobs) != 0 {
		t.Fatalf("refused uploads staged a job: %+v", jobs)
	}
}

func TestUpdateUploadRejectsTraversalName(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	// The multipart filename is attacker-controlled metadata; the raw-upload
	// header path is the one that reaches the sanitizer verbatim.
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", fixture.archive, "application/gzip", true)
	request.Header.Set("X-VGT-Bundle-Name", "../../etc/evil.tar.gz")
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("traversal name: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	entries, _ := os.ReadDir(fixture.policy.StagedDir)
	if len(entries) != 0 {
		t.Fatalf("traversal upload left queue entries: %v", entries)
	}
}

func TestUpdateUploadRejectsOversize(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	fixture.policy.MaxBytes = 64
	body, contentType := fixture.multipartBody(t, "bundle.tar.gz", fixture.archive)
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestUpdateUploadRejectsBadSignature(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	_, otherPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	// A structurally valid bundle signed by a different key must be refused by
	// the pinned Ed25519 anchor and must not stage a job.
	otherRelease := t.TempDir()
	for _, relative := range updater.PayloadArtifactPaths() {
		path := filepath.Join(otherRelease, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte("foreign payload "+relative+"\n"), updater.ExpectedFileMode(relative)); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(otherRelease, "share"), 0o755); err != nil {
		t.Fatalf("mkdir share: %v", err)
	}
	if err := os.WriteFile(filepath.Join(otherRelease, "share", "VERSION"), []byte("6.4.0\n"), 0o644); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}
	foreignVersion, parseErr := updater.ParseVersion("6.4.0")
	if parseErr != nil {
		t.Fatalf("parse version: %v", parseErr)
	}
	foreignBundle := filepath.Join(t.TempDir(), "bundle")
	if err := updater.WriteABBundleDirectory(otherRelease, foreignBundle, foreignVersion, fixture.fixedNow, otherPrivateKey); err != nil {
		t.Fatalf("foreign bundle: %v", err)
	}
	corrupted := tarGzBundle(t, foreignBundle)
	fixture.policy.MaxBytes = int64(len(corrupted)) + 16
	body, contentType := fixture.multipartBody(t, "bundle.tar.gz", corrupted)
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusBadRequest && recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("bad signature: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
	if jobs, _ := listStagedUpdateJobs(fixture.policy); len(jobs) != 0 {
		t.Fatalf("rejected archive staged a job: %+v", jobs)
	}
}

func TestUpdateUploadIdempotencyAndConflict(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	body, contentType := fixture.multipartBody(t, "VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz", fixture.archive)
	for attempt, want := range []int{http.StatusCreated, http.StatusOK} {
		request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
		recorder := httptest.NewRecorder()
		fixture.server.updatesUpload(recorder, request)
		if recorder.Code != want {
			t.Fatalf("attempt %d: status=%d want=%d body=%q", attempt, recorder.Code, want, recorder.Body.String())
		}
	}
	// Same name with a different signed release must never silently replace the
	// staged job.
	fixture.policy.MaxBytes = 4 << 20
	otherRelease := t.TempDir()
	otherPublic, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	_ = otherPublic
	for _, relative := range updater.PayloadArtifactPaths() {
		path := filepath.Join(otherRelease, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte("different payload "+relative+"\n"), updater.ExpectedFileMode(relative)); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(otherRelease, "share"), 0o755); err != nil {
		t.Fatalf("mkdir other share: %v", err)
	}
	if err := os.WriteFile(filepath.Join(otherRelease, "share", "VERSION"), []byte("6.4.1\n"), 0o644); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}
	otherVersion, _ := updater.ParseVersion("6.4.1")
	otherBundle := filepath.Join(t.TempDir(), "bundle")
	if err := updater.WriteABBundleDirectory(otherRelease, otherBundle, otherVersion, fixture.fixedNow, otherPrivate); err != nil {
		t.Fatalf("other bundle: %v", err)
	}
	otherArchive := tarGzBundle(t, otherBundle)
	fixture.policy.MaxBytes = int64(len(otherArchive)) + 16
	otherBody, otherContentType := fixture.multipartBody(t, "VGT_GeDefense_V6_6.4.0_AB-Update.tar.gz", otherArchive)
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", otherBody, otherContentType, true)
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusConflict && recorder.Code != http.StatusUnprocessableEntity {
		t.Fatalf("conflicting re-upload: status=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestUpdateUploadRawBodyAndConcurrent(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	request := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", fixture.archive, "application/gzip", true)
	request.Header.Set("X-VGT-Bundle-Name", "raw-bundle.tar.gz")
	recorder := httptest.NewRecorder()
	fixture.server.updatesUpload(recorder, request)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("raw upload: status=%d body=%q", recorder.Code, recorder.Body.String())
	}

	// Two concurrent uploads of the same name: one creates, the other either
	// observes the identical job (200) or loses the race to a conflict (409); the
	// staged files must stay intact and never be truncated.
	fixture2 := newUpdateTestFixture(t)
	body, contentType := fixture2.multipartBody(t, "concurrent.tar.gz", fixture2.archive)
	codes := make([]int, 2)
	var wait sync.WaitGroup
	for index := 0; index < 2; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := fixture2.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
			recorder := httptest.NewRecorder()
			fixture2.server.updatesUpload(recorder, request)
			codes[index] = recorder.Code
		}(index)
	}
	wait.Wait()
	created := 0
	for _, code := range codes {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusOK, http.StatusConflict:
		default:
			t.Fatalf("concurrent status: %v", codes)
		}
	}
	if created != 1 {
		t.Fatalf("concurrent uploads created %d jobs, want 1 (codes=%v)", created, codes)
	}
	jobs, err := listStagedUpdateJobs(fixture2.policy)
	if err != nil || len(jobs) != 1 {
		t.Fatalf("concurrent staged jobs: %+v err=%v", jobs, err)
	}
	if jobs[0].SHA256 != updateSHA256Hex(fixture2.archive) {
		t.Fatalf("staged bundle hash mismatch: %+v", jobs[0])
	}
}

func TestUpdateRejectQuarantinesJob(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	body, contentType := fixture.multipartBody(t, "reject-me.tar.gz", fixture.archive)
	upload := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	uploadRecorder := httptest.NewRecorder()
	fixture.server.updatesUpload(uploadRecorder, upload)
	if uploadRecorder.Code != http.StatusCreated {
		t.Fatalf("upload: status=%d body=%q", uploadRecorder.Code, uploadRecorder.Body.String())
	}
	jobID := decodeUpdateResponse(t, uploadRecorder)["job_id"].(string)
	rejectBody, err := json.Marshal(map[string]string{"job_id": jobID, "reason": "operator rehearsal"})
	if err != nil {
		t.Fatalf("reject JSON: %v", err)
	}
	reject := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/reject", rejectBody, "application/json", true)
	projection := httptest.NewRecorder()
	fixture.server.updatesReject(projection, reject)
	if projection.Code != http.StatusOK {
		t.Fatalf("reject: status=%d body=%q", projection.Code, projection.Body.String())
	}
	jobs, _ := listStagedUpdateJobs(fixture.policy)
	if len(jobs) != 0 {
		t.Fatalf("rejected job still staged: %+v", jobs)
	}
	rejected, readErr := os.ReadDir(fixture.policy.RejectedDir)
	if readErr != nil || len(rejected) == 0 {
		t.Fatalf("rejected directory: %v err=%v", rejected, readErr)
	}
}

func updateSHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestUpdateUploadStagingPathsNeverOpt(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	for _, path := range []string{fixture.policy.StagedDir, fixture.policy.RejectedDir, fixture.policy.IncomingDir, fixture.policy.StageRoot} {
		if strings.HasPrefix(path, "/opt/") {
			t.Fatalf("test policy unexpectedly targets /opt: %s", path)
		}
	}
}

func TestUpdateStatusUsesSidecarCacheWithoutRehashing(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	body, contentType := fixture.multipartBody(t, "cached-bundle.tar.gz", fixture.archive)
	uploadReq := fixture.newUpdateRequest(http.MethodPost, "/api/v1/updates/upload", body, contentType, true)
	uploadRec := httptest.NewRecorder()
	fixture.server.updatesUpload(uploadRec, uploadReq)
	if uploadRec.Code != http.StatusCreated {
		t.Fatalf("upload: status=%d body=%q", uploadRec.Code, uploadRec.Body.String())
	}

	// Reset the hash counter after staging: repeated GET /api/v1/updates/status
	// for an unchanged staged bundle must hit the (dev, ino, size, mtime) sidecar
	// without re-hashing the bundle archive.
	updateArchiveHashCalls.Store(0)
	for i := 0; i < 10; i++ {
		req := fixture.newUpdateRequest(http.MethodGet, "/api/v1/updates/status", nil, "", false)
		rec := httptest.NewRecorder()
		fixture.server.updatesStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("status call %d: code=%d body=%q", i, rec.Code, rec.Body.String())
		}
		payload := decodeUpdateResponse(t, rec)
		jobs, _ := payload["jobs"].([]any)
		if len(jobs) != 1 {
			t.Fatalf("status call %d jobs=%+v", i, payload)
		}
		firstJob, _ := jobs[0].(map[string]any)
		if firstJob["status"] != "staged" || firstJob["sha256"] != updateSHA256Hex(fixture.archive) {
			t.Fatalf("unexpected cached job projection: %+v", firstJob)
		}
	}
	if calls := updateArchiveHashCalls.Load(); calls != 0 {
		t.Fatalf("GET /api/v1/updates/status re-hashed unchanged bundle %d times, want 0", calls)
	}

	// If the bundle file on disk changes (size/mtime), the fingerprint invalidates
	// the sidecar cache, hashes once under cooldown/singleflight, and flags mismatch.
	bundlePath := filepath.Join(fixture.policy.StagedDir, "cached-bundle.tar.gz")
	if err := os.WriteFile(bundlePath, append(append([]byte(nil), fixture.archive...), 0x00), 0o600); err != nil {
		t.Fatalf("tamper bundle: %v", err)
	}
	updateArchiveHashCalls.Store(0)
	for i := 0; i < 5; i++ {
		req := fixture.newUpdateRequest(http.MethodGet, "/api/v1/updates/status", nil, "", false)
		rec := httptest.NewRecorder()
		fixture.server.updatesStatus(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("tampered status call %d: code=%d", i, rec.Code)
		}
		payload := decodeUpdateResponse(t, rec)
		jobs, _ := payload["jobs"].([]any)
		firstJob, _ := jobs[0].(map[string]any)
		if firstJob["status"] != "metadata-mismatch" {
			t.Fatalf("expected metadata-mismatch after bundle mutation, got %+v", firstJob)
		}
	}
	if calls := updateArchiveHashCalls.Load(); calls != 1 {
		t.Fatalf("cooldown/singleflight expected 1 hash on repeated GET after file change, got %d", calls)
	}
}

func TestUpdateStatusRequiresOperatorRole(t *testing.T) {
	fixture := newUpdateTestFixture(t)
	observerReq := fixture.newUpdateRequest(http.MethodGet, "/api/v1/updates/status", nil, "", false)
	observerReq = withRole(observerReq, RoleObserver)
	observerRec := httptest.NewRecorder()
	fixture.server.updatesStatus(observerRec, observerReq)
	if observerRec.Code != http.StatusForbidden {
		t.Fatalf("observer role permitted on updates/status: status=%d body=%q", observerRec.Code, observerRec.Body.String())
	}

	// Also verify through the full mux + s.auth route registration.
	server, _ := rbacTestServer(t, true, false)
	muxRec := rbacRequest(t, server.http.Handler.ServeHTTP, http.MethodGet, "/api/v1/updates/status", rbacObserverSecret, nil, nil)
	if muxRec.Code != http.StatusForbidden {
		t.Fatalf("mux observer on /api/v1/updates/status: status=%d body=%q", muxRec.Code, muxRec.Body.String())
	}
}
