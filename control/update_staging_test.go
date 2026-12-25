// STATUS: DIAMANT VGT SUPREME
package main

// AP 6c handler/staging tests: authenticated upload, fail-closed verification,
// traversal/oversize/conflict/idempotency, reject and status. All files live in
// t.TempDir(); no real release key and no network is used.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	updateTestToken   = "0123456789abcdef0123456789abcdef"
	updateTestKeyFile = "critical-step-up.key"
)

type updateTestFixture struct {
	server    *APIServer
	policy    updateUploadPolicy
	publicKey ed25519.PublicKey
	archive   []byte
	fixedNow  time.Time
	stepUpKey []byte
}

func writeTestCredential(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir credential dir: %v", err)
	}
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write credential: %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatalf("chmod credential: %v", err)
	}
}

// newUpdateTestFixture builds a signed A/B test bundle and a minimal APIServer
// with a direct critical step-up key. The policy is pointed entirely at a temp
// tree; the production /opt path is never touched.
func newUpdateTestFixture(t *testing.T) *updateTestFixture {
	t.Helper()
	t.Setenv(rootLegacyVerifyEnv, "1")
	fixedNow := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate release key: %v", err)
	}
	releaseTree := t.TempDir()
	for _, relative := range updater.PayloadArtifactPaths() {
		path := filepath.Join(releaseTree, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir release tree: %v", err)
		}
		if err := os.WriteFile(path, []byte("test payload "+relative+"\n"), updater.ExpectedFileMode(relative)); err != nil {
			t.Fatalf("write release artifact: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Join(releaseTree, "share"), 0o755); err != nil {
		t.Fatalf("mkdir share: %v", err)
	}
	if err := os.WriteFile(filepath.Join(releaseTree, "share", "VERSION"), []byte("6.4.0\n"), 0o644); err != nil {
		t.Fatalf("write VERSION: %v", err)
	}
	version, err := updater.ParseVersion("6.4.0")
	if err != nil {
		t.Fatalf("parse version: %v", err)
	}
	bundleDirectory := filepath.Join(t.TempDir(), "bundle")
	if err := updater.WriteABBundleDirectory(releaseTree, bundleDirectory, version, fixedNow, privateKey); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	archive := tarGzBundle(t, bundleDirectory)

	base := t.TempDir()
	policy := updateUploadPolicy{
		StateDir:    filepath.Join(base, "state"),
		StagedDir:   filepath.Join(base, "state", "updates", "staged"),
		RejectedDir: filepath.Join(base, "state", "updates", "rejected"),
		IncomingDir: filepath.Join(base, "state", "updates", "incoming"),
		StageRoot:   filepath.Join(base, "state", "updates-control"),
		MaxBytes:    int64(len(archive)) + 16,
		PinnedKey:   publicKey,
		Now:         func() time.Time { return fixedNow },
	}
	secretDir := t.TempDir()
	tokenFile := filepath.Join(secretDir, "dashboard.token")
	writeTestCredential(t, tokenFile, []byte(updateTestToken))
	stepUpKey := bytes.Repeat([]byte{0x5a}, 32)
	writeTestCredential(t, tokenFile+".critical", stepUpKey)
	proof, _, err := issueCriticalStepUpProof(stepUpKey, fixedNow)
	if err != nil {
		t.Fatalf("issue step-up proof: %v", err)
	}
	server := &APIServer{
		cfg:     Config{Dashboard: DashboardConfig{TokenFile: tokenFile}},
		rbacNow: func() time.Time { return fixedNow },
	}
	_ = proof
	fixture := &updateTestFixture{
		server:    server,
		policy:    policy,
		publicKey: publicKey,
		archive:   archive,
		fixedNow:  fixedNow,
		stepUpKey: stepUpKey,
	}
	previousOverride := updateUploadPolicyOverride
	updateUploadPolicyOverride = &fixture.policy
	t.Cleanup(func() { updateUploadPolicyOverride = previousOverride })
	return fixture
}

// tarGzBundle packs the bundle directory deterministically for upload.
func tarGzBundle(t *testing.T, directory string) []byte {
	t.Helper()
	var entries []string
	err := filepath.Walk(directory, func(path string, info os.FileInfo, err error) error {
		if err != nil || path == directory {
			return err
		}
		relative, relErr := filepath.Rel(directory, path)
		if relErr != nil {
			return relErr
		}
		entries = append(entries, relative)
		return nil
	})
	if err != nil {
		t.Fatalf("walk bundle: %v", err)
	}
	// Explicit canonical order; the updater rejects non-canonical names.
	var sorted []string
	for left := 0; left < len(entries); left++ {
		for right := left + 1; right < len(entries); right++ {
			if entries[right] < entries[left] {
				entries[left], entries[right] = entries[right], entries[left]
			}
		}
	}
	sorted = entries
	var buffer bytes.Buffer
	gzipWriter, err := gzip.NewWriterLevel(&buffer, gzip.BestCompression)
	if err != nil {
		t.Fatalf("gzip writer: %v", err)
	}
	gzipWriter.Header.ModTime = time.Unix(0, 0).UTC()
	tarWriter := tar.NewWriter(gzipWriter)
	for _, relative := range sorted {
		full := filepath.Join(directory, relative)
		info, statErr := os.Lstat(full)
		if statErr != nil {
			t.Fatalf("stat bundle entry: %v", statErr)
		}
		header := &tar.Header{
			Name:    filepath.ToSlash(relative),
			Mode:    int64(info.Mode().Perm()),
			ModTime: time.Unix(0, 0).UTC(),
			Uid:     0,
			Gid:     0,
		}
		if info.IsDir() {
			header.Name += "/"
			header.Typeflag = tar.TypeDir
			if err := tarWriter.WriteHeader(header); err != nil {
				t.Fatalf("tar dir header: %v", err)
			}
			continue
		}
		header.Typeflag = tar.TypeReg
		header.Size = info.Size()
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("tar file header: %v", err)
		}
		content, readErr := os.ReadFile(full)
		if readErr != nil {
			t.Fatalf("read bundle file: %v", readErr)
		}
		if _, err := tarWriter.Write(content); err != nil {
			t.Fatalf("tar write: %v", err)
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buffer.Bytes()
}

// newUpdateRequest constructs a role-attested loopback request with the direct
// critical proof header.
func (f *updateTestFixture) newUpdateRequest(method, target string, body []byte, contentType string, withProof bool) *http.Request {
	var reader *bytes.Reader
	if body == nil {
		reader = bytes.NewReader(nil)
	} else {
		reader = bytes.NewReader(body)
	}
	request := httptest.NewRequest(method, target, reader)
	request.RemoteAddr = "127.0.0.1:54321"
	request.Header.Set("Authorization", "Bearer "+updateTestToken)
	request.Header.Set("X-VGT-Request-ID", "req-"+hex.EncodeToString(randomRequestBytes()))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if withProof {
		proof, token, err := issueCriticalStepUpProof(f.stepUpKey, f.fixedNow)
		_ = proof
		if err == nil {
			request.Header.Set(directStepUpHeader, token)
		}
	}
	return withRole(request, RoleOperator)
}

func randomRequestBytes() []byte {
	result := make([]byte, 8)
	_, _ = rand.Read(result)
	return result
}

func (f *updateTestFixture) multipartBody(t *testing.T, name string, content []byte) ([]byte, string) {
	t.Helper()
	var buffer bytes.Buffer
	writer := multipart.NewWriter(&buffer)
	part, err := writer.CreateFormFile("bundle", name)
	if err != nil {
		t.Fatalf("multipart file: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("multipart write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("multipart close: %v", err)
	}
	return buffer.Bytes(), writer.FormDataContentType()
}

func decodeUpdateResponse(t *testing.T, recorder *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &payload); err != nil {
		t.Fatalf("response JSON: %v (%q)", err, recorder.Body.String())
	}
	return payload
}
