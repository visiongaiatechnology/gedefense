package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const testEpoch = int64(1785110400)

func createReleaseTree(t *testing.T) string {
	t.Helper()
	releaseTree := t.TempDir()
	writeFile := func(relative string, data []byte, mode os.FileMode) {
		t.Helper()
		path := filepath.Join(releaseTree, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
		if err := os.WriteFile(path, data, mode); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
	}
	for _, relative := range updater.PayloadArtifactPaths() {
		writeFile(relative, []byte("release payload "+relative+"\n"), updater.ExpectedFileMode(relative))
	}
	writeFile("share/VERSION", []byte("6.4.0\n"), 0o644)
	return releaseTree
}

func runTool(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func readSummary(t *testing.T, output string) map[string]string {
	t.Helper()
	line := strings.TrimSpace(output)
	if len(line) == 0 {
		t.Fatalf("tool produced no summary")
	}
	var summary map[string]string
	if err := json.Unmarshal([]byte(line), &summary); err != nil {
		t.Fatalf("decode summary %q: %v", line, err)
	}
	return summary
}

func TestKeygenBuildAndUpdaterVerify(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1785110400")
	releaseTree := createReleaseTree(t)
	keyDir := t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDir); code != exitOK {
		t.Fatalf("keygen failed (%d): %s", code, stderr)
	}
	publicRaw, err := os.ReadFile(filepath.Join(keyDir, "release-public.key"))
	if err != nil {
		t.Fatalf("read public key: %v", err)
	}
	outDir := t.TempDir()
	code, stdout, stderr := runTool(t, "build",
		"--release-dir", releaseTree, "--out-dir", outDir,
		"--private-key", filepath.Join(keyDir, "release-private.key"),
		"--public-key", filepath.Join(keyDir, "release-public.key"))
	if code != exitOK {
		t.Fatalf("build failed (%d): %s", code, stderr)
	}
	summary := readSummary(t, stdout)
	if summary["version"] != "6.4.0" {
		t.Fatalf("version summary: %+v", summary)
	}
	tarPath := summary["tar_gz"]
	updaterInstance, err := updater.New(updater.Config{
		RootDir:                t.TempDir(),
		PinnedReleasePublicKey: ed25519.PublicKey(publicRaw),
		Now:                    func() time.Time { return time.Unix(testEpoch+3600, 0).UTC() },
	})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	staged, err := updaterInstance.Stage(updater.TarGzSource(tarPath))
	if err != nil {
		t.Fatalf("updater.Stage: %v", err)
	}
	t.Cleanup(func() { _ = updaterInstance.Discard(staged) })
	verified, err := updaterInstance.Verify(staged, updater.VerifyOptions{})
	if err != nil {
		t.Fatalf("updater.Verify: %v", err)
	}
	if verified.VersionString != "6.4.0" {
		t.Fatalf("verified version: %q", verified.VersionString)
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1785110400")
	releaseTree := createReleaseTree(t)
	keyDir := t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDir); code != exitOK {
		t.Fatalf("keygen failed: %s", stderr)
	}
	build := func(outDir string) string {
		t.Helper()
		code, stdout, stderr := runTool(t, "build",
			"--release-dir", releaseTree, "--out-dir", outDir,
			"--private-key", filepath.Join(keyDir, "release-private.key"),
			"--public-key", filepath.Join(keyDir, "release-public.key"))
		if code != exitOK {
			t.Fatalf("build failed (%d): %s", code, stderr)
		}
		return readSummary(t, stdout)["tar_gz"]
	}
	first := build(t.TempDir())
	second := build(t.TempDir())
	firstDigest := fileDigest(t, first)
	secondDigest := fileDigest(t, second)
	if firstDigest != secondDigest {
		t.Fatalf("bundle builds are not deterministic: %s != %s", firstDigest, secondDigest)
	}
}

func TestBuildRequiresDeterministicEpoch(t *testing.T) {
	os.Unsetenv("SOURCE_DATE_EPOCH")
	releaseTree := createReleaseTree(t)
	keyDir := t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDir); code != exitOK {
		t.Fatalf("keygen failed: %s", stderr)
	}
	code, _, stderr := runTool(t, "build",
		"--release-dir", releaseTree, "--out-dir", t.TempDir(),
		"--private-key", filepath.Join(keyDir, "release-private.key"),
		"--public-key", filepath.Join(keyDir, "release-public.key"))
	if code != exitUsage {
		t.Fatalf("missing epoch: exit %d, want %d (stderr=%s)", code, exitUsage, stderr)
	}
}

func TestBuildRejectsMismatchedKeys(t *testing.T) {
	t.Setenv("SOURCE_DATE_EPOCH", "1785110400")
	releaseTree := createReleaseTree(t)
	keyDirA, keyDirB := t.TempDir(), t.TempDir()
	if code, _, stderr := runTool(t, "keygen", "--out", keyDirA); code != exitOK {
		t.Fatalf("keygen A failed: %s", stderr)
	}
	if code, _, stderr := runTool(t, "keygen", "--out", keyDirB); code != exitOK {
		t.Fatalf("keygen B failed: %s", stderr)
	}
	code, _, _ := runTool(t, "build",
		"--release-dir", releaseTree, "--out-dir", t.TempDir(),
		"--private-key", filepath.Join(keyDirA, "release-private.key"),
		"--public-key", filepath.Join(keyDirB, "release-public.key"))
	if code != exitBuild {
		t.Fatalf("mismatched keys: exit %d, want %d", code, exitBuild)
	}
}

func TestUnknownCommandAndUsage(t *testing.T) {
	if code, _, _ := runTool(t); code != exitUsage {
		t.Fatalf("no args: exit %d, want %d", code, exitUsage)
	}
	if code, _, _ := runTool(t, "definitely-unknown"); code != exitUsage {
		t.Fatalf("unknown command: exit %d, want %d", code, exitUsage)
	}
	if code, stdout, _ := runTool(t, "--help"); code != exitOK || !strings.Contains(stdout, "bundletool") {
		t.Fatalf("--help: exit %d output=%q", code, stdout)
	}
}

func fileDigest(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
