package updater

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestNormalizeBundlePath(t *testing.T) {
	t.Parallel()
	valid := []string{
		"VERSION",
		"bin/gedefense-control",
		"lib/gedefense/gedefense-ebpf",
		"share/sbom.spdx.json",
	}
	for _, path := range valid {
		normalized, err := normalizeBundlePath(path)
		if err != nil {
			t.Fatalf("normalizeBundlePath(%q): %v", path, err)
		}
		if normalized != path {
			t.Fatalf("normalizeBundlePath(%q) = %q", path, normalized)
		}
	}
	invalid := []string{
		"",
		"/etc/passwd",
		"../etc/passwd",
		"bin/../../etc/passwd",
		"bin/./gedefense-control",
		"./bin/gedefense-control",
		"bin//gedefense-control",
		`bin\gedefense-control`,
		"bin/gedefense-control\x00",
		"bin/gedefense-control\n",
		strings.Repeat("a", 256),
	}
	for _, path := range invalid {
		if _, err := normalizeBundlePath(path); !errors.Is(err, ErrUnsafeBundle) {
			t.Fatalf("normalizeBundlePath(%q): got %v, want ErrUnsafeBundle", path, err)
		}
	}
}

func TestSafeJoinStaysInsideRoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if _, err := safeJoin(root, "../escape"); !errors.Is(err, ErrUnsafeBundle) {
		t.Fatalf("traversal join: got %v, want ErrUnsafeBundle", err)
	}
	joined, err := safeJoin(root, "bin/gedefense-control")
	if err != nil {
		t.Fatalf("safeJoin: %v", err)
	}
	if !isPathWithin(root, joined) {
		t.Fatalf("joined path escaped root: %s", joined)
	}
}

func TestDetectSource(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	source, err := DetectSource(directory)
	if err != nil || source.Kind != SourceDirectory {
		t.Fatalf("directory source: %+v err=%v", source, err)
	}
	archive := filepath.Join(t.TempDir(), "bundle.tar.gz")
	writeTestTarGz(t, archive, []tarTestEntry{{name: "VERSION", data: []byte("6.4.0\n")}})
	source, err = DetectSource(archive)
	if err != nil || source.Kind != SourceTarGz {
		t.Fatalf("tar.gz source: %+v err=%v", source, err)
	}
	wrong := filepath.Join(t.TempDir(), "bundle.zip")
	writeTestFile(t, wrong, []byte("zip"), 0o644)
	if _, err := DetectSource(wrong); !errors.Is(err, ErrBundleSource) {
		t.Fatalf("unsupported suffix: got %v, want ErrBundleSource", err)
	}
	link := filepath.Join(t.TempDir(), "bundle-link.tar.gz")
	if err := os.Symlink(archive, link); err != nil {
		t.Fatalf("symlink archive: %v", err)
	}
	if _, err := DetectSource(link); !errors.Is(err, ErrBundleSource) {
		t.Fatalf("symlink source: got %v, want ErrBundleSource", err)
	}
}

func TestStageDirectoryRejectsSymlinksAndUnknownFiles(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	t.Run("symlink file", func(t *testing.T) {
		directory := buildBundleMaterial(t, signer, "6.4.0").writeDir(t)
		artifactPath := filepath.Join(directory, "bin", "gedefense-control")
		if err := os.Remove(artifactPath); err != nil {
			t.Fatalf("remove artifact: %v", err)
		}
		if err := os.Symlink("/etc/passwd", artifactPath); err != nil {
			t.Fatalf("replace artifact with symlink: %v", err)
		}
		if _, err := updater.Stage(DirectorySource(directory)); !errors.Is(err, ErrBundleEntryRejected) {
			t.Fatalf("symlink file: got %v, want ErrBundleEntryRejected", err)
		}
	})
	t.Run("unknown file", func(t *testing.T) {
		directory := buildBundleMaterial(t, signer, "6.4.0").writeDir(t)
		writeTestFile(t, filepath.Join(directory, "share", "extra.json"), []byte("{}"), 0o644)
		if _, err := updater.Stage(DirectorySource(directory)); !errors.Is(err, ErrUnexpectedBundleFile) {
			t.Fatalf("unknown file: got %v, want ErrUnexpectedBundleFile", err)
		}
	})
	t.Run("unknown directory", func(t *testing.T) {
		directory := buildBundleMaterial(t, signer, "6.4.0").writeDir(t)
		if err := os.MkdirAll(filepath.Join(directory, "share"), 0o755); err != nil {
			t.Fatalf("mkdir unknown directory: %v", err)
		}
		if _, err := updater.Stage(DirectorySource(directory)); !errors.Is(err, ErrUnexpectedBundleFile) {
			t.Fatalf("unknown directory: got %v, want ErrUnexpectedBundleFile", err)
		}
	})
	t.Run("oversized sparse artifact", func(t *testing.T) {
		directory := buildBundleMaterial(t, signer, "6.4.0").writeDir(t)
		path := filepath.Join(directory, "bin", "gedefense-control")
		handle, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			t.Fatalf("open artifact: %v", err)
		}
		if err := handle.Truncate(MaxArtifactBytes + 1); err != nil {
			t.Fatalf("truncate artifact: %v", err)
		}
		_ = handle.Close()
		if _, err := updater.Stage(DirectorySource(directory)); !errors.Is(err, ErrBundleLimit) {
			t.Fatalf("oversized artifact: got %v, want ErrBundleLimit", err)
		}
	})
}

func TestStageTarGzValidArchive(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	archive := material.writeTarGz(t)
	staged, err := updater.Stage(TarGzSource(archive))
	if err != nil {
		t.Fatalf("Stage tar.gz: %v", err)
	}
	t.Cleanup(func() { _ = updater.Discard(staged) })
	if _, err := updater.Verify(staged, VerifyOptions{}); err != nil {
		t.Fatalf("Verify tar.gz: %v", err)
	}
}

func TestStageTarGzRejectsMaliciousEntries(t *testing.T) {
	t.Parallel()
	base := buildBundleMaterial(t, newTestSigner(t), "6.4.0")
	validEntries := sortedFileEntries(base.files)
	updater, _ := newTestUpdater(t)
	cases := []struct {
		name    string
		entries []tarTestEntry
		wantErr error
	}{
		{
			name:    "dotdot traversal",
			entries: append(validEntries, tarTestEntry{name: "../evil", data: []byte("x")}),
			wantErr: ErrUnsafeBundle,
		},
		{
			name:    "absolute path",
			entries: append(validEntries, tarTestEntry{name: "/etc/passwd", data: []byte("x")}),
			wantErr: ErrUnsafeBundle,
		},
		{
			name:    "nested traversal",
			entries: append(validEntries, tarTestEntry{name: "bin/../../evil", data: []byte("x")}),
			wantErr: ErrUnsafeBundle,
		},
		{
			name:    "backslash path",
			entries: append(validEntries, tarTestEntry{name: `bin\evil`, data: []byte("x")}),
			wantErr: ErrUnsafeBundle,
		},
		{
			name:    "symlink entry",
			entries: append(validEntries, tarTestEntry{name: "bin/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"}),
			wantErr: ErrBundleEntryRejected,
		},
		{
			name:    "hardlink entry",
			entries: append(validEntries, tarTestEntry{name: "bin/hard", typeflag: tar.TypeLink, linkname: "bin/gedefense-control"}),
			wantErr: ErrBundleEntryRejected,
		},
		{
			name:    "fifo entry",
			entries: append(validEntries, tarTestEntry{name: "bin/fifo", typeflag: tar.TypeFifo}),
			wantErr: ErrBundleEntryRejected,
		},
		{
			name:    "char device entry",
			entries: append(validEntries, tarTestEntry{name: "bin/char", typeflag: tar.TypeChar}),
			wantErr: ErrBundleEntryRejected,
		},
		{
			name:    "block device entry",
			entries: append(validEntries, tarTestEntry{name: "bin/block", typeflag: tar.TypeBlock}),
			wantErr: ErrBundleEntryRejected,
		},
		{
			name:    "unknown path",
			entries: append(validEntries, tarTestEntry{name: "share/extra", data: []byte("x")}),
			wantErr: ErrUnexpectedBundleFile,
		},
		{
			name:    "unknown directory",
			entries: append(validEntries, tarTestEntry{name: "share/", typeflag: tar.TypeDir}),
			wantErr: ErrUnexpectedBundleFile,
		},
		{
			name:    "duplicate entry",
			entries: append(validEntries, validEntries[0]),
			wantErr: ErrUnsafeBundle,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			archive := filepath.Join(t.TempDir(), "malicious.tar.gz")
			writeRawTarGz(t, archive, testCase.entries)
			_, err := updater.Stage(TarGzSource(archive))
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("got %v, want %v", err, testCase.wantErr)
			}
			assertNoStagingDirectories(t, updater)
		})
	}
}

func TestStageTarGzAllowsDirectoryHeaders(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	entries := []tarTestEntry{
		{name: "bin/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "lib/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "lib/gedefense/", typeflag: tar.TypeDir, mode: 0o755},
		{name: "libexec/", typeflag: tar.TypeDir, mode: 0o755},
	}
	entries = append(entries, sortedFileEntries(material.files)...)
	archive := filepath.Join(t.TempDir(), "with-dirs.tar.gz")
	writeRawTarGz(t, archive, entries)
	staged, err := updater.Stage(TarGzSource(archive))
	if err != nil {
		t.Fatalf("Stage with directory headers: %v", err)
	}
	t.Cleanup(func() { _ = updater.Discard(staged) })
	if _, err := updater.Verify(staged, VerifyOptions{}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestStageTarGzRejectsGzipBomb(t *testing.T) {
	t.Parallel()
	updater, _ := newTestUpdater(t)
	archive := filepath.Join(t.TempDir(), "bomb.tar.gz")
	writeZeroBombTarGz(t, archive, "bin/gedefense-control", 80<<20)
	if _, err := updater.Stage(TarGzSource(archive)); !errors.Is(err, ErrBundleLimit) {
		t.Fatalf("gzip bomb: got %v, want ErrBundleLimit", err)
	}
	assertNoStagingDirectories(t, updater)
}

func TestStageFailureCleansStagingDirectory(t *testing.T) {
	t.Parallel()
	updater, signer := newTestUpdater(t)
	directory := buildBundleMaterial(t, signer, "6.4.0").writeDir(t)
	writeTestFile(t, filepath.Join(directory, "bin", "extra"), []byte("x"), 0o644)
	if _, err := updater.Stage(DirectorySource(directory)); err == nil {
		t.Fatal("expected staging failure")
	}
	assertNoStagingDirectories(t, updater)
}

func TestMaxFileBytesBounds(t *testing.T) {
	t.Parallel()
	if MaxFileBytes(ManifestFileName) != MaxSignedManifestBytes {
		t.Fatal("manifest kernel size bound mismatch")
	}
	if MaxFileBytes("bin/gedefense-control") != MaxArtifactBytes {
		t.Fatal("artifact size bound mismatch")
	}
	if MaxFileBytes(VersionFileName) != MaxVersionFileBytes {
		t.Fatal("version file size bound mismatch")
	}
}

// writeTestTarGz writes an archive with the given entries.
func writeTestTarGz(t *testing.T, path string, entries []tarTestEntry) {
	t.Helper()
	writeRawTarGz(t, path, entries)
}

// zeroReader yields an endless stream of zero bytes.
type zeroReader struct{}

func (zeroReader) Read(buffer []byte) (int, error) {
	for index := range buffer {
		buffer[index] = 0
	}
	return len(buffer), nil
}

// writeZeroBombTarGz writes a tar.gz with one huge zero-filled regular file,
// streaming the payload instead of buffering it.
func writeZeroBombTarGz(t *testing.T, path, name string, size int64) {
	t.Helper()
	archive, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create bomb archive: %v", err)
	}
	defer archive.Close()
	gzipWriter := gzip.NewWriter(archive)
	tarWriter := tar.NewWriter(gzipWriter)
	header := &tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg}
	if err := tarWriter.WriteHeader(header); err != nil {
		t.Fatalf("write bomb header: %v", err)
	}
	if _, err := io.CopyN(tarWriter, zeroReader{}, size); err != nil {
		t.Fatalf("write bomb body: %v", err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close bomb tar: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close bomb gzip: %v", err)
	}
}

func TestPrepareBundleFileEnforces0755UnderStrictUmask(t *testing.T) {
	t.Parallel()
	oldUmask := syscall.Umask(0o077)
	defer syscall.Umask(oldUmask)

	root := t.TempDir()
	destination, err := prepareBundleFile(root, "lib/gedefense/gedefense-ebpf")
	if err != nil {
		t.Fatalf("prepareBundleFile: %v", err)
	}
	if !strings.HasSuffix(destination, filepath.FromSlash("lib/gedefense/gedefense-ebpf")) {
		t.Fatalf("unexpected destination: %s", destination)
	}
	for _, rel := range []string{"lib", "lib/gedefense"} {
		info, statErr := os.Stat(filepath.Join(root, filepath.FromSlash(rel)))
		if statErr != nil {
			t.Fatalf("stat %s: %v", rel, statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o755 {
			t.Fatalf("directory %s mode=%#o under umask 0077, want 0755", rel, perm)
		}
	}
}
