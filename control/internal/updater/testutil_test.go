package updater

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// testFixedTime is a deterministic timestamp used for manifest/window/hook
// assertions.
func testFixedTime() time.Time {
	return time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
}

// testSigner is a throwaway Ed25519 release signer for tests.
type testSigner struct {
	priv ed25519.PrivateKey
}

func newTestSigner(t *testing.T) *testSigner {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test signer: %v", err)
	}
	return &testSigner{priv: private}
}

func (signer *testSigner) publicKey() ed25519.PublicKey {
	return signer.priv.Public().(ed25519.PublicKey)
}

// newTestUpdater builds an updater rooted in a temp dir with a throwaway pinned
// release key.
func newTestUpdater(t *testing.T) (*Updater, *testSigner) {
	t.Helper()
	signer := newTestSigner(t)
	updater, err := New(Config{
		RootDir:                t.TempDir(),
		PinnedReleasePublicKey: signer.publicKey(),
		Now:                    testFixedTime,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return updater, signer
}

// buildTestUpdater builds an updater from a custom Config with the test signer
// injected as the pinned release anchor and a temp root directory.
func buildTestUpdater(t *testing.T, config Config) (*Updater, *testSigner) {
	t.Helper()
	signer := newTestSigner(t)
	config.RootDir = t.TempDir()
	config.PinnedReleasePublicKey = signer.publicKey()
	if config.Now == nil {
		config.Now = testFixedTime
	}
	updater, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return updater, signer
}

// testHooks captures downgrade audit events.
type testAudit struct {
	events []AuditEvent
	err    error
}

func (audit *testAudit) hook(event AuditEvent) error {
	audit.events = append(audit.events, event)
	return audit.err
}

// defaultArtifacts returns deterministic artifact bytes keyed by bundle path.
func defaultArtifacts() map[string][]byte {
	artifacts := make(map[string][]byte, len(payloadArtifactPaths))
	for _, path := range payloadArtifactPaths {
		artifacts[path] = []byte("geDefense test payload for " + path + "\n")
	}
	return artifacts
}

// bundleMaterial is a fully materialized signed bundle that can be written as a
// directory or a tar.gz archive.
type bundleMaterial struct {
	version   Version
	artifacts map[string][]byte
	files     map[string][]byte
	envelope  releaseManifestEnvelope
	document  signedReleaseManifest
	canonical []byte
}

// buildBundleMaterial builds a valid signed bundle for version.
func buildBundleMaterial(t *testing.T, signer *testSigner, versionText string) *bundleMaterial {
	t.Helper()
	version, err := ParseVersion(versionText)
	if err != nil {
		t.Fatalf("ParseVersion(%q): %v", versionText, err)
	}
	artifacts := defaultArtifacts()
	artifactRecords := make(map[string]releaseArtifact, len(artifacts))
	for path, data := range artifacts {
		digest := sha256.Sum256(data)
		artifactRecords[path] = releaseArtifact{SHA256: hex.EncodeToString(digest[:]), Size: int64(len(data))}
	}
	envelope := releaseManifestEnvelope{
		Schema:     ReleaseManifestSchema,
		Product:    ReleaseManifestProduct,
		Version:    version.String(),
		Channel:    ChannelForVersion(version),
		CreatedAt:  testFixedTime(),
		Toolchains: expectedReleaseToolchains(),
		Artifacts:  artifactRecords,
	}
	canonical, err := canonicalManifestBytes(envelope)
	if err != nil {
		t.Fatalf("canonical manifest: %v", err)
	}
	signed := append([]byte(ReleaseManifestDomain), canonical...)
	document := signedReleaseManifest{
		Envelope:  envelope,
		Signer:    fmt.Sprintf("ed25519:%x", signer.publicKey()[:8]),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.priv, signed)),
	}
	manifestJSON, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	checksums := buildChecksums(artifacts)
	files := map[string][]byte{
		ManifestFileName:  append(manifestJSON, '\n'),
		ChecksumsFileName: checksums,
		VersionFileName:   []byte(version.String() + "\n"),
	}
	for path, data := range artifacts {
		files[path] = data
	}
	return &bundleMaterial{
		version:   version,
		artifacts: artifacts,
		files:     files,
		envelope:  envelope,
		document:  document,
		canonical: canonical,
	}
}

// buildChecksums renders sha256sum-compatible lines for artifacts.
func buildChecksums(artifacts map[string][]byte) []byte {
	paths := make([]string, 0, len(artifacts))
	for path := range artifacts {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	var builder strings.Builder
	for _, path := range paths {
		digest := sha256.Sum256(artifacts[path])
		fmt.Fprintf(&builder, "%s  %s\n", hex.EncodeToString(digest[:]), path)
	}
	return []byte(builder.String())
}

// writeDir writes the bundle material into a fresh directory.
func (material *bundleMaterial) writeDir(t *testing.T) string {
	t.Helper()
	directory := t.TempDir()
	for path, data := range material.files {
		writeTestFile(t, filepath.Join(directory, filepath.FromSlash(path)), data, 0o644)
	}
	makeScriptsExecutable(t, directory, material)
	return directory
}

// writeTarGz writes the bundle material as a tar.gz archive.
func (material *bundleMaterial) writeTarGz(t *testing.T) string {
	t.Helper()
	archivePath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	writeRawTarGz(t, archivePath, sortedFileEntries(material.files))
	return archivePath
}

// makeScriptsExecutable sets executable source modes for bin/libexec payload
// files in directory bundles (the updater normalizes the staged modes anyway).
func makeScriptsExecutable(t *testing.T, directory string, material *bundleMaterial) {
	t.Helper()
	for path := range material.artifacts {
		if ExpectedFileMode(path) != 0o755 {
			continue
		}
		sourcePath := filepath.Join(directory, filepath.FromSlash(path))
		if _, err := os.Lstat(sourcePath); err != nil {
			continue // test intentionally removed the file from the bundle
		}
		if err := os.Chmod(sourcePath, 0o755); err != nil {
			t.Fatalf("chmod source artifact: %v", err)
		}
	}
}

// sortedFileEntries converts the file map into deterministic tar entries.
func sortedFileEntries(files map[string][]byte) []tarTestEntry {
	paths := make([]string, 0, len(files))
	for path := range files {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	entries := make([]tarTestEntry, 0, len(paths))
	for _, path := range paths {
		entries = append(entries, tarTestEntry{name: path, data: files[path], mode: 0o644})
	}
	return entries
}

// tarTestEntry is one entry for the raw tar.gz test writer.
type tarTestEntry struct {
	name     string
	data     []byte
	mode     int64
	typeflag byte
	linkname string
}

// writeRawTarGz writes tar entries verbatim (used for malicious archives).
func writeRawTarGz(t *testing.T, path string, entries []tarTestEntry) {
	t.Helper()
	var buffer bytes.Buffer
	gzipWriter := gzip.NewWriter(&buffer)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		mode := entry.mode
		if mode == 0 {
			mode = 0o644
		}
		header := &tar.Header{
			Name:     entry.name,
			Mode:     mode,
			Size:     int64(len(entry.data)),
			Typeflag: typeflag,
			Linkname: entry.linkname,
		}
		if typeflag != tar.TypeReg && typeflag != tar.TypeRegA {
			header.Size = 0
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatalf("write tar header %q: %v", entry.name, err)
		}
		if header.Size > 0 {
			if _, err := tarWriter.Write(entry.data); err != nil {
				t.Fatalf("write tar body %q: %v", entry.name, err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatalf("close tar writer: %v", err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatalf("close gzip writer: %v", err)
	}
	if err := os.WriteFile(path, buffer.Bytes(), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
}

// writeTestFile writes a file with parents.
func writeTestFile(t *testing.T, path string, data []byte, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// testSLHVerifier is an injected fake SLH-DSA verifier.
type testSLHVerifier struct {
	publicKeySize int
	accept        bool
	wantSignature []byte
	wantMessage   []byte
	gotMessage    []byte
	calls         int
}

func (verifier *testSLHVerifier) Verify(publicKey, message, signature []byte) bool {
	verifier.calls++
	verifier.gotMessage = append([]byte(nil), message...)
	if !verifier.accept {
		return false
	}
	if verifier.wantSignature != nil && !bytes.Equal(signature, verifier.wantSignature) {
		return false
	}
	if verifier.wantMessage != nil && !bytes.Equal(message, verifier.wantMessage) {
		return false
	}
	return true
}

func (verifier *testSLHVerifier) PublicKeySize() int { return verifier.publicKeySize }

// attachHybrid adds a valid post-quantum hybrid envelope to material and wires
// the matching public keys/verifier into config.
func attachHybrid(t *testing.T, material *bundleMaterial, config *Config) *testSLHVerifier {
	t.Helper()
	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("generate ML-DSA-87 key: %v", err)
	}
	t.Cleanup(mlPrivate.Zeroize)
	slhSignature := bytes.Repeat([]byte{0x5a}, pqc.MaxSLHDSASHAKE256sSignatureSize)
	slhPublicKey := bytes.Repeat([]byte{0x11}, pqc.SLHDSASHAKE256sPublicKeySize)
	mlSignature, err := pqc.Sign(mlPrivate, pqc.DomainReleaseManifest, material.canonical)
	if err != nil {
		t.Fatalf("ML-DSA-87 sign: %v", err)
	}
	envelope, err := pqc.NewHybridEnvelope(pqc.DomainReleaseManifest, mlSignature, slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	material.files[HybridEnvelopeFileName] = encoded
	canonicalMessage := append([]byte(pqc.DomainReleaseManifest), material.canonical...)
	verifier := &testSLHVerifier{
		publicKeySize: len(slhPublicKey),
		accept:        true,
		wantSignature: slhSignature,
		wantMessage:   canonicalMessage,
	}
	config.HybridMLDSAPublicKey = mlPublic
	config.HybridSLHDSAPublicKey = slhPublicKey
	config.HybridVerifier = verifier
	return verifier
}

// newHybridTestUpdater creates an updater whose config trusts the hybrid
// material built by attachHybrid. The signer must be the same signer that
// signed material (it becomes the pinned release anchor).
func newHybridTestUpdater(t *testing.T, material *bundleMaterial, signer *testSigner, requireHybrid bool) (*Updater, *testSigner) {
	t.Helper()
	config := Config{
		RootDir:                t.TempDir(),
		PinnedReleasePublicKey: signer.publicKey(),
		Now:                    testFixedTime,
		RequireHybrid:          requireHybrid,
	}
	attachHybrid(t, material, &config)
	updater, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return updater, signer
}

// stageAndVerify stages and verifies a bundle directory source.
func stageAndVerify(t *testing.T, updater *Updater, material *bundleMaterial, options VerifyOptions) (*VerifiedRelease, error) {
	t.Helper()
	staged, err := updater.Stage(DirectorySource(material.writeDir(t)))
	if err != nil {
		return nil, err
	}
	verified, err := updater.Verify(staged, options)
	if err != nil {
		_ = updater.Discard(staged)
		return nil, err
	}
	return verified, nil
}

// installMaterial stages, verifies and commits a bundle material.
func installMaterial(t *testing.T, updater *Updater, material *bundleMaterial, options VerifyOptions) (*InstallResult, error) {
	t.Helper()
	return updater.Install(DirectorySource(material.writeDir(t)), options)
}

// resignMaterial re-signs the manifest after a test mutation of the envelope and
// re-renders the manifest file. The checksums file and artifact map are left
// untouched so tests can construct independent mismatch cases.
func resignMaterial(t *testing.T, signer *testSigner, material *bundleMaterial, mutate func(*releaseManifestEnvelope)) {
	t.Helper()
	envelope := material.envelope
	if mutate != nil {
		mutate(&envelope)
	}
	canonical, err := canonicalManifestBytes(envelope)
	if err != nil {
		t.Fatalf("canonical manifest: %v", err)
	}
	signed := append([]byte(ReleaseManifestDomain), canonical...)
	document := signedReleaseManifest{
		Envelope:  envelope,
		Signer:    fmt.Sprintf("ed25519:%x", signer.publicKey()[:8]),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer.priv, signed)),
	}
	manifestJSON, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	material.envelope = envelope
	material.canonical = canonical
	material.document = document
	material.files[ManifestFileName] = append(manifestJSON, '\n')
}

// createSlotDirectory creates the release slot directory for version (used to
// simulate already installed releases in slot/anti-rollback tests).
func createSlotDirectory(t *testing.T, updater *Updater, version Version) {
	t.Helper()
	if err := os.MkdirAll(updater.SlotPath(version), 0o755); err != nil {
		t.Fatalf("create slot directory: %v", err)
	}
}
