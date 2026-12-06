package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Exported release-manifest aliases for the A/B bundle release tooling. The
// verification code in this package stays authoritative; these names simply
// allow the offline bundle builder (control/internal/updater/bundletool) to
// construct exactly the documents Verify accepts.
type (
	// ReleaseArtifact is one signed artifact digest record.
	ReleaseArtifact = releaseArtifact
	// ReleaseManifestEnvelope is the canonical signed release manifest.
	ReleaseManifestEnvelope = releaseManifestEnvelope
	// SignedReleaseManifest is the signed manifest document.
	SignedReleaseManifest = signedReleaseManifest
)

// ErrReleaseBuild reports A/B bundle construction failures.
var ErrReleaseBuild = errors.New("updater: A/B bundle build failed")

// BuildReleaseArtifacts computes the signed artifact map for the allowlisted
// release-tree files below releaseTree.
func BuildReleaseArtifacts(releaseTree string) (map[string]ReleaseArtifact, error) {
	if strings.TrimSpace(releaseTree) == "" {
		return nil, fmt.Errorf("%w: empty release tree", ErrReleaseBuild)
	}
	artifacts := make(map[string]ReleaseArtifact, len(payloadArtifactPaths))
	for _, relative := range payloadArtifactPaths {
		path := filepath.Join(releaseTree, filepath.FromSlash(relative))
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact %s: %v", ErrReleaseBuild, relative, err)
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: artifact %s is not a regular file", ErrReleaseBuild, relative)
		}
		if err := checkFileBounds(relative, info.Size()); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrReleaseBuild, err)
		}
		digest, size, err := sha256FileInfo(path)
		if err != nil {
			return nil, fmt.Errorf("%w: artifact %s: %v", ErrReleaseBuild, relative, err)
		}
		artifacts[relative] = ReleaseArtifact{SHA256: digest, Size: size}
	}
	return artifacts, nil
}

// BuildReleaseManifestEnvelope assembles the manifest envelope for version.
func BuildReleaseManifestEnvelope(version Version, createdAt time.Time, artifacts map[string]ReleaseArtifact) (ReleaseManifestEnvelope, error) {
	if len(artifacts) != len(payloadArtifactPaths) {
		return ReleaseManifestEnvelope{}, fmt.Errorf("%w: expected %d artifacts, got %d", ErrReleaseBuild, len(payloadArtifactPaths), len(artifacts))
	}
	for _, required := range payloadArtifactPaths {
		if _, ok := artifacts[required]; !ok {
			return ReleaseManifestEnvelope{}, fmt.Errorf("%w: artifact %q missing", ErrReleaseBuild, required)
		}
	}
	if createdAt.IsZero() {
		return ReleaseManifestEnvelope{}, fmt.Errorf("%w: created_at is required", ErrReleaseBuild)
	}
	return ReleaseManifestEnvelope{
		Schema:     ReleaseManifestSchema,
		Product:    ReleaseManifestProduct,
		Version:    version.String(),
		Channel:    ChannelForVersion(version),
		CreatedAt:  createdAt.UTC(),
		Toolchains: expectedReleaseToolchains(),
		Artifacts:  artifacts,
	}, nil
}

// SignReleaseManifest signs the canonical manifest envelope with the offline
// release key and returns the signed document and its canonical bytes.
func SignReleaseManifest(envelope ReleaseManifestEnvelope, signer ed25519.PrivateKey) (SignedReleaseManifest, []byte, error) {
	if len(signer) != ed25519.PrivateKeySize {
		return SignedReleaseManifest{}, nil, fmt.Errorf("%w: release private key must be %d bytes", ErrReleaseBuild, ed25519.PrivateKeySize)
	}
	canonical, err := canonicalManifestBytes(envelope)
	if err != nil {
		return SignedReleaseManifest{}, nil, fmt.Errorf("%w: canonicalize manifest: %v", ErrReleaseBuild, err)
	}
	signed := make([]byte, 0, len(ReleaseManifestDomain)+len(canonical))
	signed = append(signed, ReleaseManifestDomain...)
	signed = append(signed, canonical...)
	publicKey := signer.Public().(ed25519.PublicKey)
	document := SignedReleaseManifest{
		Envelope:  envelope,
		Signer:    fmt.Sprintf("ed25519:%x", publicKey[:8]),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, signed)),
	}
	return document, canonical, nil
}

// EncodeSignedReleaseManifest renders the human-readable manifest file that is
// shipped inside the bundle (the signature covers the canonical envelope, not
// this formatting).
func EncodeSignedReleaseManifest(document SignedReleaseManifest) ([]byte, error) {
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("%w: encode manifest: %v", ErrReleaseBuild, err)
	}
	return append(encoded, '\n'), nil
}

// RenderSHA256SUMS renders the strict sha256sum file for the signed artifacts.
func RenderSHA256SUMS(artifacts map[string]ReleaseArtifact) ([]byte, error) {
	paths := make([]string, 0, len(artifacts))
	for path := range artifacts {
		paths = append(paths, path)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: empty artifact set", ErrReleaseBuild)
	}
	// Deterministic order independent of map iteration.
	for left := 0; left < len(paths); left++ {
		for right := left + 1; right < len(paths); right++ {
			if paths[right] < paths[left] {
				paths[left], paths[right] = paths[right], paths[left]
			}
		}
	}
	var builder strings.Builder
	for _, path := range paths {
		artifact := artifacts[path]
		if err := validateSHA256Hex(artifact.SHA256); err != nil {
			return nil, fmt.Errorf("%w: artifact %q: %v", ErrReleaseBuild, path, err)
		}
		fmt.Fprintf(&builder, "%s  %s\n", artifact.SHA256, path)
	}
	return []byte(builder.String()), nil
}

// WriteABBundleDirectory assembles a complete, signed A/B bundle directory from
// an existing release tree. The output contains exactly the bundle allowlist:
// VERSION, release-manifest.signed.json, SHA256SUMS and the five payload
// artifacts below bin/, libexec/ and lib/gedefense/. File modes are explicit and
// content is deterministic.
// WriteABBundleDirectory assembles one bundle directory with a legacy-Ed25519
// signed release manifest (byte-compatible legacy mode; no hybrid envelope).
func WriteABBundleDirectory(releaseTree, bundleDirectory string, version Version, createdAt time.Time, signer ed25519.PrivateKey) error {
	return writeABBundleDirectory(releaseTree, bundleDirectory, version, createdAt, signer, nil)
}

// WriteABBundleDirectoryWithHybrid assembles one bundle directory and, when
// hybrid is non-nil, adds the post-quantum hybrid envelope over the exact
// canonical release-manifest bytes (release-manifest.pqc.json). The legacy
// Ed25519 manifest signature is still written because the dual-verify window
// requires both during the migration; the hybrid envelope is independently
// enforced by the updater whenever the registry policy requires it.
func WriteABBundleDirectoryWithHybrid(releaseTree, bundleDirectory string, version Version, createdAt time.Time, signer ed25519.PrivateKey, hybrid *HybridReleaseSigner) error {
	if hybrid != nil {
		if _, err := hybrid.KeyID(); err != nil {
			return err
		}
	}
	return writeABBundleDirectory(releaseTree, bundleDirectory, version, createdAt, signer, hybrid)
}

func writeABBundleDirectory(releaseTree, bundleDirectory string, version Version, createdAt time.Time, signer ed25519.PrivateKey, hybrid *HybridReleaseSigner) error {
	if strings.TrimSpace(releaseTree) == "" || strings.TrimSpace(bundleDirectory) == "" {
		return fmt.Errorf("%w: release tree and bundle directory are required", ErrReleaseBuild)
	}
	releaseTree = filepath.Clean(releaseTree)
	bundleDirectory = filepath.Clean(bundleDirectory)
	if releaseTree == bundleDirectory || isPathWithin(releaseTree, bundleDirectory) {
		return fmt.Errorf("%w: bundle directory must not be inside the release tree", ErrReleaseBuild)
	}
	if len(signer) != ed25519.PrivateKeySize {
		return fmt.Errorf("%w: release private key must be %d bytes", ErrReleaseBuild, ed25519.PrivateKeySize)
	}
	if info, err := os.Lstat(releaseTree); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: release tree must be a real directory", ErrReleaseBuild)
	}
	versionRaw, err := readBoundedRegularFile(filepath.Join(releaseTree, VersionFileName), MaxVersionFileBytes)
	if err != nil {
		// Release slots carry VERSION below share/ (see the installer release
		// layout); the bundle stores it at its root.
		versionRaw, err = readBoundedRegularFile(filepath.Join(releaseTree, "share", VersionFileName), MaxVersionFileBytes)
	}
	if err != nil {
		return fmt.Errorf("%w: release tree VERSION: %v", ErrReleaseBuild, err)
	}
	treeVersionText, err := parseVersionFile(versionRaw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrReleaseBuild, err)
	}
	if treeVersionText != version.String() {
		return fmt.Errorf("%w: --version %q does not match release tree VERSION %q", ErrReleaseBuild, version.String(), treeVersionText)
	}
	artifacts, err := BuildReleaseArtifacts(releaseTree)
	if err != nil {
		return err
	}
	envelope, err := BuildReleaseManifestEnvelope(version, createdAt, artifacts)
	if err != nil {
		return err
	}
	document, canonical, err := SignReleaseManifest(envelope, signer)
	if err != nil {
		return err
	}
	manifestBytes, err := EncodeSignedReleaseManifest(document)
	if err != nil {
		return err
	}
	checksumBytes, err := RenderSHA256SUMS(artifacts)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(bundleDirectory, 0o755); err != nil {
		return fmt.Errorf("%w: create bundle directory: %v", ErrReleaseBuild, err)
	}
	// The bundle directory must be freshly assembled; a pre-existing unknown
	// file could end up in an archive and trip the strict extractor.
	entries, err := os.ReadDir(bundleDirectory)
	if err != nil {
		return fmt.Errorf("%w: inspect bundle directory: %v", ErrReleaseBuild, err)
	}
	if len(entries) != 0 {
		return fmt.Errorf("%w: bundle directory is not empty", ErrReleaseBuild)
	}
	for _, relative := range payloadArtifactPaths {
		sourcePath := filepath.Join(releaseTree, filepath.FromSlash(relative))
		destinationPath := filepath.Join(bundleDirectory, filepath.FromSlash(relative))
		if err := copyReleaseFile(sourcePath, destinationPath, ExpectedFileMode(relative)); err != nil {
			return err
		}
	}
	if err := writeReleaseFile(filepath.Join(bundleDirectory, VersionFileName), []byte(version.String()+"\n"), 0o644); err != nil {
		return err
	}
	if err := writeReleaseFile(filepath.Join(bundleDirectory, ManifestFileName), manifestBytes, 0o644); err != nil {
		return err
	}
	if err := writeReleaseFile(filepath.Join(bundleDirectory, ChecksumsFileName), checksumBytes, 0o644); err != nil {
		return err
	}
	if hybrid != nil {
		envelopeJSON, signErr := hybrid.SignManifest(canonical)
		if signErr != nil {
			return signErr
		}
		if err := writeReleaseFile(filepath.Join(bundleDirectory, HybridEnvelopeJSONFileName), envelopeJSON, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// copyReleaseFile copies one regular release artifact with explicit mode.
func copyReleaseFile(sourcePath, destinationPath string, mode os.FileMode) error {
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrReleaseBuild, sourcePath, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is not a regular file", ErrReleaseBuild, sourcePath)
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrReleaseBuild, sourcePath, err)
	}
	defer source.Close()
	if err := os.MkdirAll(filepath.Dir(destinationPath), 0o755); err != nil {
		return fmt.Errorf("%w: create %s: %v", ErrReleaseBuild, filepath.Dir(destinationPath), err)
	}
	destination, err := os.OpenFile(destinationPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("%w: create %s: %v", ErrReleaseBuild, destinationPath, err)
	}
	if _, err := io.Copy(destination, source); err != nil {
		_ = destination.Close()
		return fmt.Errorf("%w: copy %s: %v", ErrReleaseBuild, sourcePath, err)
	}
	if err := destination.Chmod(mode); err != nil {
		_ = destination.Close()
		return fmt.Errorf("%w: chmod %s: %v", ErrReleaseBuild, destinationPath, err)
	}
	if err := destination.Sync(); err != nil {
		_ = destination.Close()
		return fmt.Errorf("%w: fsync %s: %v", ErrReleaseBuild, destinationPath, err)
	}
	return destination.Close()
}

// writeReleaseFile writes one bundle metadata file with explicit mode.
func writeReleaseFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("%w: create %s: %v", ErrReleaseBuild, filepath.Dir(path), err)
	}
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("%w: create %s: %v", ErrReleaseBuild, path, err)
	}
	if _, err := handle.Write(data); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: write %s: %v", ErrReleaseBuild, path, err)
	}
	if err := handle.Chmod(mode); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: chmod %s: %v", ErrReleaseBuild, path, err)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: fsync %s: %v", ErrReleaseBuild, path, err)
	}
	return handle.Close()
}

// sha256FileInfo streams a regular file into SHA-256 and returns digest and size.
func sha256FileInfo(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", 0, errors.New("not a regular file")
	}
	handle, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer handle.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(handle, MaxBundleBytes+1))
	if err != nil {
		return "", 0, err
	}
	if written != info.Size() {
		return "", 0, errors.New("file changed size while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}
