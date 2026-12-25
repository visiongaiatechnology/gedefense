// Package updater is the security core of the native, serverless A/B offline
// updater of GeDefense. It verifies signed release bundles, extracts them into a
// versioned release slot, swaps the current/previous slot symlinks atomically,
// evaluates the post-swap health gate and manages the XDR self-guard update
// window marker.
//
// This package is deliberately free of systemd, HTTP, gateway, CLI and UI code:
// the privileged worker unit and the authenticated upload path are later
// integration layers. Every operation is bounded, fail-closed and unit tested
// against malicious bundles (path traversal, symlink/hardlink/device entries,
// duplicate entries, oversized files, compression bombs, tampered manifests,
// invalid signatures and downgrade attempts).
//
// Trust model (B1 layer):
//   - A release bundle is only trusted after its signed release manifest has
//     been verified against a pinned Ed25519 release anchor (never a
//     caller-chosen key) and, when present/required, against the post-quantum
//     hybrid envelope (ML-DSA-87 + SLH-DSA-SHAKE-256s).
//   - Bundle content is extracted without following links and without ever
//     writing outside the configured releases directory.
//   - Version monotonicity is enforced against the installed slot; downgrades
//     are rejected unless the caller explicitly opts in and supplies an audit
//     hook.
//   - The health gate never fails open: missing health data, poll errors or a
//     timeout produce a rollback decision.
package updater

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// Default filesystem layout. The legacy installer layout is reused so the A/B
// updater and the existing release tree stay compatible:
//
//	<RootDir>/releases/<version>/...   immutable release slot
//	<RootDir>/current -> releases/<version>
//	<RootDir>/previous -> releases/<version>
const (
	// DefaultRootDir is the production base directory.
	DefaultRootDir = "/opt/vgt/gedefense"
	// DefaultRunDir is the runtime directory that holds the update window
	// marker (root-owned 0600, no secrets).
	DefaultRunDir = "/run/vgt-gedefense"

	// ManifestFileName is the legacy Ed25519-signed manifest inside a bundle.
	ManifestFileName = "release-manifest.signed.json"
	// ChecksumsFileName is the sha256sum-format checksum file of the bundle.
	ChecksumsFileName = "SHA256SUMS"
	// VersionFileName carries the release version inside the bundle.
	VersionFileName = "VERSION"
	// HybridEnvelopeFileName is the optional post-quantum hybrid envelope for
	// the canonical release manifest.
	HybridEnvelopeFileName = "release-manifest.pqc.bin"
	// HybridEnvelopeJSONFileName is the optional JSON wrapper variant with a
	// single base64-encoded envelope field.
	HybridEnvelopeJSONFileName = "release-manifest.pqc.json"

	// ReleaseManifestDomain is the legacy Ed25519 domain of release manifests.
	// It is deliberately duplicated from control/release_manifest.go (that file
	// is package main and must not be modified) and is verified by tests.
	ReleaseManifestDomain = "VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"
	// ReleaseManifestSchema and ReleaseManifestProduct pin the manifest format.
	ReleaseManifestSchema  = "vgt.gedefense.release.v1"
	ReleaseManifestProduct = "VGT GeDefense"

	// MaxSignedManifestBytes bounds the signed manifest file (same boundary as
	// the existing release verifier).
	MaxSignedManifestBytes = 8 << 20
	// MaxArtifactBytes bounds one payload artifact.
	MaxArtifactBytes = 256 << 20
	// MaxBundleBytes bounds the uncompressed bundle size.
	MaxBundleBytes = 1 << 30
	// MaxBundleFiles bounds the number of files in a bundle.
	MaxBundleFiles = 64
	// MaxCompressionRatio bounds the gzip expansion ratio of a tar.gz bundle.
	MaxCompressionRatio int64 = 100
	// MaxHybridEnvelopeJSONBytes bounds the optional JSON-wrapper envelope file.
	MaxHybridEnvelopeJSONBytes = 128 << 10
	// MaxChecksumsBytes bounds SHA256SUMS (a few hundred bytes in practice).
	MaxChecksumsBytes = 64 << 10
	// MaxVersionFileBytes bounds VERSION.
	MaxVersionFileBytes = 128
	// MaxManifestClockSkew bounds how far in the future a manifest timestamp
	// may lie before it is considered invalid (clock-safety bound).
	MaxManifestClockSkew = 24 * time.Hour
)

// Build-time release trust pins (V6.4.0, task 28).
//
// The security invariant is that the privileged updater NEVER accepts an
// Ed25519 release key supplied by a bundle, API call or runtime environment.
// Trust is compiled into both release binaries exclusively through these vars;
// release builds set them synchronously via -ldflags -X (see the Makefile and
// scripts/release-public-key-hex.sh). The defaults are the documented repository
// anchor from docs/security/RELEASE-KEYS.md so source builds without an explicit pin remain
// testable; an invalid build pin is a hard configuration error.
var (
	// PinnedReleasePublicKeyHex is the compile-time active release anchor
	// (64 lowercase hex characters = 32 raw Ed25519 public-key bytes).
	PinnedReleasePublicKeyHex = "e011a96c7c6ab4f6b0d8c80edcb414c0593d675c2fb65494cffe7f53ac621b6e"
	// PinnedReleaseOverlapPublicKeyHex is the optional compile-time rotation
	// overlap anchor. Empty disables overlap verification; a non-empty value must
	// be exactly 64 lowercase hex characters and differ from the active key.
	PinnedReleaseOverlapPublicKeyHex = ""
)

// payloadArtifactPaths is the exact set of release-tree-relative payload files
// accepted in a v1 bundle. Note: unlike the flat staging manifest used by the
// legacy installer (`gedefense-control`, ...), an A/B bundle manifest keys its
// artifacts by these tree-relative paths; the bundle must be produced by the
// A/B release tooling accordingly (see docs/UPDATER.md).
var payloadArtifactPaths = []string{
	"bin/gedefense-control",
	"bin/gedefense-access",
	"libexec/gedefense-core",
	"libexec/gedefense-cell-helper",
	"lib/gedefense/gedefense-ebpf",
}

// allowedBundleDirectories are the only directory entries tolerated in a bundle
// (tar directory headers or directory-bundle entries).
var allowedBundleDirectories = map[string]bool{
	"bin":           true,
	"libexec":       true,
	"lib":           true,
	"lib/gedefense": true,
}

// allowedBundleMetadataFiles are the fixed bundle metadata files. They are
// copied/extracted like payload files but are not listed in the signed artifact
// map.
var allowedBundleMetadataFiles = map[string]bool{
	ManifestFileName:           true,
	ChecksumsFileName:          true,
	VersionFileName:            true,
	HybridEnvelopeFileName:     true,
	HybridEnvelopeJSONFileName: true,
}

var (
	// ErrConfig reports an invalid updater configuration.
	ErrConfig = errors.New("updater: invalid configuration")
	// ErrUnsafeBundle reports a bundle path/entry that violates the spec.
	ErrUnsafeBundle = errors.New("updater: unsafe or non-canonical bundle entry")
	// ErrBundleEntryRejected reports a rejected tar entry type.
	ErrBundleEntryRejected = errors.New("updater: rejected bundle entry type")
	// ErrBundleLimit reports a bundle size/file/ratio limit violation.
	ErrBundleLimit = errors.New("updater: bundle limit exceeded")
	// ErrMissingBundleFile reports a missing required bundle file.
	ErrMissingBundleFile = errors.New("updater: required bundle file missing")
	// ErrUnexpectedBundleFile reports a file that is not part of the spec.
	ErrUnexpectedBundleFile = errors.New("updater: unexpected bundle file")
	// ErrBundleSource reports a missing/unusable bundle source.
	ErrBundleSource = errors.New("updater: unusable bundle source")
	// ErrStaging reports staging directory handling failures.
	ErrStaging = errors.New("updater: staging failure")
	// ErrSlot reports release slot/symlink handling failures.
	ErrSlot = errors.New("updater: release slot failure")
	// ErrNoCurrentSlot reports that no current release slot is installed.
	ErrNoCurrentSlot = errors.New("updater: no current release slot")
	// ErrNoPreviousSlot reports that no previous release slot is installed.
	ErrNoPreviousSlot = errors.New("updater: no previous release slot")
	// ErrSlotExists reports that the target release slot already exists.
	ErrSlotExists = errors.New("updater: release slot already exists")
	// ErrUnsafeSlotPath reports a slot path/symlink outside the managed root.
	ErrUnsafeSlotPath = errors.New("updater: unsafe release slot path")
)

// prepareRoot creates and validates the managed directory layout. Every managed
// path must be a real directory (no symlinks) so the updater can never be
// redirected outside its root by a pre-existing link.
func (updater *Updater) prepareRoot() error {
	if err := os.MkdirAll(updater.releasesDir, 0o755); err != nil {
		return fmt.Errorf("%w: create releases directory: %v", ErrSlot, err)
	}
	for _, path := range []string{updater.rootDir, updater.releasesDir} {
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("%w: inspect %s: %v", ErrSlot, path, err)
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s must be a real directory, not a symlink", ErrUnsafeSlotPath, path)
		}
	}
	return nil
}

// RootDir returns the configured base directory.
func (updater *Updater) RootDir() string { return updater.rootDir }

// ReleasesDir returns the configured releases directory.
func (updater *Updater) ReleasesDir() string { return updater.releasesDir }

// Config returns a copy of the normalized configuration.
func (updater *Updater) Config() Config { return updater.config }

// SourceKind distinguishes the two supported bundle staging forms.
type SourceKind string

const (
	// SourceDirectory is an unpacked staging directory bundle.
	SourceDirectory SourceKind = "directory"
	// SourceTarGz is a gzip-compressed tar bundle.
	SourceTarGz SourceKind = "tar.gz"
)

// BundleSource identifies where a bundle is staged.
type BundleSource struct {
	Path string
	Kind SourceKind
}

// DirectorySource returns a directory bundle source.
func DirectorySource(path string) BundleSource {
	return BundleSource{Path: path, Kind: SourceDirectory}
}

// TarGzSource returns a tar.gz bundle source.
func TarGzSource(path string) BundleSource {
	return BundleSource{Path: path, Kind: SourceTarGz}
}

// DetectSource inspects path and derives the bundle source kind: a directory is
// a directory bundle, a regular file with a .tar.gz/.tgz suffix is a tar.gz
// bundle. Symlinks and special files are rejected.
func DetectSource(path string) (BundleSource, error) {
	if strings.TrimSpace(path) == "" {
		return BundleSource{}, fmt.Errorf("%w: empty path", ErrBundleSource)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return BundleSource{}, fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return BundleSource{}, fmt.Errorf("%w: bundle source must not be a symlink", ErrBundleSource)
	}
	if info.IsDir() {
		return DirectorySource(path), nil
	}
	if !info.Mode().IsRegular() {
		return BundleSource{}, fmt.Errorf("%w: bundle source must be a directory or regular file", ErrBundleSource)
	}
	lower := strings.ToLower(path)
	if !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
		return BundleSource{}, fmt.Errorf("%w: unsupported bundle archive suffix", ErrBundleSource)
	}
	if info.Size() > MaxBundleBytes {
		return BundleSource{}, fmt.Errorf("%w: compressed bundle exceeds %d bytes", ErrBundleLimit, MaxBundleBytes)
	}
	return TarGzSource(path), nil
}

// FileRecord is one extracted bundle file with its verified metadata.
type FileRecord struct {
	Path   string
	SHA256 string
	Size   int64
	Mode   os.FileMode
}

// StagedRelease is a bundle safely extracted into a staging directory below the
// releases directory. Stage performs structural extraction only; Verify
// performs manifest/signature/checksum/anti-rollback verification on it.
type StagedRelease struct {
	Version       Version
	VersionString string
	Path          string
	Files         []FileRecord
	updater       *Updater
}

// PayloadArtifactPaths returns a copy of the exact payload artifact allowlist.
func PayloadArtifactPaths() []string {
	paths := make([]string, len(payloadArtifactPaths))
	copy(paths, payloadArtifactPaths)
	return paths
}

// IsPayloadArtifact reports whether path is one of the signed payload artifacts.
func IsPayloadArtifact(path string) bool {
	for _, artifact := range payloadArtifactPaths {
		if artifact == path {
			return true
		}
	}
	return false
}

// IsAllowedBundleFile reports whether path is one of the fixed bundle files
// (metadata or payload).
func IsAllowedBundleFile(path string) bool {
	return allowedBundleMetadataFiles[path] || IsPayloadArtifact(path)
}

// IsAllowedBundleDirectory reports whether path is an accepted parent directory.
func IsAllowedBundleDirectory(path string) bool { return allowedBundleDirectories[path] }

// ExpectedFileMode returns the explicit mode the updater sets for a bundle file:
// executables below bin/ and libexec/ are 0755, everything else is 0644.
func ExpectedFileMode(path string) os.FileMode {
	if strings.HasPrefix(path, "bin/") || strings.HasPrefix(path, "libexec/") {
		return 0o755
	}
	return 0o644
}

// MaxFileBytes returns the per-file size bound for a bundle file class.
func MaxFileBytes(path string) int64 {
	switch path {
	case ManifestFileName:
		return MaxSignedManifestBytes
	case ChecksumsFileName:
		return MaxChecksumsBytes
	case VersionFileName:
		return MaxVersionFileBytes
	case HybridEnvelopeFileName:
		return pqc.MaxHybridEnvelopeSize
	case HybridEnvelopeJSONFileName:
		return MaxHybridEnvelopeJSONBytes
	default:
		return MaxArtifactBytes
	}
}

// normalizeBundlePath validates and canonicalizes a bundle-relative path. Empty
// paths, absolute paths, backslashes, NUL/control bytes, "." and ".." components
// and empty components are rejected. The returned path always uses forward
// slashes and is cleaned.
func normalizeBundlePath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafeBundle)
	}
	if len(path) > 255 {
		return "", fmt.Errorf("%w: path exceeds 255 bytes", ErrUnsafeBundle)
	}
	if strings.HasPrefix(path, "/") || strings.HasPrefix(path, `\`) {
		return "", fmt.Errorf("%w: absolute path %q", ErrUnsafeBundle, path)
	}
	if strings.ContainsAny(path, "\\\x00") {
		return "", fmt.Errorf("%w: forbidden character in %q", ErrUnsafeBundle, path)
	}
	for index := 0; index < len(path); index++ {
		if path[index] < 0x20 || path[index] == 0x7f {
			return "", fmt.Errorf("%w: control byte in %q", ErrUnsafeBundle, path)
		}
	}
	trimmed := strings.TrimSuffix(path, "/")
	if trimmed == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafeBundle)
	}
	for _, component := range strings.Split(trimmed, "/") {
		if component == "" || component == "." || component == ".." {
			return "", fmt.Errorf("%w: non-canonical component in %q", ErrUnsafeBundle, path)
		}
	}
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if cleaned == "." || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", fmt.Errorf("%w: path escapes the bundle root: %q", ErrUnsafeBundle, path)
	}
	return cleaned, nil
}

// safeJoin joins a canonical bundle-relative path to a destination root and
// proves the result stays inside root.
func safeJoin(root, path string) (string, error) {
	cleaned, err := normalizeBundlePath(path)
	if err != nil {
		return "", err
	}
	destination := filepath.Join(root, filepath.FromSlash(cleaned))
	relative, err := filepath.Rel(root, destination)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: path escapes destination root: %q", ErrUnsafeBundle, path)
	}
	return destination, nil
}

// pinnedReleasePublicKeyFromHex parses the raw 32-byte Ed25519 release key.
func pinnedReleasePublicKeyFromHex(value string) (ed25519.PublicKey, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(value))
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: release public key must be %d raw bytes in hex", ErrConfig, ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// randomSuffix returns a short cryptographically random hex suffix for staging
// directory names.
func randomSuffix() (string, error) {
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("%w: random suffix: %v", ErrStaging, err)
	}
	return hex.EncodeToString(raw), nil
}

// SecureBundlePath resolves one staged bundle child without following a symlink in any
// component and without a lexical-only containment decision (FIND-016).
//
// The root and the parent directory are resolved with EvalSymlinks, the resolved parent must
// remain inside the resolved root, and the final node must be a regular non-symlink file.
// The caller still opens the returned path; DetectSource repeats the final Lstat and rejects a
// changed node, which keeps the remaining race window read-only and fail-closed.
func SecureBundlePath(root, relative string) (string, error) {
	if root == "" || relative == "" {
		return "", errors.New("bundle root and relative path are required")
	}
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("%w: staged root: %v", ErrBundleSource, err)
	}
	resolvedRoot, err = filepath.Abs(resolvedRoot)
	if err != nil {
		return "", fmt.Errorf("%w: staged root: %v", ErrBundleSource, err)
	}
	rootInfo, err := os.Lstat(resolvedRoot)
	if err != nil || !rootInfo.IsDir() || rootInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: staged root is not a real directory", ErrBundleSource)
	}
	candidate := filepath.Join(resolvedRoot, filepath.Clean(filepath.FromSlash(relative)))
	parent, err := filepath.EvalSymlinks(filepath.Dir(candidate))
	if err != nil {
		return "", fmt.Errorf("%w: bundle parent: %v", ErrBundleSource, err)
	}
	resolved := filepath.Join(parent, filepath.Base(candidate))
	if !bundlePathWithin(resolvedRoot, resolved) {
		return "", fmt.Errorf("%w: bundle path escapes the staged directory", ErrBundleSource)
	}
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("%w: bundle path: %v", ErrBundleSource, err)
	}
	// A/B bundles are directories by contract (DetectSource inspects them);
	// regular files (flat tarballs) are the other supported shape. Symlinks,
	// FIFOs, sockets and devices are never accepted.
	if info.Mode()&os.ModeSymlink != 0 || !(info.Mode().IsRegular() || info.IsDir()) {
		return "", fmt.Errorf("%w: bundle path is not a regular file or directory", ErrBundleSource)
	}
	return resolved, nil
}

func bundlePathWithin(root, candidate string) bool {
	relative, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)))
}
