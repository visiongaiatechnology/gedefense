package updater

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuditEventKind classifies security-relevant updater decisions for the audit
// hook. The hook is supplied by the caller (B/C worker) so the core package
// stays free of logging/transport concerns.
type AuditEventKind string

const (
	// AuditEventDowngradeApproved is emitted when an explicit downgrade is
	// approved through VerifyOptions.AllowDowngrade.
	AuditEventDowngradeApproved AuditEventKind = "downgrade_approved"
)

// AuditEvent is one security-relevant decision passed to the audit hook.
type AuditEvent struct {
	Kind             AuditEventKind
	Version          string
	InstalledVersion string
	ManifestSHA256   string
	At               time.Time
}

// VerifyOptions controls optional verification behaviour. The defaults are the
// production-safe values: downgrades are rejected and no audit hook is
// required.
type VerifyOptions struct {
	// AllowDowngrade permits installing a version that is not strictly newer
	// than the installed release. It requires an AuditHook; without one the
	// verification fails closed. This is the explicit recovery path only.
	AllowDowngrade bool
	// AuditHook receives the downgrade decision. A hook error aborts the
	// verification (fail closed).
	AuditHook func(AuditEvent) error
}

// VerifiedArtifact is one verified payload artifact of a release.
type VerifiedArtifact struct {
	Path   string
	SHA256 string
	Size   int64
}

// VerifiedRelease is the result of Verify: the signed manifest of a staged
// release whose signatures, checksums and version monotonicity have been
// checked. It is required input for Commit.
type VerifiedRelease struct {
	Version          Version
	VersionString    string
	Channel          string
	Signer           string
	ManifestSHA256   string
	HybridVerified   bool
	DowngradeAllowed bool
	CreatedAt        time.Time
	Artifacts        []VerifiedArtifact
	Staged           *StagedRelease

	manifest signedReleaseManifest
	updater  *Updater
}

// Verify checks a staged release against the pinned release anchor, the
// optional post-quantum hybrid envelope, both checksum representations and the
// installed release version. It never mutates the staging directory.
func (updater *Updater) Verify(staged *StagedRelease, options VerifyOptions) (*VerifiedRelease, error) {
	if staged == nil {
		return nil, fmt.Errorf("%w: nil staged release", ErrStaging)
	}
	if staged.updater != updater {
		return nil, fmt.Errorf("%w: staged release belongs to a different updater", ErrStaging)
	}
	if !isPathWithin(updater.releasesDir, staged.Path) {
		return nil, fmt.Errorf("%w: staged path outside the releases directory", ErrUnsafeSlotPath)
	}
	operationTime := updater.config.Now().UTC()

	files, err := collectStagedFileRecords(staged.Path)
	if err != nil {
		return nil, err
	}
	if err := requireStagedFileSet(files); err != nil {
		return nil, err
	}
	// Compare the fresh inventory against the inventory captured by Stage so a
	// modification between Stage and Verify is detected before any manifest
	// interpretation.
	recordedFiles := make(map[string]FileRecord, len(staged.Files))
	for _, record := range staged.Files {
		recordedFiles[record.Path] = record
	}
	if len(files) != len(staged.Files) {
		return nil, fmt.Errorf("%w: staged file set changed after staging", ErrArtifactHashMismatch)
	}
	for _, record := range files {
		recorded, ok := recordedFiles[record.Path]
		if !ok || recorded.SHA256 != record.SHA256 || recorded.Size != record.Size {
			return nil, fmt.Errorf("%w: %q changed after staging", ErrArtifactHashMismatch, record.Path)
		}
	}

	manifestRaw, err := readBoundedRegularFile(filepath.Join(staged.Path, ManifestFileName), MaxSignedManifestBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrMissingBundleFile, ManifestFileName, err)
	}
	checksumsRaw, err := readBoundedRegularFile(filepath.Join(staged.Path, ChecksumsFileName), MaxChecksumsBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrMissingBundleFile, ChecksumsFileName, err)
	}
	versionRaw, err := readBoundedRegularFile(filepath.Join(staged.Path, VersionFileName), MaxVersionFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrMissingBundleFile, VersionFileName, err)
	}
	versionText, err := parseVersionFile(versionRaw)
	if err != nil {
		return nil, err
	}
	if versionText != staged.VersionString {
		return nil, fmt.Errorf("%w: staged VERSION changed after staging", ErrManifestVersion)
	}

	document, err := decodeSignedReleaseManifest(manifestRaw)
	if err != nil {
		return nil, err
	}
	if err := validateManifestEnvelope(document, staged.Version, operationTime); err != nil {
		return nil, err
	}
	canonical, err := canonicalManifestBytes(document.Envelope)
	if err != nil {
		return nil, fmt.Errorf("%w: canonicalize manifest: %v", ErrManifestInvalid, err)
	}
	if err := updater.verifyEd25519Signature(document, canonical); err != nil {
		return nil, err
	}
	hybridVerified, err := updater.verifyHybridEnvelope(staged.Path, canonical)
	if err != nil {
		return nil, err
	}

	checksums, err := parseChecksums(checksumsRaw)
	if err != nil {
		return nil, err
	}
	artifacts, err := verifyArtifacts(staged.Path, files, document.Envelope.Artifacts, checksums)
	if err != nil {
		return nil, err
	}
	downgradeAllowed, err := updater.enforceVersionMonotonicity(staged.Version, document, canonical, options, operationTime)
	if err != nil {
		return nil, err
	}

	return &VerifiedRelease{
		Version:          staged.Version,
		VersionString:    staged.VersionString,
		Channel:          document.Envelope.Channel,
		Signer:           document.Signer,
		ManifestSHA256:   manifestDigest(manifestRaw),
		HybridVerified:   hybridVerified,
		DowngradeAllowed: downgradeAllowed,
		CreatedAt:        document.Envelope.CreatedAt,
		Artifacts:        artifacts,
		Staged:           staged,
		manifest:         document,
		updater:          updater,
	}, nil
}

// collectStagedFileRecords walks a staging directory and builds the strict file
// inventory (regular files only, allowlisted paths only).
func collectStagedFileRecords(stagingDirectory string) ([]FileRecord, error) {
	records := make([]FileRecord, 0, MaxBundleFiles)
	walkErr := filepath.WalkDir(stagingDirectory, func(currentPath string, entry os.DirEntry, walkError error) error {
		if walkError != nil {
			return fmt.Errorf("%w: %v", ErrStaging, walkError)
		}
		if currentPath == stagingDirectory {
			return nil
		}
		relative, err := filepath.Rel(stagingDirectory, currentPath)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStaging, err)
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			canonical, canonicalErr := normalizeBundlePath(relative)
			if canonicalErr != nil || !IsAllowedBundleDirectory(canonical) {
				return fmt.Errorf("%w: unexpected staged directory %q", ErrUnexpectedBundleFile, relative)
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: staged symlink %q", ErrBundleEntryRejected, relative)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%w: staged non-regular entry %q", ErrBundleEntryRejected, relative)
		}
		canonical, err := normalizeBundlePath(relative)
		if err != nil {
			return err
		}
		if !IsAllowedBundleFile(canonical) {
			return fmt.Errorf("%w: %q", ErrUnexpectedBundleFile, canonical)
		}
		digest, size, err := sha256RegularFile(currentPath)
		if err != nil {
			return err
		}
		records = append(records, FileRecord{Path: canonical, SHA256: digest, Size: size, Mode: ExpectedFileMode(canonical)})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return records, nil
}

// requireStagedFileSet enforces the presence of every mandatory bundle file.
func requireStagedFileSet(files []FileRecord) error {
	present := make(map[string]bool, len(files))
	for _, record := range files {
		present[record.Path] = true
	}
	for _, required := range []string{ManifestFileName, ChecksumsFileName, VersionFileName} {
		if !present[required] {
			return fmt.Errorf("%w: %s", ErrMissingBundleFile, required)
		}
	}
	for _, required := range payloadArtifactPaths {
		if !present[required] {
			return fmt.Errorf("%w: %s", ErrMissingBundleFile, required)
		}
	}
	return nil
}

// verifyEd25519Signature verifies the legacy release manifest signature against
// the pinned release anchor and checks the signer fingerprint binding.
func (updater *Updater) verifyEd25519Signature(document signedReleaseManifest, canonical []byte) error {
	// Active anchor plus the optional compile-time rotation overlap anchor. Trust
	// remains strictly build-pinned: a bundle can only select which of the two
	// already-compiled-in keys verified, never introduce a key.
	publicKeys := []ed25519.PublicKey{updater.config.PinnedReleasePublicKey}
	if len(updater.config.PinnedReleaseOverlapPublicKey) == ed25519.PublicKeySize {
		publicKeys = append(publicKeys, updater.config.PinnedReleaseOverlapPublicKey)
	}
	signature, err := base64.RawURLEncoding.DecodeString(document.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature field is not a 64-byte base64url Ed25519 signature", ErrSignatureInvalid)
	}
	signed := make([]byte, 0, len(ReleaseManifestDomain)+len(canonical))
	signed = append(signed, ReleaseManifestDomain...)
	signed = append(signed, canonical...)
	var anchors []string
	for _, publicKey := range publicKeys {
		expectedSigner := fmt.Sprintf("ed25519:%x", publicKey[:8])
		anchors = append(anchors, expectedSigner)
		if document.Signer != expectedSigner {
			continue
		}
		if ed25519.Verify(publicKey, signed, signature) {
			return nil
		}
		return fmt.Errorf("%w: Ed25519 verification failed for the named pinned release anchor", ErrSignatureInvalid)
	}
	return fmt.Errorf("%w: signer fingerprint %q does not match any pinned release anchor %v", ErrSignatureInvalid, document.Signer, anchors)
}

// BundleVerificationReport is the bounded, secret-free projection of one
// read-only `--verify-bundle` run.
type BundleVerificationReport struct {
	Status         string `json:"status"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	HybridVerified bool   `json:"hybrid_verified"`
	Signer         string `json:"signer"`
}

// VerifyBundleReadOnly verifies one directory or tar.gz bundle exactly like an
// apply attempt (pinned Ed25519 active/overlap anchors, checksums, artifact
// hashes, anti-rollback version grammar and the hybrid-PQC environment rules)
// but without mutating the managed release root: staging happens in a private
// temporary root that is removed afterwards. Window markers, slots and the
// staged queue are never touched.
func VerifyBundleReadOnly(bundlePath string) (BundleVerificationReport, error) {
	report := BundleVerificationReport{Status: "rejected"}
	if strings.TrimSpace(bundlePath) == "" {
		return report, fmt.Errorf("%w: bundle path is empty", ErrConfig)
	}
	info, err := os.Lstat(bundlePath)
	if err != nil {
		return report, fmt.Errorf("%w: bundle path: %v", ErrBundleSource, err)
	}
	temporaryRoot, err := os.MkdirTemp("", "vgt-bundle-verify-*")
	if err != nil {
		return report, fmt.Errorf("%w: temporary verify root: %v", ErrStaging, err)
	}
	defer func() { _ = os.RemoveAll(temporaryRoot) }()

	config, err := ProductionConfig()
	if err != nil {
		return report, err
	}
	config.RootDir = temporaryRoot
	config.Now = time.Now
	config, err = ConfigFromEnvironment(config)
	if err != nil {
		return report, err
	}
	instance, err := New(config)
	if err != nil {
		return report, err
	}
	source := TarGzSource(bundlePath)
	if info.IsDir() {
		source = DirectorySource(bundlePath)
	}
	staged, err := instance.Stage(source)
	if err != nil {
		return report, err
	}
	defer func() { _ = instance.Discard(staged) }()
	verified, err := instance.Verify(staged, VerifyOptions{})
	if err != nil {
		return report, err
	}
	report.Status = "verified"
	report.Version = verified.VersionString
	report.ManifestSHA256 = verified.ManifestSHA256
	report.HybridVerified = verified.HybridVerified
	report.Signer = verified.Signer
	return report, nil
}

// verifyArtifacts cross-checks every payload artifact against the signed
// manifest AND the SHA256SUMS file (both must agree with the staged bytes).
func verifyArtifacts(stagingDirectory string, stagedFiles []FileRecord, manifestArtifacts map[string]releaseArtifact, checksums map[string]string) ([]VerifiedArtifact, error) {
	stagedDigests := make(map[string]string, len(stagedFiles))
	for _, record := range stagedFiles {
		stagedDigests[record.Path] = record.SHA256
	}
	artifacts := make([]VerifiedArtifact, 0, len(payloadArtifactPaths))
	for _, path := range payloadArtifactPaths {
		artifact, ok := manifestArtifacts[path]
		if !ok {
			return nil, fmt.Errorf("%w: artifact %q missing from manifest", ErrManifestArtifact, path)
		}
		checksum, ok := checksums[path]
		if !ok {
			return nil, fmt.Errorf("%w: artifact %q missing from %s", ErrChecksumsInvalid, path, ChecksumsFileName)
		}
		digest, ok := stagedDigests[path]
		if !ok {
			return nil, fmt.Errorf("%w: artifact %q not staged", ErrMissingBundleFile, path)
		}
		if artifact.SHA256 != checksum {
			return nil, fmt.Errorf("%w: %q manifest digest differs from %s", ErrArtifactHashMismatch, path, ChecksumsFileName)
		}
		if artifact.SHA256 != digest {
			return nil, fmt.Errorf("%w: %q bytes differ from the signed manifest", ErrArtifactHashMismatch, path)
		}
		info, err := os.Lstat(filepath.Join(stagingDirectory, filepath.FromSlash(path)))
		if err != nil {
			return nil, fmt.Errorf("%w: %q: %v", ErrMissingBundleFile, path, err)
		}
		if info.Size() != artifact.Size {
			return nil, fmt.Errorf("%w: %q size %d differs from signed size %d", ErrArtifactHashMismatch, path, info.Size(), artifact.Size)
		}
		artifacts = append(artifacts, VerifiedArtifact{Path: path, SHA256: digest, Size: artifact.Size})
	}
	return artifacts, nil
}

// enforceVersionMonotonicity enforces new_version > installed_version. The
// installed version comes from the current release slot; a host without a
// current slot is a fresh installation. Downgrades require both the explicit
// AllowDowngrade flag and a successful audit hook.
func (updater *Updater) enforceVersionMonotonicity(candidate Version, document signedReleaseManifest, canonical []byte, options VerifyOptions, now time.Time) (bool, error) {
	installed, installedVersion, err := updater.readCurrentVersion()
	if err != nil {
		return false, err
	}
	if !installed {
		return false, nil
	}
	if candidate.Compare(installedVersion) > 0 {
		return false, nil
	}
	if !options.AllowDowngrade {
		return false, fmt.Errorf("%w: candidate %s, installed %s", ErrDowngradeRejected, candidate.String(), installedVersion.String())
	}
	if options.AuditHook == nil {
		return false, fmt.Errorf("%w: an explicit downgrade requires an audit hook", ErrDowngradeRejected)
	}
	event := AuditEvent{
		Kind:             AuditEventDowngradeApproved,
		Version:          candidate.String(),
		InstalledVersion: installedVersion.String(),
		ManifestSHA256:   manifestDigest(canonical),
		At:               now,
	}
	if err := options.AuditHook(event); err != nil {
		return false, fmt.Errorf("%w: downgrade audit hook failed: %v", ErrDowngradeRejected, err)
	}
	return true, nil
}

// manifestDigest returns the SHA-256 of the canonical signed manifest bytes.
func manifestDigest(canonical []byte) string {
	digest := sha256.Sum256(canonical)
	return hex.EncodeToString(digest[:])
}

// regularFileExists reports whether path exists as a regular non-symlink file.
func regularFileExists(path string) (bool, error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeBundle, path)
	}
	return true, nil
}
