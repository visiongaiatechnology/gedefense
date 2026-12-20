package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

var (
	// ErrManifestInvalid reports a malformed or policy-violating signed
	// release manifest.
	ErrManifestInvalid = errors.New("updater: invalid release manifest")
	// ErrManifestVersion reports a manifest version that does not match the
	// bundle VERSION file.
	ErrManifestVersion = errors.New("updater: manifest version mismatch")
	// ErrManifestChannel reports a channel that is inconsistent with the
	// version (stable for X.Y.Z, beta for prereleases).
	ErrManifestChannel = errors.New("updater: manifest channel mismatch")
	// ErrManifestToolchain reports a toolchain set outside the reviewed
	// release toolchain policy.
	ErrManifestToolchain = errors.New("updater: manifest toolchain mismatch")
	// ErrManifestArtifact reports a missing, unknown or malformed artifact
	// entry in the manifest.
	ErrManifestArtifact = errors.New("updater: manifest artifact set invalid")
	// ErrChecksumsInvalid reports a malformed SHA256SUMS file.
	ErrChecksumsInvalid = errors.New("updater: invalid SHA256SUMS file")
	// ErrArtifactHashMismatch reports an artifact whose bytes do not match the
	// signed manifest and SHA256SUMS.
	ErrArtifactHashMismatch = errors.New("updater: artifact integrity mismatch")
	// ErrSignatureInvalid reports a manifest signature that does not verify
	// against the pinned release anchor.
	ErrSignatureInvalid = errors.New("updater: release manifest signature invalid")
	// ErrDowngradeRejected reports version monotonicity violation.
	ErrDowngradeRejected = errors.New("updater: release version is not newer than the installed version")
	// ErrHybridRequired reports a missing post-quantum hybrid envelope while
	// the hybrid policy requires one.
	ErrHybridRequired = errors.New("updater: post-quantum hybrid envelope required")
	// ErrHybridVerifierMissing reports a hybrid envelope without an injected
	// SLH-DSA verifier (never a silent Ed25519-only fallback).
	ErrHybridVerifierMissing = errors.New("updater: hybrid envelope present but no SLH-DSA verifier configured")
	// ErrHybridInvalid reports an invalid post-quantum hybrid envelope.
	ErrHybridInvalid = errors.New("updater: post-quantum hybrid envelope invalid")
)

// releaseArtifact is the per-artifact digest record of the release manifest.
type releaseArtifact struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// releaseManifestEnvelope is the canonical signed release document. It matches
// the Go-compatible schema of control/release_manifest.go; A/B bundle manifests
// key artifacts by release-tree-relative paths (see docs/UPDATER.md).
type releaseManifestEnvelope struct {
	Schema     string                     `json:"schema"`
	Product    string                     `json:"product"`
	Version    string                     `json:"version"`
	Channel    string                     `json:"channel"`
	CreatedAt  time.Time                  `json:"created_at"`
	Toolchains map[string]string          `json:"toolchains"`
	Artifacts  map[string]releaseArtifact `json:"artifacts"`
}

// signedReleaseManifest is the signed release document envelope.
type signedReleaseManifest struct {
	Envelope  releaseManifestEnvelope `json:"envelope"`
	Signer    string                  `json:"signer"`
	Signature string                  `json:"signature"`
}

// expectedReleaseToolchains is the minimum reviewed release toolchain policy.
// An A/B bundle must declare exactly this toolchain key set, with each version
// at or above this floor so newer security patch toolchains remain installable.
func expectedReleaseToolchains() map[string]string {
	return map[string]string{
		"go":         "go1.27.5",
		"node":       "v22.16.0",
		"rust":       "1.97.1",
		"rust-ebpf":  "nightly-2026-07-16",
		"bpf-linker": "0.10.3",
	}
}

// ToolchainSatisfiesMinimum checks that an A/B manifest toolchain value meets
// or exceeds the security floor while strictly validating its format.
func ToolchainSatisfiesMinimum(name, actual, minimum string) bool {
	if actual == minimum {
		return true
	}
	switch name {
	case "go":
		actualTrimmed, okA := strings.CutPrefix(actual, "go")
		minTrimmed, okM := strings.CutPrefix(minimum, "go")
		return okA && okM && semverTripletAtLeast(actualTrimmed, minTrimmed)
	case "node":
		actualTrimmed, okA := strings.CutPrefix(actual, "v")
		minTrimmed, okM := strings.CutPrefix(minimum, "v")
		return okA && okM && semverTripletAtLeast(actualTrimmed, minTrimmed)
	case "rust", "bpf-linker":
		return semverTripletAtLeast(actual, minimum)
	case "rust-ebpf":
		actualDate, okA := parseNightlyToolchainDate(actual)
		minDate, okM := parseNightlyToolchainDate(minimum)
		return okA && okM && !actualDate.Before(minDate)
	default:
		return false
	}
}

func semverTripletAtLeast(actual, minimum string) bool {
	parse := func(value string) (int, int, int, bool) {
		parts := strings.Split(value, ".")
		if len(parts) != 3 {
			return 0, 0, 0, false
		}
		var nums [3]int
		for i, part := range parts {
			if part == "" {
				return 0, 0, 0, false
			}
			for j := 0; j < len(part); j++ {
				if part[j] < '0' || part[j] > '9' {
					return 0, 0, 0, false
				}
			}
			n, err := strconv.Atoi(part)
			if err != nil {
				return 0, 0, 0, false
			}
			nums[i] = n
		}
		return nums[0], nums[1], nums[2], true
	}
	aMaj, aMin, aPatch, okA := parse(actual)
	mMaj, mMin, mPatch, okM := parse(minimum)
	if !okA || !okM {
		return false
	}
	if aMaj != mMaj {
		return aMaj > mMaj
	}
	if aMin != mMin {
		return aMin > mMin
	}
	return aPatch >= mPatch
}

func parseNightlyToolchainDate(value string) (time.Time, bool) {
	dateStr, ok := strings.CutPrefix(value, "nightly-")
	if !ok || len(dateStr) != len("2006-01-02") {
		return time.Time{}, false
	}
	parsed, err := time.Parse("2006-01-02", dateStr)
	if err != nil {
		return time.Time{}, false
	}
	return parsed, true
}

// canonicalManifestBytes returns the exact signed bytes of the manifest
// envelope (encoding/json map ordering is deterministic).
func canonicalManifestBytes(envelope releaseManifestEnvelope) ([]byte, error) {
	return json.Marshal(envelope)
}

// decodeSignedReleaseManifest strictly decodes a signed manifest: bounded size,
// unknown fields rejected, mandatory trailing-data rejection.
func decodeSignedReleaseManifest(raw []byte) (signedReleaseManifest, error) {
	if len(raw) == 0 || len(raw) > MaxSignedManifestBytes {
		return signedReleaseManifest{}, fmt.Errorf("%w: manifest size %d", ErrManifestInvalid, len(raw))
	}
	var document signedReleaseManifest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return signedReleaseManifest{}, fmt.Errorf("%w: %v", ErrManifestInvalid, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return signedReleaseManifest{}, fmt.Errorf("%w: trailing data after the manifest document", ErrManifestInvalid)
	}
	return document, nil
}

// validateManifestEnvelope enforces the bundle manifest policy: schema,
// product, version/bundle agreement, channel consistency, timestamp sanity,
// reviewed toolchain set and the exact payload artifact allowlist.
func validateManifestEnvelope(document signedReleaseManifest, version Version, now time.Time) error {
	envelope := document.Envelope
	if envelope.Schema != ReleaseManifestSchema || envelope.Product != ReleaseManifestProduct {
		return fmt.Errorf("%w: unsupported schema %q / product %q", ErrManifestInvalid, envelope.Schema, envelope.Product)
	}
	if envelope.Version != version.String() {
		return fmt.Errorf("%w: manifest version %q, bundle VERSION %q", ErrManifestVersion, envelope.Version, version.String())
	}
	if envelope.Channel != ChannelForVersion(version) {
		return fmt.Errorf("%w: channel %q does not match version %q", ErrManifestChannel, envelope.Channel, version.String())
	}
	if envelope.CreatedAt.IsZero() {
		return fmt.Errorf("%w: created_at is missing", ErrManifestInvalid)
	}
	if envelope.CreatedAt.After(now.Add(MaxManifestClockSkew)) {
		return fmt.Errorf("%w: created_at lies too far in the future", ErrManifestInvalid)
	}
	expectedToolchains := expectedReleaseToolchains()
	if len(envelope.Toolchains) != len(expectedToolchains) {
		return fmt.Errorf("%w: expected %d toolchains, got %d", ErrManifestToolchain, len(expectedToolchains), len(envelope.Toolchains))
	}
	for name, expectedVersion := range expectedToolchains {
		actual, ok := envelope.Toolchains[name]
		if !ok || !ToolchainSatisfiesMinimum(name, actual, expectedVersion) {
			return fmt.Errorf("%w: toolchain %q is %q, minimum %q", ErrManifestToolchain, name, actual, expectedVersion)
		}
	}
	if len(envelope.Artifacts) != len(payloadArtifactPaths) {
		return fmt.Errorf("%w: expected exactly %d payload artifacts, got %d", ErrManifestArtifact, len(payloadArtifactPaths), len(envelope.Artifacts))
	}
	for path, artifact := range envelope.Artifacts {
		if !IsPayloadArtifact(path) {
			return fmt.Errorf("%w: unknown artifact path %q", ErrManifestArtifact, path)
		}
		if err := validateSHA256Hex(artifact.SHA256); err != nil {
			return fmt.Errorf("%w: artifact %q: %v", ErrManifestArtifact, path, err)
		}
		if artifact.Size <= 0 || artifact.Size > MaxArtifactBytes {
			return fmt.Errorf("%w: artifact %q size %d out of bounds", ErrManifestArtifact, path, artifact.Size)
		}
	}
	for _, path := range payloadArtifactPaths {
		if _, ok := envelope.Artifacts[path]; !ok {
			return fmt.Errorf("%w: required artifact %q is missing", ErrManifestArtifact, path)
		}
	}
	if err := validateSignerFormat(document.Signer); err != nil {
		return err
	}
	return nil
}

// validateSignerFormat checks the signer fingerprint field format; the exact
// fingerprint is compared against the pinned public key during signature
// verification.
func validateSignerFormat(signer string) error {
	if len(signer) != len("ed25519:")+16 {
		return fmt.Errorf("%w: signer fingerprint field is malformed", ErrManifestInvalid)
	}
	if !strings.HasPrefix(signer, "ed25519:") {
		return fmt.Errorf("%w: unsupported signer algorithm", ErrManifestInvalid)
	}
	for _, character := range signer[len("ed25519:"):] {
		if !isLowerHexDigit(byte(character)) {
			return fmt.Errorf("%w: signer fingerprint is not lowercase hex", ErrManifestInvalid)
		}
	}
	return nil
}

// parseChecksums parses a strict sha256sum-format checksum file. Only lines of
// the form "<64 lowercase hex><two spaces><allowlisted artifact path>" are
// accepted; blank lines, comments, CR bytes, duplicates and unknown paths are
// rejected.
func parseChecksums(raw []byte) (map[string]string, error) {
	if len(raw) == 0 || len(raw) > MaxChecksumsBytes {
		return nil, fmt.Errorf("%w: checksum file size %d", ErrChecksumsInvalid, len(raw))
	}
	if bytes.ContainsRune(raw, '\r') {
		return nil, fmt.Errorf("%w: CR byte in checksum file", ErrChecksumsInvalid)
	}
	text := string(raw)
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil, fmt.Errorf("%w: empty checksum file", ErrChecksumsInvalid)
	}
	entries := make(map[string]string)
	for lineNumber, line := range strings.Split(text, "\n") {
		if len(line) < 64+2+1 {
			return nil, fmt.Errorf("%w: line %d is too short", ErrChecksumsInvalid, lineNumber+1)
		}
		digest := line[:64]
		if err := validateSHA256Hex(digest); err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", ErrChecksumsInvalid, lineNumber+1, err)
		}
		if line[64:66] != "  " {
			return nil, fmt.Errorf("%w: line %d does not use two spaces", ErrChecksumsInvalid, lineNumber+1)
		}
		path, err := normalizeBundlePath(line[66:])
		if err != nil {
			return nil, fmt.Errorf("%w: line %d: %v", ErrChecksumsInvalid, lineNumber+1, err)
		}
		if !IsPayloadArtifact(path) {
			return nil, fmt.Errorf("%w: line %d: unknown artifact %q", ErrChecksumsInvalid, lineNumber+1, path)
		}
		if _, duplicate := entries[path]; duplicate {
			return nil, fmt.Errorf("%w: duplicate entry for %q", ErrChecksumsInvalid, path)
		}
		entries[path] = digest
	}
	if len(entries) != len(payloadArtifactPaths) {
		return nil, fmt.Errorf("%w: expected %d checksum entries, got %d", ErrChecksumsInvalid, len(payloadArtifactPaths), len(entries))
	}
	return entries, nil
}

// validateSHA256Hex validates a lowercase 64-character hex SHA-256 digest.
func validateSHA256Hex(value string) error {
	if len(value) != 64 {
		return fmt.Errorf("SHA-256 digest must be 64 characters")
	}
	for index := 0; index < len(value); index++ {
		if !isLowerHexDigit(value[index]) {
			return fmt.Errorf("SHA-256 digest contains a non-lowercase-hex character")
		}
	}
	return nil
}

func isLowerHexDigit(character byte) bool {
	return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')
}
