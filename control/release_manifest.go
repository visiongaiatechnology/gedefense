package main

import (
	"bytes"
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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	releaseManifestDomain = "VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"
	// releaseManifestSchemaV1 is the legacy Ed25519-signed release envelope.
	releaseManifestSchemaV1 = "vgt.gedefense.release.v1"
	// releaseManifestSchemaV2 is the hybrid ML-DSA-87 + SLH-DSA signed release
	// envelope. A V2 document always carries the PQC envelope; it is never
	// accepted on the legacy Ed25519 signature alone.
	releaseManifestSchemaV2 = "vgt.gedefense.release.v2"
)

// pinnedReleasePublicKeys returns the compile-time pinned release trust anchors
// from control/internal/updater (active key plus optional rotation overlap key
// injected synchronously via -ldflags -X during release builds). Update windows
// never trust caller-chosen keys.
func pinnedReleasePublicKeys() ([]ed25519.PublicKey, error) {
	cfg, err := updater.ProductionConfig()
	if err != nil {
		return nil, errors.New("pinned release public key is invalid")
	}
	keys := []ed25519.PublicKey{cfg.PinnedReleasePublicKey}
	if len(cfg.PinnedReleaseOverlapPublicKey) == ed25519.PublicKeySize {
		keys = append(keys, cfg.PinnedReleaseOverlapPublicKey)
	}
	return keys, nil
}

func pinnedReleasePublicKey() (ed25519.PublicKey, error) {
	keys, err := pinnedReleasePublicKeys()
	if err != nil || len(keys) == 0 {
		return nil, errors.New("pinned release public key is invalid")
	}
	return keys[0], nil
}

type ReleaseArtifact struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

type ReleaseManifestEnvelope struct {
	Schema     string                     `json:"schema"`
	Product    string                     `json:"product"`
	Version    string                     `json:"version"`
	Channel    string                     `json:"channel"`
	CreatedAt  time.Time                  `json:"created_at"`
	Toolchains map[string]string          `json:"toolchains"`
	Artifacts  map[string]ReleaseArtifact `json:"artifacts"`
}

// ReleaseManifestPQCSignature is the optional hybrid ML-DSA-87 + SLH-DSA
// envelope of a V2 release manifest. It is the canonical JSON wrapper defined by
// control/pqc_rootsign.go; the envelope covers the exact canonical envelope bytes
// with the pqc.DomainReleaseManifest context.
type ReleaseManifestPQCSignature struct {
	Schema         string `json:"schema"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

type SignedReleaseManifest struct {
	Envelope  ReleaseManifestEnvelope `json:"envelope"`
	Signer    string                  `json:"signer"`
	Signature string                  `json:"signature"`
	// PQC is present on hybrid-signed (V2) manifests. Its absence is a legacy V1
	// manifest, accepted only while the Ed25519 dual-verify window is open.
	PQC *ReleaseManifestPQCSignature `json:"pqc,omitempty"`
}

func canonicalReleaseManifest(envelope ReleaseManifestEnvelope) ([]byte, error) {
	return json.Marshal(envelope)
}

func releaseBuildTime() (time.Time, error) {
	raw := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH"))
	if raw == "" {
		return time.Time{}, errors.New("SOURCE_DATE_EPOCH is required for a reproducible signed release")
	}
	seconds, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seconds <= 0 {
		return time.Time{}, errors.New("SOURCE_DATE_EPOCH must be a positive Unix timestamp")
	}
	return time.Unix(seconds, 0).UTC(), nil
}

func fileSHA256(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", 0, errors.New("artifact must be a regular non-symlink file")
	}
	if info.Size() > 1<<30 {
		return "", 0, errors.New("artifact exceeds the one-gibibyte release boundary")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, f); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hash.Sum(nil)), info.Size(), nil
}

func releaseManifestChannelForVersion(releaseVersion string) string {
	if strings.Contains(releaseVersion, "-") {
		return "beta"
	}
	return "stable"
}

func releaseManifestChannel() string {
	return releaseManifestChannelForVersion(version)
}

func buildReleaseEnvelope(dir string) (ReleaseManifestEnvelope, error) {
	created, err := releaseBuildTime()
	if err != nil {
		return ReleaseManifestEnvelope{}, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ReleaseManifestEnvelope{}, err
	}
	artifacts := make(map[string]ReleaseArtifact)
	for _, entry := range entries {
		name := entry.Name()
		if name == "release-manifest.signed.json" || name == "SHA256SUMS" || entry.IsDir() {
			continue
		}
		lowerName := strings.ToLower(name)
		if strings.HasSuffix(lowerName, ".key") || strings.Contains(lowerName, "private") || strings.Contains(lowerName, "ed25519") {
			return ReleaseManifestEnvelope{}, fmt.Errorf("secret-like file is forbidden in release artifacts: %s", name)
		}
		if filepath.Base(name) != name {
			return ReleaseManifestEnvelope{}, errors.New("invalid artifact name")
		}
		digest, size, err := fileSHA256(filepath.Join(dir, name))
		if err != nil {
			return ReleaseManifestEnvelope{}, fmt.Errorf("artifact %s: %w", name, err)
		}
		artifacts[name] = ReleaseArtifact{SHA256: digest, Size: size}
	}
	for _, required := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		if _, ok := artifacts[required]; !ok {
			return ReleaseManifestEnvelope{}, fmt.Errorf("required release artifact missing: %s", required)
		}
	}
	return ReleaseManifestEnvelope{
		Schema: "vgt.gedefense.release.v1", Product: "VGT GeDefense", Version: version, Channel: releaseManifestChannel(), CreatedAt: created,
		Toolchains: expectedReleaseToolchains(), Artifacts: artifacts,
	}, nil
}

func loadReleaseKeyPair(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privateInfo, err := os.Lstat(privatePath)
	if err != nil || !privateInfo.Mode().IsRegular() || privateInfo.Mode()&os.ModeSymlink != 0 || privateInfo.Mode().Perm()&0o077 != 0 {
		return nil, nil, errors.New("release private key must be a non-symlink 0600 regular file")
	}
	privateRaw, err := os.ReadFile(privatePath)
	if err != nil {
		return nil, nil, err
	}
	publicInfo, err := os.Lstat(publicPath)
	if err != nil || !publicInfo.Mode().IsRegular() || publicInfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("release public key must be a non-symlink regular file")
	}
	publicRaw, err := os.ReadFile(publicPath)
	if err != nil {
		return nil, nil, err
	}
	if len(privateRaw) != ed25519.PrivateKeySize || len(publicRaw) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid Ed25519 release key length")
	}
	privateKey := ed25519.PrivateKey(append([]byte(nil), privateRaw...))
	publicKey := ed25519.PublicKey(append([]byte(nil), publicRaw...))
	if !privateKey.Public().(ed25519.PublicKey).Equal(publicKey) {
		return nil, nil, errors.New("release private and public keys do not match")
	}
	return privateKey, publicKey, nil
}

func SignReleaseDirectory(dir, privatePath, publicPath, output string) error {
	envelope, err := buildReleaseEnvelope(dir)
	if err != nil {
		return err
	}
	privateKey, publicKey, err := loadReleaseKeyPair(privatePath, publicPath)
	if err != nil {
		return err
	}
	// Optional hybrid signature (AP 5 / B2b): when the offline root key pair is
	// configured, the manifest becomes a V2 document and carries the ML-DSA-87 +
	// SLH-DSA envelope in addition to the legacy Ed25519 signature. A
	// half-configured key pair is a hard error, never a silent legacy downgrade.
	hybridKeys, hybridConfigured, err := rootSigningKeysFromEnv()
	if err != nil {
		return err
	}
	if hybridConfigured {
		envelope.Schema = releaseManifestSchemaV2
	}
	payload, err := canonicalReleaseManifest(envelope)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(privateKey, append([]byte(releaseManifestDomain), payload...))
	document := SignedReleaseManifest{
		Envelope: envelope, Signer: fmt.Sprintf("ed25519:%x", publicKey[:8]), Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
	if hybridConfigured {
		wrapperJSON, err := rootSignEnvelopeJSON(pqc.DomainReleaseManifest, payload, hybridKeys)
		if err != nil {
			return fmt.Errorf("release manifest PQC signature: %w", err)
		}
		var wrapper ReleaseManifestPQCSignature
		if err := json.Unmarshal(wrapperJSON, &wrapper); err != nil {
			return fmt.Errorf("release manifest PQC signature encoding: %w", err)
		}
		document.PQC = &wrapper
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(output, append(encoded, '\n'), 0o644)
}

func strictPublicReleaseKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("trusted release public key must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("trusted release public key must not be group/world writable")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid trusted release public key length")
	}
	return raw, nil
}

func strictManifestBytes(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("release manifest must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > 8<<20 {
		return nil, errors.New("release manifest size is outside the accepted boundary")
	}
	return os.ReadFile(path)
}

func expectedReleaseToolchains() map[string]string {
	return map[string]string{
		"go": "go1.27.5", "node": "v22.16.0", "rust": "1.97.1",
		"rust-ebpf": "nightly-2026-07-16", "bpf-linker": "0.10.3",
	}
}

var abBundleRequiredArtifacts = []string{
	"bin/gedefense-control",
	"bin/gedefense-access",
	"libexec/gedefense-core",
	"libexec/gedefense-cell-helper",
	"lib/gedefense/gedefense-ebpf",
}

func isABBundleArtifactSet(artifacts map[string]ReleaseArtifact) bool {
	if len(artifacts) != len(abBundleRequiredArtifacts) {
		return false
	}
	for _, required := range abBundleRequiredArtifacts {
		if _, ok := artifacts[required]; !ok {
			return false
		}
	}
	return true
}

func validateReleaseEnvelope(envelope ReleaseManifestEnvelope, allowABUpgrade bool) error {
	if envelope.Schema != releaseManifestSchemaV1 && envelope.Schema != releaseManifestSchemaV2 {
		return errors.New("unsupported release manifest")
	}
	if envelope.Product != "VGT GeDefense" {
		return errors.New("unsupported release manifest")
	}
	if envelope.CreatedAt.IsZero() {
		return errors.New("release manifest timestamp is missing")
	}
	isABUpgrade := allowABUpgrade && isABBundleArtifactSet(envelope.Artifacts)
	expectedToolchains := expectedReleaseToolchains()
	if len(envelope.Toolchains) != len(expectedToolchains) {
		return errors.New("release manifest toolchain set is incomplete")
	}
	for name, expected := range expectedToolchains {
		actual, ok := envelope.Toolchains[name]
		if !ok {
			return fmt.Errorf("release manifest toolchain mismatch: %s", name)
		}
		if isABUpgrade {
			if !updater.ToolchainSatisfiesMinimum(name, actual, expected) {
				return fmt.Errorf("release manifest toolchain mismatch: %s", name)
			}
		} else if actual != expected {
			return fmt.Errorf("release manifest toolchain mismatch: %s", name)
		}
	}
	if isABUpgrade {
		if _, err := updater.ParseVersion(envelope.Version); err != nil {
			return errors.New("release manifest version is invalid")
		}
		if envelope.Channel != releaseManifestChannelForVersion(envelope.Version) {
			return errors.New("unsupported release manifest")
		}
		return nil
	}
	if envelope.Channel != releaseManifestChannel() {
		return errors.New("unsupported release manifest")
	}
	if envelope.Version != version {
		return errors.New("release manifest version does not match this verifier")
	}
	for _, required := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		if _, ok := envelope.Artifacts[required]; !ok {
			return fmt.Errorf("required release artifact missing: %s", required)
		}
	}
	return nil
}

// VerifyPinnedReleaseManifest verifies manifestPath against the pinned trust
// anchor publicKey (never trusting a caller-chosen public key). When publicPath
// is supplied, it must be a valid regular key file whose exact bytes match the
// pinned trust anchor.
func VerifyPinnedReleaseManifest(manifestPath, publicPath, artifactDir string, pinnedPublicKey ed25519.PublicKey) (SignedReleaseManifest, error) {
	return VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir, []ed25519.PublicKey{pinnedPublicKey})
}

// VerifyPinnedReleaseManifestKeys verifies manifestPath against one of the
// compile-time pinned trust anchors (active key + optional rotation overlap
// key). Both flat staging manifests and canonical 5-artifact A/B bundle
// manifests are supported for update windows.
func VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey) (SignedReleaseManifest, error) {
	return verifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir, pinnedKeys, true, true)
}

func VerifyReleaseManifest(manifestPath, publicPath, artifactDir string) (SignedReleaseManifest, error) {
	publicRaw, err := strictPublicReleaseKey(publicPath)
	if err != nil {
		return SignedReleaseManifest{}, err
	}
	return verifyReleaseManifestWithKeys(manifestPath, "", artifactDir, []ed25519.PublicKey{ed25519.PublicKey(publicRaw)}, false, false)
}

// releaseManifestSidecarWrapper is the canonical JSON wrapper shape shared with the
// A/B bundle builder: it carries one base64-encoded pqc.HybridEnvelope.
type releaseManifestSidecarWrapper struct {
	Schema         string `json:"schema,omitempty"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

// loadReleaseManifestPQCSidecar reads and strictly parses the optional hybrid-envelope
// sidecar for A/B bundles. Exactly one of release-manifest.pqc.bin (canonical binary
// envelope) or release-manifest.pqc.json (base64 wrapper) may be present. Missing is not
// an error; a present but unreadable, symlinked, oversized or malformed sidecar is
// fail-closed (FIND-008).
func loadReleaseManifestPQCSidecar(manifestPath, artifactDir string) (*pqc.HybridEnvelope, error) {
	directories := []string{filepath.Dir(manifestPath)}
	if strings.TrimSpace(artifactDir) != "" {
		absolute, err := filepath.Abs(artifactDir)
		if err != nil {
			return nil, fmt.Errorf("release manifest PQC sidecar: %w", err)
		}
		if filepath.Clean(absolute) != filepath.Clean(directories[0]) {
			directories = append(directories, absolute)
		}
	}
	type sidecarFile struct {
		path   string
		binary bool
	}
	found := make([]sidecarFile, 0, 2)
	for _, directory := range directories {
		for _, name := range []string{updater.HybridEnvelopeFileName, updater.HybridEnvelopeJSONFileName} {
			candidate := filepath.Join(directory, name)
			info, err := os.Lstat(candidate)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("release manifest PQC sidecar: %w", err)
			}
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 {
				return nil, errors.New("release manifest PQC sidecar is not a bounded regular file")
			}
			found = append(found, sidecarFile{path: candidate, binary: name == updater.HybridEnvelopeFileName})
		}
	}
	if len(found) == 0 {
		return nil, nil
	}
	if len(found) > 1 {
		return nil, errors.New("release manifest has more than one PQC hybrid sidecar")
	}
	file := found[0]
	limit := int64(pqc.MaxHybridEnvelopeSize)
	if !file.binary {
		limit = 64 << 10
	}
	info, err := os.Lstat(file.path)
	if err != nil {
		return nil, fmt.Errorf("release manifest PQC sidecar: %w", err)
	}
	if info.Size() > limit {
		return nil, errors.New("release manifest PQC sidecar exceeds its bound")
	}
	raw, err := os.ReadFile(file.path)
	if err != nil {
		return nil, fmt.Errorf("release manifest PQC sidecar: %w", err)
	}
	if !file.binary {
		var wrapper releaseManifestSidecarWrapper
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&wrapper); err != nil {
			return nil, errors.New("release manifest PQC JSON sidecar is malformed")
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, errors.New("release manifest PQC JSON sidecar contains trailing data")
		}
		if wrapper.Schema != "" && wrapper.Schema != "vgt-gedefense-pqc-root-envelope-v1" {
			return nil, errors.New("release manifest PQC JSON sidecar schema mismatch")
		}
		if wrapper.EnvelopeBase64 == "" {
			return nil, errors.New("release manifest PQC JSON sidecar has no envelope_base64")
		}
		decoded, stdErr := base64.StdEncoding.DecodeString(wrapper.EnvelopeBase64)
		if stdErr != nil || base64.StdEncoding.EncodeToString(decoded) != wrapper.EnvelopeBase64 {
			decoded, stdErr = base64.RawURLEncoding.DecodeString(wrapper.EnvelopeBase64)
			if stdErr != nil || base64.RawURLEncoding.EncodeToString(decoded) != wrapper.EnvelopeBase64 {
				return nil, errors.New("release manifest PQC JSON sidecar has invalid envelope_base64")
			}
		}
		raw = decoded
	}
	envelope, err := pqc.ParseHybridEnvelope(raw)
	if err != nil {
		return nil, fmt.Errorf("release manifest PQC sidecar envelope: %w", err)
	}
	return envelope, nil
}

func verifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey, requireArtifactDir, allowABUpgrade bool) (SignedReleaseManifest, error) {
	if len(pinnedKeys) == 0 {
		return SignedReleaseManifest{}, errors.New("pinned release public key is unavailable")
	}
	for _, key := range pinnedKeys {
		if len(key) != ed25519.PublicKeySize {
			return SignedReleaseManifest{}, errors.New("pinned release public key is unavailable")
		}
	}
	if publicPath != "" {
		supplied, err := strictPublicReleaseKey(publicPath)
		if err != nil {
			return SignedReleaseManifest{}, err
		}
		matchedSupplied := false
		for _, key := range pinnedKeys {
			if ed25519.PublicKey(supplied).Equal(key) {
				matchedSupplied = true
				break
			}
		}
		if !matchedSupplied {
			return SignedReleaseManifest{}, errors.New("release public key does not match the pinned release trust anchor")
		}
	}
	if requireArtifactDir && strings.TrimSpace(artifactDir) == "" {
		return SignedReleaseManifest{}, errors.New("release artifact directory is required")
	}
	if artifactDir != "" {
		dirInfo, err := os.Lstat(artifactDir)
		if err != nil {
			return SignedReleaseManifest{}, err
		}
		if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 {
			return SignedReleaseManifest{}, errors.New("release artifact directory must be a non-symlink directory")
		}
	}
	manifestRaw, err := strictManifestBytes(manifestPath)
	if err != nil {
		return SignedReleaseManifest{}, err
	}
	var document SignedReleaseManifest
	decoder := json.NewDecoder(bytes.NewReader(manifestRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return SignedReleaseManifest{}, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return SignedReleaseManifest{}, errors.New("release manifest contains trailing data")
	}
	if err := validateReleaseEnvelope(document.Envelope, allowABUpgrade); err != nil {
		return SignedReleaseManifest{}, err
	}
	hybridEnvelope := document.PQC
	var hybridSidecar *pqc.HybridEnvelope
	if hybridEnvelope == nil {
		// FIND-008: A/B bundles carry the hybrid envelope as release-manifest.pqc.bin
		// (or the .json wrapper) next to the manifest. The updater verifies it in the
		// bundle path; the update-window/cutover path reaches this function directly
		// and must prove the same PQC signature against GEDEFENSE_PQC_ROOT_KEYS.
		sidecar, sidecarErr := loadReleaseManifestPQCSidecar(manifestPath, artifactDir)
		if sidecarErr != nil {
			return SignedReleaseManifest{}, sidecarErr
		}
		hybridSidecar = sidecar
	}
	hybrid := hybridEnvelope != nil || hybridSidecar != nil
	if document.Envelope.Schema == releaseManifestSchemaV2 && !hybrid {
		return SignedReleaseManifest{}, fmt.Errorf("%w: V2 release manifest has no hybrid envelope", ErrRootPQCRequired)
	}
	payload, err := canonicalReleaseManifest(document.Envelope)
	if err != nil {
		return SignedReleaseManifest{}, err
	}
	// The hybrid envelope is verified before the legacy signature: a present V2
	// envelope is either valid or the manifest is refused. It never downgrades to
	// the Ed25519 path.
	if hybridEnvelope != nil {
		wrapperJSON, err := json.Marshal(*hybridEnvelope)
		if err != nil {
			return SignedReleaseManifest{}, fmt.Errorf("release manifest PQC envelope: %w", err)
		}
		if err := verifyRootHybridEnvelopeJSON(pqc.DomainReleaseManifest, payload, wrapperJSON); err != nil {
			return SignedReleaseManifest{}, fmt.Errorf("release manifest PQC signature: %w", err)
		}
	} else if hybridSidecar != nil {
		if err := verifyRootHybridEnvelope(pqc.DomainReleaseManifest, payload, hybridSidecar); err != nil {
			return SignedReleaseManifest{}, fmt.Errorf("release manifest PQC sidecar signature: %w", err)
		}
	}
	// Legacy Ed25519 signature: verified only while the dual-verify window is open.
	// A V2 hybrid manifest remains verifiable after the window closes; a V1
	// manifest does not (there is no silent fallback).
	if rootLegacyVerifyEnabled() {
		var matchedKey ed25519.PublicKey
		for _, key := range pinnedKeys {
			expectedSigner := fmt.Sprintf("ed25519:%x", key[:8])
			if document.Signer == expectedSigner {
				matchedKey = key
				break
			}
		}
		if len(matchedKey) == 0 {
			return SignedReleaseManifest{}, errors.New("release manifest signer fingerprint mismatch")
		}
		signature, err := base64.RawURLEncoding.DecodeString(document.Signature)
		if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(matchedKey, append([]byte(releaseManifestDomain), payload...), signature) {
			return SignedReleaseManifest{}, errors.New("release manifest signature verification failed")
		}
	} else if !hybrid {
		return SignedReleaseManifest{}, fmt.Errorf("%w: release manifest has no hybrid envelope", ErrRootLegacyDisabled)
	}
	if artifactDir != "" {
		if err := verifyReleaseArtifacts(document.Envelope, artifactDir); err != nil {
			return SignedReleaseManifest{}, err
		}
	}
	return document, nil
}

func verifyNoParentSymlinks(root, relSlash string) error {
	parts := strings.Split(filepath.ToSlash(filepath.Dir(filepath.FromSlash(relSlash))), "/")
	cur := root
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return errors.New("manifest contains a symlinked artifact directory")
		}
	}
	return nil
}

func verifyReleaseArtifacts(envelope ReleaseManifestEnvelope, artifactDir string) error {
	abBundle := isABBundleArtifactSet(envelope.Artifacts)
	names := make([]string, 0, len(envelope.Artifacts))
	for name := range envelope.Artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if abBundle {
			if err := verifyNoParentSymlinks(artifactDir, name); err != nil {
				return fmt.Errorf("artifact %s: %w", name, err)
			}
		} else if filepath.Base(name) != name {
			return errors.New("manifest contains an invalid artifact path")
		}
		digest, size, err := fileSHA256(filepath.Join(artifactDir, filepath.FromSlash(name)))
		if err != nil {
			return fmt.Errorf("artifact %s: %w", name, err)
		}
		expected := envelope.Artifacts[name]
		if digest != expected.SHA256 || size != expected.Size {
			return fmt.Errorf("artifact integrity mismatch: %s", name)
		}
	}
	return nil
}
