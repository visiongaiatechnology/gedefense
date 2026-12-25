// STATUS: GOLD
//
// Release manifest model, signing and static verification. The pure signature
// and artifact logic lives here (Layer 2b); the offline root hybrid trust
// anchors (ML-DSA-87 + SLH-DSA registry, root signing seeds and the legacy
// dual-verify window switch) stay in package main (pqc_rootsign*.go) and are
// injected per call through ManifestRootOps. Compile-time pinned release keys
// come from Layer-2a internal/updater, which this package may import.
package policy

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
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	ManifestDomain = "VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"
	// ManifestSchemaV1 is the legacy Ed25519-signed release envelope.
	ManifestSchemaV1 = "vgt.gedefense.release.v1"
	// ManifestSchemaV2 is the hybrid ML-DSA-87 + SLH-DSA signed release
	// envelope. A V2 document always carries the PQC envelope; it is never
	// accepted on the legacy Ed25519 signature alone.
	ManifestSchemaV2 = "vgt.gedefense.release.v2"
)

// ManifestRootOps is the root-supplied offline root-key / legacy-window adapter
// for release manifests. The policy package never loads root private keys or
// pins the root registry itself.
type ManifestRootOps struct {
	// Version is the verifier's own software version (root const version).
	Version string
	// HybridConfigured reports whether the offline ML-DSA-87 + SLH-DSA root
	// signing keys are configured. A half-configured key pair must return an
	// error (fail closed, never a silent legacy downgrade).
	HybridConfigured func() (bool, error)
	// SignHybrid signs the canonical manifest payload with the root hybrid keys
	// and returns the canonical JSON wrapper.
	SignHybrid func(domain string, payload []byte) ([]byte, error)
	// VerifyHybridJSON verifies an embedded V2 manifest hybrid envelope.
	VerifyHybridJSON func(domain string, message, wrapperJSON []byte) error
	// VerifyHybrid verifies a hybrid envelope carried by a sidecar file.
	VerifyHybrid func(domain string, message []byte, envelope *pqc.HybridEnvelope) error
	// LegacyVerify reports whether the Ed25519 dual-verify window is open.
	LegacyVerify bool
	// ErrPQCRequired / ErrLegacyDisabled are the root sentinel identities the
	// verification errors wrap (nil falls back to this package's sentinels).
	ErrPQCRequired    error
	ErrLegacyDisabled error
}

var (
	// ErrManifestPQCRequired reports a V2 manifest without any hybrid envelope.
	ErrManifestPQCRequired = errors.New("V2 root artifact requires an ML-DSA-87 + SLH-DSA hybrid envelope")
	// ErrManifestLegacyDisabled reports legacy-only verification after the
	// dual-verify window was closed.
	ErrManifestLegacyDisabled = errors.New("legacy Ed25519 verification is disabled")
)

func (ops ManifestRootOps) pqcRequiredErr() error {
	if ops.ErrPQCRequired != nil {
		return ops.ErrPQCRequired
	}
	return ErrManifestPQCRequired
}

func (ops ManifestRootOps) legacyDisabledErr() error {
	if ops.ErrLegacyDisabled != nil {
		return ops.ErrLegacyDisabled
	}
	return ErrManifestLegacyDisabled
}

// PinnedReleasePublicKeys returns the compile-time pinned release trust anchors
// from control/internal/updater (active key plus optional rotation overlap key
// injected synchronously via -ldflags -X during release builds). Update windows
// never trust caller-chosen keys.
func PinnedReleasePublicKeys() ([]ed25519.PublicKey, error) {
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

// PinnedReleasePublicKey returns the active pinned release key.
func PinnedReleasePublicKey() (ed25519.PublicKey, error) {
	keys, err := PinnedReleasePublicKeys()
	if err != nil || len(keys) == 0 {
		return nil, errors.New("pinned release public key is invalid")
	}
	return keys[0], nil
}

// ReleaseArtifact is one hashed file of a signed release manifest.
type ReleaseArtifact struct {
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
}

// ReleaseManifestEnvelope is the canonical signed release payload.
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

// SignedReleaseManifest is the persisted manifest document.
type SignedReleaseManifest struct {
	Envelope  ReleaseManifestEnvelope `json:"envelope"`
	Signer    string                  `json:"signer"`
	Signature string                  `json:"signature"`
	// PQC is present on hybrid-signed (V2) manifests. Its absence is a legacy V1
	// manifest, accepted only while the Ed25519 dual-verify window is open.
	PQC *ReleaseManifestPQCSignature `json:"pqc,omitempty"`
}

// CanonicalReleaseManifest returns the deterministic signed manifest bytes.
func CanonicalReleaseManifest(envelope ReleaseManifestEnvelope) ([]byte, error) {
	return json.Marshal(envelope)
}

// ReleaseBuildTime reads the reproducible build timestamp from SOURCE_DATE_EPOCH.
func ReleaseBuildTime() (time.Time, error) {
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

// FileSHA256 hashes one regular, non-symlink release artifact up to 1 GiB.
func FileSHA256(path string) (string, int64, error) {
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

// ReleaseManifestChannelForVersion derives the release channel from the
// version string: a pre-release hyphen means beta, otherwise stable.
func ReleaseManifestChannelForVersion(releaseVersion string) string {
	if strings.Contains(releaseVersion, "-") {
		return "beta"
	}
	return "stable"
}

// ReleaseManifestChannel returns the channel of the running software version.
func ReleaseManifestChannel(ver string) string {
	return ReleaseManifestChannelForVersion(ver)
}

// BuildReleaseEnvelope hashes the artifact directory and builds the unsigned
// release envelope for the given software version.
func BuildReleaseEnvelope(dir, ver string) (ReleaseManifestEnvelope, error) {
	created, err := ReleaseBuildTime()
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
		digest, size, err := FileSHA256(filepath.Join(dir, name))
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
		Schema: "vgt.gedefense.release.v1", Product: "VGT GeDefense", Version: ver, Channel: ReleaseManifestChannelForVersion(ver), CreatedAt: created,
		Toolchains: ExpectedReleaseToolchains(), Artifacts: artifacts,
	}, nil
}

// LoadReleaseKeyPair loads and cross-checks the offline Ed25519 release key pair.
func LoadReleaseKeyPair(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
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

// SignReleaseDirectory hashes dir, signs the manifest (V2 hybrid when the root
// signing keys are configured, otherwise legacy V1) and writes it atomically.
func SignReleaseDirectory(dir, privatePath, publicPath, output string, ops ManifestRootOps) error {
	envelope, err := BuildReleaseEnvelope(dir, ops.Version)
	if err != nil {
		return err
	}
	privateKey, publicKey, err := LoadReleaseKeyPair(privatePath, publicPath)
	if err != nil {
		return err
	}
	// Optional hybrid signature (AP 5 / B2b): when the offline root key pair is
	// configured, the manifest becomes a V2 document and carries the ML-DSA-87 +
	// SLH-DSA envelope in addition to the legacy Ed25519 signature. A
	// half-configured key pair is a hard error, never a silent legacy downgrade.
	hybridConfigured := false
	if ops.HybridConfigured != nil {
		hybridConfigured, err = ops.HybridConfigured()
		if err != nil {
			return err
		}
	}
	if hybridConfigured {
		envelope.Schema = ManifestSchemaV2
	}
	payload, err := CanonicalReleaseManifest(envelope)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(privateKey, append([]byte(ManifestDomain), payload...))
	document := SignedReleaseManifest{
		Envelope: envelope, Signer: fmt.Sprintf("ed25519:%x", publicKey[:8]), Signature: base64.RawURLEncoding.EncodeToString(signature),
	}
	if hybridConfigured {
		if ops.SignHybrid == nil {
			return errors.New("release manifest PQC signer is unavailable")
		}
		wrapperJSON, signErr := ops.SignHybrid(pqc.DomainReleaseManifest, payload)
		if signErr != nil {
			return fmt.Errorf("release manifest PQC signature: %w", signErr)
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
	return secguard.AtomicWriteFile(output, append(encoded, '\n'), 0o644)
}

// StrictPublicReleaseKey reads a non-symlink, non-group/world-writable Ed25519
// public key file.
func StrictPublicReleaseKey(path string) ([]byte, error) {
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

// StrictManifestBytes reads a bounded, non-symlink release manifest.
func StrictManifestBytes(path string) ([]byte, error) {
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

// ExpectedReleaseToolchains is the pinned toolchain set carried by a manifest.
func ExpectedReleaseToolchains() map[string]string {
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

// IsABBundleArtifactSet reports whether artifacts is exactly the canonical
// five-artifact A/B bundle set.
func IsABBundleArtifactSet(artifacts map[string]ReleaseArtifact) bool {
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

// ValidateReleaseEnvelope enforces the schema, product, toolchain, channel and
// version contract of one manifest against the verifier version.
func ValidateReleaseEnvelope(envelope ReleaseManifestEnvelope, allowABUpgrade bool, ver string) error {
	if envelope.Schema != ManifestSchemaV1 && envelope.Schema != ManifestSchemaV2 {
		return errors.New("unsupported release manifest")
	}
	if envelope.Product != "VGT GeDefense" {
		return errors.New("unsupported release manifest")
	}
	if envelope.CreatedAt.IsZero() {
		return errors.New("release manifest timestamp is missing")
	}
	isABUpgrade := allowABUpgrade && IsABBundleArtifactSet(envelope.Artifacts)
	expectedToolchains := ExpectedReleaseToolchains()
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
		if envelope.Channel != ReleaseManifestChannelForVersion(envelope.Version) {
			return errors.New("unsupported release manifest")
		}
		return nil
	}
	if envelope.Channel != ReleaseManifestChannel(ver) {
		return errors.New("unsupported release manifest")
	}
	if envelope.Version != ver {
		return errors.New("release manifest version does not match this verifier")
	}
	for _, required := range []string{"gedefense-control", "gedefense-core", "gedefense-ebpf", "sbom.spdx.json", "build-provenance.json"} {
		if _, ok := envelope.Artifacts[required]; !ok {
			return fmt.Errorf("required release artifact missing: %s", required)
		}
	}
	return nil
}

// VerifyNoParentSymlinks refuses symlinked parent directories on a bundle path.
func VerifyNoParentSymlinks(root, relSlash string) error {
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

// VerifyReleaseArtifacts checks every manifest artifact digest and size against
// the artifact directory (and refuses symlinked bundle parents).
func VerifyReleaseArtifacts(envelope ReleaseManifestEnvelope, artifactDir string) error {
	abBundle := IsABBundleArtifactSet(envelope.Artifacts)
	names := make([]string, 0, len(envelope.Artifacts))
	for name := range envelope.Artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if abBundle {
			if err := VerifyNoParentSymlinks(artifactDir, name); err != nil {
				return fmt.Errorf("artifact %s: %w", name, err)
			}
		} else if filepath.Base(name) != name {
			return errors.New("manifest contains an invalid artifact path")
		}
		digest, size, err := FileSHA256(filepath.Join(artifactDir, filepath.FromSlash(name)))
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
