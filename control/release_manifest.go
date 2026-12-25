// STATUS: GOLD
package main

// Wave 2B: the release manifest model, signing and verification logic moved to
// the Layer-2b package control/internal/policy (release_manifest.go,
// manifest_verify.go). This file is the package-main compatibility facade: it
// aliases the wire types, forwards the historical function names and injects the
// root-only offline hybrid root-key operations (pqc_rootsign*.go), the legacy
// Ed25519 dual-verify window and the compiled-in software version.
//
// No root secret is read in internal/policy: compile-time pinned release keys
// come from Layer-2a internal/updater, the root hybrid keys and registry stay
// here and are supplied per call through policy.ManifestRootOps.

import (
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	releaseManifestDomain   = policy.ManifestDomain
	releaseManifestSchemaV1 = policy.ManifestSchemaV1
	releaseManifestSchemaV2 = policy.ManifestSchemaV2
)

// Wire types stay available under their historical package-main names.
type (
	ReleaseArtifact             = policy.ReleaseArtifact
	ReleaseManifestEnvelope     = policy.ReleaseManifestEnvelope
	ReleaseManifestPQCSignature = policy.ReleaseManifestPQCSignature
	SignedReleaseManifest       = policy.SignedReleaseManifest
)

// defaultReleaseManifestOps builds the root-side offline root-key adapter for
// one manifest operation. It is evaluated per call so tests that rotate the
// pinned release keys or toggle GEDEFENSE_PQC_LEGACY_VERIFY see the change.
func defaultReleaseManifestOps() policy.ManifestRootOps {
	return policy.ManifestRootOps{
		Version: version,
		HybridConfigured: func() (bool, error) {
			_, configured, err := rootSigningKeysFromEnv()
			return configured, err
		},
		SignHybrid: func(domain string, payload []byte) ([]byte, error) {
			keys, configured, err := rootSigningKeysFromEnv()
			if err != nil {
				return nil, err
			}
			if !configured {
				return nil, errors.New("release manifest root hybrid keys are not configured")
			}
			return rootSignEnvelopeJSON(domain, payload, keys)
		},
		VerifyHybridJSON:  verifyRootHybridEnvelopeJSON,
		VerifyHybrid:      verifyRootHybridEnvelope,
		LegacyVerify:      rootLegacyVerifyEnabled(),
		ErrPQCRequired:    ErrRootPQCRequired,
		ErrLegacyDisabled: ErrRootLegacyDisabled,
	}
}

// ---- historical function names ---------------------------------------------

func pinnedReleasePublicKeys() ([]ed25519.PublicKey, error) {
	return policy.PinnedReleasePublicKeys()
}

func pinnedReleasePublicKey() (ed25519.PublicKey, error) {
	return policy.PinnedReleasePublicKey()
}

func canonicalReleaseManifest(envelope ReleaseManifestEnvelope) ([]byte, error) {
	return policy.CanonicalReleaseManifest(envelope)
}

func releaseBuildTime() (time.Time, error) {
	return policy.ReleaseBuildTime()
}

func fileSHA256(path string) (string, int64, error) {
	return policy.FileSHA256(path)
}

func releaseManifestChannelForVersion(releaseVersion string) string {
	return policy.ReleaseManifestChannelForVersion(releaseVersion)
}

func releaseManifestChannel() string {
	return policy.ReleaseManifestChannel(version)
}

func buildReleaseEnvelope(dir string) (ReleaseManifestEnvelope, error) {
	return policy.BuildReleaseEnvelope(dir, version)
}

func loadReleaseKeyPair(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	return policy.LoadReleaseKeyPair(privatePath, publicPath)
}

func SignReleaseDirectory(dir, privatePath, publicPath, output string) error {
	return policy.SignReleaseDirectory(dir, privatePath, publicPath, output, defaultReleaseManifestOps())
}

func strictPublicReleaseKey(path string) ([]byte, error) {
	return policy.StrictPublicReleaseKey(path)
}

func strictManifestBytes(path string) ([]byte, error) {
	return policy.StrictManifestBytes(path)
}

func expectedReleaseToolchains() map[string]string {
	return policy.ExpectedReleaseToolchains()
}

func isABBundleArtifactSet(artifacts map[string]ReleaseArtifact) bool {
	return policy.IsABBundleArtifactSet(artifacts)
}

func validateReleaseEnvelope(envelope ReleaseManifestEnvelope, allowABUpgrade bool) error {
	return policy.ValidateReleaseEnvelope(envelope, allowABUpgrade, version)
}

func VerifyPinnedReleaseManifest(manifestPath, publicPath, artifactDir string, pinnedPublicKey ed25519.PublicKey) (SignedReleaseManifest, error) {
	return policy.VerifyPinnedReleaseManifest(manifestPath, publicPath, artifactDir, pinnedPublicKey, defaultReleaseManifestOps())
}

func VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey) (SignedReleaseManifest, error) {
	return policy.VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir, pinnedKeys, defaultReleaseManifestOps())
}

func VerifyReleaseManifest(manifestPath, publicPath, artifactDir string) (SignedReleaseManifest, error) {
	return policy.VerifyReleaseManifest(manifestPath, publicPath, artifactDir, defaultReleaseManifestOps())
}

func verifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey, requireArtifactDir, allowABUpgrade bool) (SignedReleaseManifest, error) {
	return policy.VerifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir, pinnedKeys, requireArtifactDir, allowABUpgrade, defaultReleaseManifestOps())
}

func loadReleaseManifestPQCSidecar(manifestPath, artifactDir string) (*pqc.HybridEnvelope, error) {
	return policy.LoadReleaseManifestPQCSidecar(manifestPath, artifactDir)
}

func verifyNoParentSymlinks(root, relSlash string) error {
	return policy.VerifyNoParentSymlinks(root, relSlash)
}

func verifyReleaseArtifacts(envelope ReleaseManifestEnvelope, artifactDir string) error {
	return policy.VerifyReleaseArtifacts(envelope, artifactDir)
}
