// STATUS: GOLD
package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// releaseManifestSidecarWrapper is the canonical JSON wrapper shape shared with
// the A/B bundle builder: it carries one base64-encoded pqc.HybridEnvelope.
type releaseManifestSidecarWrapper struct {
	Schema         string `json:"schema,omitempty"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

// LoadReleaseManifestPQCSidecar reads and strictly parses the optional hybrid
// envelope sidecar for A/B bundles. Exactly one of release-manifest.pqc.bin
// (canonical binary envelope) or release-manifest.pqc.json (base64 wrapper) may
// be present. Missing is not an error; a present but unreadable, symlinked,
// oversized or malformed sidecar is fail-closed (FIND-008).
func LoadReleaseManifestPQCSidecar(manifestPath, artifactDir string) (*pqc.HybridEnvelope, error) {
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

// VerifyPinnedReleaseManifest verifies manifestPath against the pinned trust
// anchor publicKey (never trusting a caller-chosen public key). When publicPath
// is supplied, it must be a valid regular key file whose exact bytes match the
// pinned trust anchor.
func VerifyPinnedReleaseManifest(manifestPath, publicPath, artifactDir string, pinnedPublicKey ed25519.PublicKey, ops ManifestRootOps) (SignedReleaseManifest, error) {
	return VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir, []ed25519.PublicKey{pinnedPublicKey}, ops)
}

// VerifyPinnedReleaseManifestKeys verifies manifestPath against one of the
// compile-time pinned trust anchors (active key + optional rotation overlap
// key). Both flat staging manifests and canonical 5-artifact A/B bundle
// manifests are supported for update windows.
func VerifyPinnedReleaseManifestKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey, ops ManifestRootOps) (SignedReleaseManifest, error) {
	return VerifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir, pinnedKeys, true, true, ops)
}

// VerifyReleaseManifest verifies manifestPath against the public key file
// supplied by the caller (CLI verification path).
func VerifyReleaseManifest(manifestPath, publicPath, artifactDir string, ops ManifestRootOps) (SignedReleaseManifest, error) {
	publicRaw, err := StrictPublicReleaseKey(publicPath)
	if err != nil {
		return SignedReleaseManifest{}, err
	}
	return VerifyReleaseManifestWithKeys(manifestPath, "", artifactDir, []ed25519.PublicKey{ed25519.PublicKey(publicRaw)}, false, false, ops)
}

// VerifyReleaseManifestWithKeys is the complete manifest verification path:
// pinned-key match, envelope validation, hybrid root verification (embedded V2
// envelope or A/B sidecar), legacy Ed25519 dual-verify window and artifact
// digest verification.
func VerifyReleaseManifestWithKeys(manifestPath, publicPath, artifactDir string, pinnedKeys []ed25519.PublicKey, requireArtifactDir, allowABUpgrade bool, ops ManifestRootOps) (SignedReleaseManifest, error) {
	if len(pinnedKeys) == 0 {
		return SignedReleaseManifest{}, errors.New("pinned release public key is unavailable")
	}
	for _, key := range pinnedKeys {
		if len(key) != ed25519.PublicKeySize {
			return SignedReleaseManifest{}, errors.New("pinned release public key is unavailable")
		}
	}
	if publicPath != "" {
		supplied, err := StrictPublicReleaseKey(publicPath)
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
	manifestRaw, err := StrictManifestBytes(manifestPath)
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
	if err := ValidateReleaseEnvelope(document.Envelope, allowABUpgrade, ops.Version); err != nil {
		return SignedReleaseManifest{}, err
	}
	hybridEnvelope := document.PQC
	var hybridSidecar *pqc.HybridEnvelope
	if hybridEnvelope == nil {
		// FIND-008: A/B bundles carry the hybrid envelope as release-manifest.pqc.bin
		// (or the .json wrapper) next to the manifest. The updater verifies it in the
		// bundle path; the update-window/cutover path reaches this function directly
		// and must prove the same PQC signature against GEDEFENSE_PQC_ROOT_KEYS.
		sidecar, sidecarErr := LoadReleaseManifestPQCSidecar(manifestPath, artifactDir)
		if sidecarErr != nil {
			return SignedReleaseManifest{}, sidecarErr
		}
		hybridSidecar = sidecar
	}
	hybrid := hybridEnvelope != nil || hybridSidecar != nil
	if document.Envelope.Schema == ManifestSchemaV2 && !hybrid {
		return SignedReleaseManifest{}, fmt.Errorf("%w: V2 release manifest has no hybrid envelope", ops.pqcRequiredErr())
	}
	payload, err := CanonicalReleaseManifest(document.Envelope)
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
		if ops.VerifyHybridJSON == nil {
			return SignedReleaseManifest{}, errors.New("release manifest PQC verification is unavailable")
		}
		if err := ops.VerifyHybridJSON(pqc.DomainReleaseManifest, payload, wrapperJSON); err != nil {
			return SignedReleaseManifest{}, fmt.Errorf("release manifest PQC signature: %w", err)
		}
	} else if hybridSidecar != nil {
		if ops.VerifyHybrid == nil {
			return SignedReleaseManifest{}, errors.New("release manifest PQC verification is unavailable")
		}
		if err := ops.VerifyHybrid(pqc.DomainReleaseManifest, payload, hybridSidecar); err != nil {
			return SignedReleaseManifest{}, fmt.Errorf("release manifest PQC sidecar signature: %w", err)
		}
	}
	// Legacy Ed25519 signature: verified only while the dual-verify window is open.
	// A V2 hybrid manifest remains verifiable after the window closes; a V1
	// manifest does not (there is no silent fallback).
	if ops.LegacyVerify {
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
		if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(matchedKey, append([]byte(ManifestDomain), payload...), signature) {
			return SignedReleaseManifest{}, errors.New("release manifest signature verification failed")
		}
	} else if !hybrid {
		return SignedReleaseManifest{}, fmt.Errorf("%w: release manifest has no hybrid envelope", ops.legacyDisabledErr())
	}
	if artifactDir != "" {
		if err := VerifyReleaseArtifacts(document.Envelope, artifactDir); err != nil {
			return SignedReleaseManifest{}, err
		}
	}
	return document, nil
}
