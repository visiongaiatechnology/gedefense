package updater

// V6.4.0 FIND-001 fix: hybrid root-of-trust verification for A/B bundles. Kept
// separate from verify.go so both units stay reviewable (<500 lines each).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

// hybridEnvelopeJSON is the optional JSON wrapper for binary hybrid envelopes.
// The canonical wrapper carries the shared root-envelope schema; an empty schema
// is accepted as the legacy wrapper form that pre-6.4.0 test fixtures used (the
// cryptographic envelope itself is always verified in full either way).
type hybridEnvelopeJSON struct {
	Schema         string `json:"schema,omitempty"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

// hybridEnvelopeWrapperSchema is the canonical JSON wrapper schema written by
// the hybrid bundle builder (shared with the root-of-trust signer).
const hybridEnvelopeWrapperSchema = "vgt-gedefense-pqc-root-envelope-v1"

// productionSLHDSAVerifier is the production adapter over the real FIPS 205
// implementation in control/pqc/slhdsa. It never fakes a verification: wrong
// lengths and unparsable public keys are rejected, and the underlying
// implementation returns false for an invalid signature.
type productionSLHDSAVerifier struct{}

func (productionSLHDSAVerifier) Verify(publicKey, message, signature []byte) bool {
	if len(publicKey) != slhdsa.PublicKeySize || len(signature) != slhdsa.SignatureSize {
		return false
	}
	key, err := slhdsa.UnmarshalPublicKey(publicKey)
	if err != nil {
		return false
	}
	return slhdsa.Verify(key, message, signature)
}

func (productionSLHDSAVerifier) PublicKeySize() int { return slhdsa.PublicKeySize }

// NewProductionHybridVerifier returns the SLH-DSA verifier the production
// updater composition injects into Config.HybridVerifier. Tests keep injecting
// their own verifier; production must not.
func NewProductionHybridVerifier() pqc.SLHDSAVerifier { return productionSLHDSAVerifier{} }

// verifyHybridEnvelope enforces the post-quantum hybrid policy:
//   - RequireHybrid set and no envelope present => error;
//   - envelope present and no verifier => error (never Ed25519-only fallback);
//   - envelope present => full ML-DSA-87 + SLH-DSA verification over the
//     canonical release-manifest bytes with the release manifest V2 domain.
func (updater *Updater) verifyHybridEnvelope(stagingDirectory string, canonical []byte) (bool, error) {
	binaryPath := filepath.Join(stagingDirectory, HybridEnvelopeFileName)
	jsonPath := filepath.Join(stagingDirectory, HybridEnvelopeJSONFileName)
	hasBinary, err := regularFileExists(binaryPath)
	if err != nil {
		return false, err
	}
	hasJSON, err := regularFileExists(jsonPath)
	if err != nil {
		return false, err
	}
	if hasBinary && hasJSON {
		return false, fmt.Errorf("%w: both hybrid envelope variants are present", ErrUnexpectedBundleFile)
	}
	if !hasBinary && !hasJSON {
		if updater.config.RequireHybrid {
			return false, fmt.Errorf("%w: bundle has no %s", ErrHybridRequired, HybridEnvelopeFileName)
		}
		return false, nil
	}
	verifier := updater.config.HybridVerifier
	if verifier == nil {
		if !updater.config.RequireHybrid {
			// Optional envelope without an injected verifier stays a configuration
			// error: a production updater always wires one.
			return false, ErrHybridVerifierMissing
		}
		// A required-hybrid updater may omit the explicit injection; the production
		// FIPS 205 verifier is the default then (still with pinned keys below).
		verifier = NewProductionHybridVerifier()
	}
	// Candidate keys: the production registry form first, then the legacy single
	// key pair form for direct/test configurations. An envelope is only accepted
	// when BOTH signatures verify under one single candidate key.
	type candidate struct {
		ml  *pqc.PublicKey
		slh []byte
	}
	candidates := make([]candidate, 0, len(updater.config.HybridKeys)+1)
	for _, key := range updater.config.HybridKeys {
		if key.Usable() {
			candidates = append(candidates, candidate{ml: key.ML, slh: key.SLH})
		}
	}
	if updater.config.HybridMLDSAPublicKey != nil && len(updater.config.HybridSLHDSAPublicKey) > 0 {
		candidates = append(candidates, candidate{ml: updater.config.HybridMLDSAPublicKey, slh: updater.config.HybridSLHDSAPublicKey})
	}
	if len(candidates) == 0 {
		// An envelope without any pinned hybrid verification key is a hard
		// configuration error, never a reason to fall back to Ed25519.
		return false, fmt.Errorf("%w: hybrid envelope present but no hybrid verification keys are configured", ErrHybridInvalid)
	}
	var envelopeDocument []byte
	if hasBinary {
		envelopeDocument, err = readBoundedRegularFile(binaryPath, pqc.MaxHybridEnvelopeSize)
	} else {
		envelopeDocument, err = decodeHybridEnvelopeJSON(jsonPath)
	}
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrHybridInvalid, err)
	}
	envelope, err := pqc.ParseHybridEnvelope(envelopeDocument)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrHybridInvalid, err)
	}
	var failures []error
	for _, key := range candidates {
		if verifyErr := pqc.VerifyHybridEnvelope(envelope, pqc.DomainReleaseManifest, canonical, key.ml, key.slh, verifier); verifyErr == nil {
			return true, nil
		} else {
			failures = append(failures, verifyErr)
		}
	}
	return false, fmt.Errorf("%w: %v", ErrHybridInvalid, errors.Join(failures...))
}

// decodeHybridEnvelopeJSON decodes the single-field JSON wrapper strictly.
func decodeHybridEnvelopeJSON(path string) ([]byte, error) {
	raw, err := readBoundedRegularFile(path, MaxHybridEnvelopeJSONBytes)
	if err != nil {
		return nil, err
	}
	var wrapper hybridEnvelopeJSON
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wrapper); err != nil {
		return nil, fmt.Errorf("hybrid envelope JSON: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("hybrid envelope JSON contains trailing data")
	}
	if wrapper.Schema != "" && wrapper.Schema != hybridEnvelopeWrapperSchema {
		return nil, errors.New("hybrid envelope JSON schema mismatch")
	}
	if wrapper.EnvelopeBase64 == "" {
		return nil, errors.New("hybrid envelope JSON has no envelope_base64 field")
	}
	// The shared root-signer wrapper uses canonical standard base64; older test
	// fixtures used raw URL base64. Both are decoded strictly (round-trip equal)
	// and the cryptographic envelope itself is always fully verified.
	decoded, stdErr := base64.StdEncoding.DecodeString(wrapper.EnvelopeBase64)
	if stdErr != nil || base64.StdEncoding.EncodeToString(decoded) != wrapper.EnvelopeBase64 {
		decoded, stdErr = base64.RawURLEncoding.DecodeString(wrapper.EnvelopeBase64)
		if stdErr != nil || base64.RawURLEncoding.EncodeToString(decoded) != wrapper.EnvelopeBase64 {
			return nil, fmt.Errorf("hybrid envelope base64: %v", stdErr)
		}
	}
	if len(decoded) > pqc.MaxHybridEnvelopeSize {
		return nil, fmt.Errorf("hybrid envelope exceeds %d bytes", pqc.MaxHybridEnvelopeSize)
	}
	return decoded, nil
}
