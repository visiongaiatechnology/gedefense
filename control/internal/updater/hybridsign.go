package updater

// V6.4.0 FIND-001 fix: deterministic hybrid signing of an A/B release manifest
// for the offline bundle builder.
//
// The same envelope format and signing procedure as control/cmd/vgt-release-sign
// is used: ML-DSA-87 (FIPS 204, deterministic) signs the canonical manifest
// bytes with the FIPS 204 context set to the release-manifest V2 domain, and
// SLH-DSA-SHAKE-256s (FIPS 205) signs CanonicalHybridMessage(domain, manifest).
// Both key IDs are the shared public key identity so the pinned root registry can
// select the key. No private key ever leaves this process and no new dependency
// is introduced.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	hybridSignerMLSeedSize = pqc.MLDSA87SeedSize
	hybridSignerKeyIDLabel = "vgt-gedefense-root-key-v1\n"
)

// HybridReleaseSigner is the offline hybrid signer for one release-manifest key
// pair. It is only used by the bundle builder and tests; the verifier side never
// holds a private key.
type HybridReleaseSigner struct {
	mlSeed []byte
	slhKey []byte
}

// NewHybridReleaseSigner validates and copies one ML-DSA-87 seed (32 bytes) and
// one serialized SLH-DSA private key (128 bytes).
func NewHybridReleaseSigner(mlSeed, slhKey []byte) (*HybridReleaseSigner, error) {
	if len(mlSeed) != hybridSignerMLSeedSize {
		return nil, fmt.Errorf("%w: ML-DSA-87 seed must be %d bytes", ErrReleaseBuild, hybridSignerMLSeedSize)
	}
	if len(slhKey) != slhdsa.PrivateKeySize {
		return nil, fmt.Errorf("%w: SLH-DSA private key must be %d bytes", ErrReleaseBuild, slhdsa.PrivateKeySize)
	}
	return &HybridReleaseSigner{
		mlSeed: append([]byte(nil), mlSeed...),
		slhKey: append([]byte(nil), slhKey...),
	}, nil
}

// KeyID returns the shared public key identity (lowercase hex SHA-256 over the
// key-id label and both canonical public keys). It is public metadata.
func (signer *HybridReleaseSigner) KeyID() (string, error) {
	ml, slh, err := signer.publicKeys()
	if err != nil {
		return "", err
	}
	digest := sha256.New()
	_, _ = digest.Write([]byte(hybridSignerKeyIDLabel))
	_, _ = digest.Write(ml)
	_, _ = digest.Write(slh)
	return hex.EncodeToString(digest.Sum(nil)), nil
}

func (signer *HybridReleaseSigner) publicKeys() ([]byte, []byte, error) {
	if signer == nil {
		return nil, nil, errors.New("hybrid release signer is missing")
	}
	mlPrivate, err := pqc.NewPrivateKeyFromSeed(signer.mlSeed)
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 seed: %w", err)
	}
	mlPublic, err := mlPrivate.PublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	slhPrivate, err := slhdsa.UnmarshalPrivateKey(signer.slhKey)
	if err != nil {
		return nil, nil, fmt.Errorf("SLH-DSA private key: %w", err)
	}
	return mlPublic.Encode(), slhPrivate.PublicKey().MarshalBinary(), nil
}

// SignManifest returns the canonical JSON wrapper for one hybrid envelope over
// the canonical release-manifest bytes. Both signatures are deterministic, so
// SOURCE_DATE_EPOCH-based reproducible bundles stay byte-identical.
func (signer *HybridReleaseSigner) SignManifest(canonical []byte) ([]byte, error) {
	if len(canonical) == 0 {
		return nil, fmt.Errorf("%w: canonical manifest is empty", ErrReleaseBuild)
	}
	mlPublic, slhPublic, err := signer.publicKeys()
	if err != nil {
		return nil, err
	}
	mlPrivate, err := pqc.NewPrivateKeyFromSeed(signer.mlSeed)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 seed: %w", err)
	}
	mlSignature, err := pqc.SignDeterministic(mlPrivate, pqc.DomainReleaseManifest, canonical)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 sign: %w", err)
	}
	hybridMessage, err := pqc.CanonicalHybridMessage(pqc.DomainReleaseManifest, canonical)
	if err != nil {
		return nil, fmt.Errorf("hybrid canonical message: %w", err)
	}
	slhPrivate, err := slhdsa.UnmarshalPrivateKey(signer.slhKey)
	if err != nil {
		return nil, fmt.Errorf("SLH-DSA private key: %w", err)
	}
	slhSignature, err := slhdsa.Sign(slhPrivate, hybridMessage)
	if err != nil {
		return nil, fmt.Errorf("SLH-DSA sign: %w", err)
	}
	keyID := sha256.New()
	_, _ = keyID.Write([]byte(hybridSignerKeyIDLabel))
	_, _ = keyID.Write(mlPublic)
	_, _ = keyID.Write(slhPublic)
	rawKeyID := keyID.Sum(nil)
	envelope, err := pqc.NewHybridEnvelope(pqc.DomainReleaseManifest, mlSignature, slhSignature, rawKeyID, rawKeyID)
	if err != nil {
		return nil, fmt.Errorf("hybrid envelope: %w", err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("hybrid envelope encoding: %w", err)
	}
	wrapper := hybridEnvelopeJSON{
		Schema:         hybridEnvelopeWrapperSchema,
		EnvelopeBase64: base64.StdEncoding.EncodeToString(encoded),
	}
	raw, err := json.MarshalIndent(wrapper, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("hybrid envelope JSON: %w", err)
	}
	return append(raw, '\n'), nil
}
