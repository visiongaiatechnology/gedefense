// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2b): forensics exports on ML-DSA-87 (FIPS 204).
//
// A V2 export is signed with the FIPS-204 context VGT-GEDEFENSE-FORENSICS-V2.
// The signed bytes stay exactly the historical `forensicsPayload(envelope)`
// (JSON envelope prefixed with the V1 document domain), so the exported
// evidence itself is unchanged; only the signature scheme and the envelope
// metadata are new:
//
//	V1 (legacy): schema absent, signature = Ed25519 over payload,
//	             public_key = base64url Ed25519 public key.
//	V2 (new):    schema 2, algorithm "ml-dsa-87", key_id, created_at,
//	             signature = ML-DSA-87 over payload,
//	             pqc_public_key = base64url 2592-byte ML-DSA-87 public key.
//
// Verification is selected by the document schema, never by the key that happens
// to be supplied: a V2 document requires the matching ML-DSA-87 key and can
// never be verified through the Ed25519 path; a V1 document keeps verifying
// while the dual-verify window is open and is refused after
// GEDEFENSE_PQC_LEGACY_VERIFY is closed.
//
// Keys: the forensics signer is derived from the policy signing-key paths with a
// ".forensics.mldsa87" suffix and uses the same StorageCipher envelope as the
// policy/runtime keys, so no additional key file is provisioned by hand.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// forensicsSchemaV2 is the signature schema version of new exports.
const forensicsSchemaV2 = 2

// newForensicsPQCSigner loads or creates the ML-DSA-87 key pair used for
// forensics exports. It is separate from the policy-snapshot signer because the
// FIPS 204 context is part of the key's binding.
func newForensicsPQCSigner(p *PolicyStore) (*runtimePQCSigner, error) {
	if p == nil {
		return nil, fmt.Errorf("%w: policy store unavailable", ErrPQCSignerUnavailable)
	}
	return newRuntimePQCSigner(
		p.crypto,
		p.cfg.SigningKeyFile+".forensics.mldsa87",
		p.cfg.PublicKeyFile+".forensics.mldsa87",
		"forensics-pqc-signing-key",
		pqc.DomainForensics,
	)
}

// pqcKeyIDFor returns the opaque key identifier of an encoded ML-DSA-87 public
// key (same derivation the runtime facade uses in V2 envelopes).
func pqcKeyIDFor(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:pqcKeyIDBytes])
}

// splitForensicsScheme classifies a document by its signature schema. Unknown
// schemas are errors, not "probably legacy".
func splitForensicsScheme(document SignedForensicsDocument) (int, error) {
	switch document.Schema {
	case 0, 1:
		return 1, nil
	case forensicsSchemaV2:
		return forensicsSchemaV2, nil
	default:
		return 0, fmt.Errorf("%w: unsupported forensics signature schema %d", ErrPQCEnvelope, document.Schema)
	}
}

// verifyForensicsV2 verifies the ML-DSA-87 signature of a V2 document and checks
// that the embedded public key is exactly the trusted one.
func verifyForensicsV2(document SignedForensicsDocument, trustedPublicKey []byte) error {
	if document.Algorithm != pqcAlgorithmMLDSA87 {
		return fmt.Errorf("%w: unsupported forensics algorithm %q", ErrPQCEnvelope, document.Algorithm)
	}
	if len(trustedPublicKey) != pqc.MLDSA87PublicKeySize {
		return fmt.Errorf("%w: V2 forensics document requires a %d-byte ML-DSA-87 public key, got %d bytes",
			ErrPQCEnvelope, pqc.MLDSA87PublicKeySize, len(trustedPublicKey))
	}
	embedded, err := decodeForensicsBase64(document.PQCPublicKey, pqc.MLDSA87PublicKeySize)
	if err != nil {
		return fmt.Errorf("%w: embedded forensics ML-DSA-87 public key: %v", ErrPQCEnvelope, err)
	}
	if string(embedded) != string(trustedPublicKey) {
		return errors.New("forensics signer does not match the trusted ML-DSA-87 public key")
	}
	if document.KeyID == "" || document.KeyID != pqcKeyIDFor(embedded) {
		return fmt.Errorf("%w: forensics key id does not match the embedded public key", ErrPQCEnvelope)
	}
	if document.CreatedAt == nil || document.CreatedAt.IsZero() {
		return fmt.Errorf("%w: forensics document is missing its signature timestamp", ErrPQCEnvelope)
	}
	signature, err := decodeForensicsBase64(document.Signature, pqc.MLDSA87SignatureSize)
	if err != nil {
		return fmt.Errorf("%w: forensics ML-DSA-87 signature: %v", ErrPQCEnvelope, err)
	}
	payload, err := forensicsPayload(document.Envelope)
	if err != nil {
		return err
	}
	publicKey, err := pqc.DecodePublicKey(embedded)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPQCEnvelope, err)
	}
	if err := pqc.Verify(publicKey, pqc.DomainForensics, payload, signature); err != nil {
		return fmt.Errorf("%w: forensics signature verification failed", ErrPQCEnvelope)
	}
	return nil
}

// verifyForensicsV1 is the read-only legacy path for exports written before the
// migration.
func verifyForensicsV1(document SignedForensicsDocument, trustedPublicKey []byte) error {
	if !pqcLegacyVerifyEnabled() {
		return ErrPQCLegacyVerifyDisabled
	}
	if len(trustedPublicKey) != ed25519.PublicKeySize {
		return errors.New("trusted Ed25519 public key has invalid length")
	}
	embedded, err := decodeForensicsBase64(document.PublicKey, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("embedded forensics public key is malformed: %w", err)
	}
	if string(embedded) != string(trustedPublicKey) {
		return errors.New("forensics signer does not match the trusted public key")
	}
	signature, err := decodeForensicsBase64(document.Signature, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("forensics signature is malformed: %w", err)
	}
	payload, err := forensicsPayload(document.Envelope)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(trustedPublicKey), payload, signature) {
		return errors.New("forensics signature verification failed")
	}
	return nil
}

// decodeForensicsBase64 decodes canonical base64url and enforces the exact
// expected length.
func decodeForensicsBase64(encoded string, want int) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	if len(decoded) != want {
		return nil, fmt.Errorf("%d bytes, want %d", len(decoded), want)
	}
	return decoded, nil
}
