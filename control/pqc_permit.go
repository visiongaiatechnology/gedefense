// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2d): PermitV1 signing migrated to ML-DSA-87 (FIPS 204).
//
// The permit object keeps its canonical byte source (permitCanonicalBytes); the
// signature scheme is selected by the additive, signed field
// `signature_scheme`:
//
//	0/1 (legacy): Ed25519 over "VGT-GEDEFENSE-PERMIT-V1\0" || canonical
//	              (signature/signer hex lengths 128/64)
//	2 (V2):       ML-DSA-87 over the canonical bytes with the FIPS-204 context
//	              VGT-GEDEFENSE-PERMIT-V2 (signature/signer hex 9254/5184)
//
// Because `signature_scheme` is part of the signed document, a V2 permit cannot
// be downgraded to the legacy verifier and a V1 permit cannot be upgraded by
// relabelling: the scheme changes the signed bytes. The invariant "never
// AUTHORIZED unsigned" is unchanged: an unsigned permit is only admitted as
// ANALYST_MODE and a permit whose signature cannot be verified is never
// AUTHORIZED. Legacy V1 permits stay verifiable while the dual-verify window
// (GEDEFENSE_PQC_LEGACY_VERIFY) is open and are demoted fail-closed once it is
// closed; new permits written by a broker with a PQC signer are always V2.
//
// Key material uses the shared runtimePQCSigner facade, derived from the policy
// key paths (same protection class as the other runtime sites):
//
//	<policy signing key>.permit.mldsa87      (32-byte seed, StorageCipher envelope)
//	<policy public key>.permit.mldsa87       (2592-byte anchor, 0644, pinned)

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// permitSignatureSchemeLegacy is the historical Ed25519 permit scheme (field absent).
	permitSignatureSchemeLegacy = 1
	// permitSignatureSchemeMLDSA87 is the ML-DSA-87 permit scheme.
	permitSignatureSchemeMLDSA87 = 2
	// permitPQCSignatureHexBytes is the hex length of an ML-DSA-87 signature.
	permitPQCSignatureHexBytes = pqc.MLDSA87SignatureSize * 2
	// permitPQCPublicKeyHexBytes is the hex length of an ML-DSA-87 public key.
	permitPQCPublicKeyHexBytes = pqc.MLDSA87PublicKeySize * 2
	// permitPQCKeyPurpose is the StorageCipher purpose of the permit PQC seed.
	permitPQCKeyPurpose = "permit-pqc-signing-key"
)

// errPermitSignatureUnverifiable marks a signature that cannot be checked with
// the material this broker holds (no key, window closed). It is never a reason
// to grant trust: the caller demotes the permit to ANALYST_MODE.
var errPermitSignatureUnverifiable = errors.New("permit signature is unverifiable")

// newPermitPQCSigner loads/creates the ML-DSA-87 permit signing key from the
// policy key paths. An empty path or an unusable anchor is an error, never a
// silent fallback to Ed25519 signing.
func newPermitPQCSigner(signingKeyFile, publicKeyFile string, storage *StorageCipher) (*runtimePQCSigner, error) {
	signingKeyFile = strings.TrimSpace(signingKeyFile)
	publicKeyFile = strings.TrimSpace(publicKeyFile)
	if signingKeyFile == "" || publicKeyFile == "" {
		return nil, fmt.Errorf("%w: permit PQC key paths are not configured", ErrPQCSignerUnavailable)
	}
	return newRuntimePQCSigner(
		storage,
		signingKeyFile+".permit.mldsa87",
		publicKeyFile+".permit.mldsa87",
		permitPQCKeyPurpose,
		pqc.DomainPermitLedger,
	)
}

// SignPermitObjectV2 signs a permit with ML-DSA-87 and records the signer public
// key. The permit must not have been signed before (or the V1 signature is
// replaced on purpose by a re-issue).
func SignPermitObjectV2(p *PermitV1, signer *runtimePQCSigner) error {
	if p == nil || signer == nil {
		return errors.New("permit ML-DSA-87 signing key is unavailable")
	}
	publicKey := signer.PublicKeyBytes()
	if len(publicKey) != pqc.MLDSA87PublicKeySize {
		return errors.New("permit ML-DSA-87 signing key is invalid")
	}
	p.SignatureScheme = permitSignatureSchemeMLDSA87
	p.Signer = hex.EncodeToString(publicKey)
	payload, err := permitCanonicalBytes(p)
	if err != nil {
		return err
	}
	signature, _, err := signer.sign(payload)
	if err != nil {
		return err
	}
	if len(signature) != pqc.MLDSA87SignatureSize {
		return errors.New("permit ML-DSA-87 signature is malformed")
	}
	p.Signature = hex.EncodeToString(signature)
	return nil
}

// verifyPermitObjectV2 checks an ML-DSA-87 signed permit.
func verifyPermitObjectV2(p *PermitV1, signer *runtimePQCSigner) error {
	if p == nil || signer == nil {
		return errPermitSignatureUnverifiable
	}
	if p.Signature == permitSignatureAbsent {
		return errors.New("permit is unsigned")
	}
	if p.SignatureScheme != permitSignatureSchemeMLDSA87 {
		return errors.New("permit is not an ML-DSA-87 permit")
	}
	signature, err := hex.DecodeString(p.Signature)
	if err != nil || len(signature) != pqc.MLDSA87SignatureSize {
		return errors.New("permit ML-DSA-87 signature is malformed")
	}
	embeddedSigner, err := hex.DecodeString(p.Signer)
	if err != nil || len(embeddedSigner) != pqc.MLDSA87PublicKeySize {
		return errors.New("permit ML-DSA-87 signer is malformed")
	}
	if !strings.EqualFold(hex.EncodeToString(embeddedSigner), hex.EncodeToString(signer.PublicKeyBytes())) {
		return errors.New("permit was signed by an unknown ML-DSA-87 signer")
	}
	payload, err := permitCanonicalBytes(p)
	if err != nil {
		return err
	}
	if err := signer.verify(payload, signature); err != nil {
		return errors.New("permit ML-DSA-87 signature verification failed")
	}
	return nil
}

// verifyPermitLocked verifies one stored permit with the material bound to the
// broker. The broker mutex must be held.
//
// Two different failure classes are kept apart: "unverifiable" (no usable
// verifier: no key, closed legacy window, V2 permit without the ML-DSA-87
// signer) demotes the permit to ANALYST_MODE, while a present verifier that
// rejects the signature is tamper evidence (signature_invalid) and drops the
// permit. Nothing is ever verified with the wrong algorithm.
func (b *PermitBroker) verifyPermitLocked(permit *PermitV1) error {
	if b == nil || permit == nil {
		return errPermitSignatureUnverifiable
	}
	if permit.SignatureScheme == permitSignatureSchemeMLDSA87 {
		if b.pqcSigner == nil {
			return errPermitSignatureUnverifiable
		}
		if err := verifyPermitObjectV2(permit, b.pqcSigner); err != nil {
			return errors.New("signature_invalid")
		}
		return nil
	}
	if !pqcLegacyVerifyEnabled() {
		return errPermitSignatureUnverifiable
	}
	if len(b.verifyKey) != ed25519.PublicKeySize {
		return errPermitSignatureUnverifiable
	}
	if err := verifyPermitObject(permit, b.verifyKey); err != nil {
		return errors.New("signature_invalid")
	}
	return nil
}

// signPermitLocked signs a new permit with the best key the broker holds. A
// broker with a PQC signer always writes V2; otherwise the legacy Ed25519 key is
// used for compatibility (existing stores/tests). An unsigned broker leaves the
// explicit "absent" state, which is ANALYST_MODE-only.
func (b *PermitBroker) signPermitLocked(permit *PermitV1) error {
	if b == nil || permit == nil {
		return errors.New("permit object is missing")
	}
	if b.pqcSigner != nil {
		return SignPermitObjectV2(permit, b.pqcSigner)
	}
	if len(b.signKey) == ed25519.PrivateKeySize {
		return SignPermitObject(permit, ed25519.PrivateKey(b.signKey))
	}
	return nil
}

// permitSignatureStatus reports the verification material bound to the broker.
func (b *PermitBroker) permitSignatureStatusLocked() string {
	if b == nil {
		return "absent"
	}
	if b.pqcSigner != nil {
		return "attached"
	}
	if len(b.verifyKey) == ed25519.PublicKeySize {
		return "attached"
	}
	return permitSignatureAbsent
}
