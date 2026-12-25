// STATUS: V6.4.0 AP-5
package evidence

// V6.4.0 AP 5 (B2b): dual-verify migration of the evidence ledger record
// signatures from Ed25519 to ML-DSA-87 (FIPS 204, security category 5).
//
// Chain semantics are deliberately untouched: the record hash stays
// SHA-256(evidenceDomain || canonical payload), prev_hash links records exactly as
// before, and the authenticated .head checkpoint keeps its AEAD-only format (it
// never carried a signature, so there is nothing to migrate there). What changes
// is the record signature:
//
//	V1 (legacy): record.version = 1, signature = base64url Ed25519(digest, 64 B)
//	V2 (new):    record.version = 2, signature = base64url ML-DSA-87(digest, 4627 B)
//
// Both versions sign the same 32-byte SHA-256 digest, so a mixed chain stays
// linkable and every historical V1 record keeps verifying read-only during the
// dual-verify window (GEDEFENSE_PQC_LEGACY_VERIFY). New records are always V2:
// there is no configuration that writes an Ed25519 record any longer, and no
// history is re-signed automatically. A segment written by an older binary stays
// V1 until it is rotated; the next rotation starts a fresh V2 chain.
//
// Key handling: the ML-DSA-87 signer is injected through Options.NewPQCSigner.
// The concrete runtime key facade lives in the composition root because policy,
// forensics and permits share it; this package only sees the narrow PQCSigner
// capability. The ledger keeps both public keys: the 32-byte Ed25519 key for V1
// records and the 2592-byte ML-DSA-87 anchor for V2 records. Because the
// verification helpers travel through one `ed25519.PublicKey`, the verifier is
// encoded as legacy key || ML-DSA-87 key (32 + 2592 bytes). ed25519.PublicKey is
// a []byte type, so the internal signature stays unchanged while verification
// still dispatches by record version.

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// evidenceRecordVersionV2 is the version of an ML-DSA-87 signed record.
	evidenceRecordVersionV2 = 2
	// evidenceLegacyKeyBytes is the size of the legacy Ed25519 public key.
	evidenceLegacyKeyBytes = ed25519.PublicKeySize
	// evidencePQCPublicKeyBytes is the size of the ML-DSA-87 public key.
	evidencePQCPublicKeyBytes = pqc.MLDSA87PublicKeySize
	// evidenceVerifierBytes is the length of the dual verifier value:
	// legacy Ed25519 key || ML-DSA-87 key.
	evidenceVerifierBytes = evidenceLegacyKeyBytes + evidencePQCPublicKeyBytes

	// LegacyVerifyEnv disables the legacy Ed25519 verification path at the end of
	// the dual-verify window. It is the same environment switch the runtime PQC
	// facade in the composition root reads; default: enabled.
	LegacyVerifyEnv = "GEDEFENSE_PQC_LEGACY_VERIFY"
)

var (
	// ErrPQCLegacyVerifyDisabled reports a legacy artifact that was refused
	// because the dual-verify window has been closed by configuration.
	ErrPQCLegacyVerifyDisabled = errors.New("legacy Ed25519 verification disabled by " + LegacyVerifyEnv)
	// ErrPQCSignerUnavailable reports a runtime signer that could not be loaded.
	ErrPQCSignerUnavailable = errors.New("PQC runtime signer unavailable")
	// ErrPQCEnvelope reports a malformed V2 signature envelope.
	ErrPQCEnvelope = errors.New("PQC signature envelope is invalid")
)

// PQCSigner is the narrow ML-DSA-87 signing capability a ledger needs. The
// runtime key implementation is provided by the composition root; a nil or
// failing signer is fail-closed and never falls back to the legacy Ed25519
// write path.
type PQCSigner interface {
	PublicKeyBytes() []byte
	Sign(digest []byte) ([]byte, error)
}

// pqcLegacyVerifyEnabled reports whether legacy Ed25519 artifacts are still
// accepted. In V7.0.0 the default is closed (fail-closed); only explicit
// opt-in values ("1", "true", "on", "yes", "enabled") re-open it for migration
// or regression testing.
func pqcLegacyVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(LegacyVerifyEnv))) {
	case "1", "true", "on", "yes", "enabled":
		return true
	default:
		return false
	}
}

// dualEvidenceVerifier combines the legacy and the ML-DSA-87 public key into the
// opaque verifier value described above.
func dualEvidenceVerifier(legacy ed25519.PublicKey, pqcPublic []byte) ed25519.PublicKey {
	if len(legacy) != evidenceLegacyKeyBytes || len(pqcPublic) != evidencePQCPublicKeyBytes {
		return nil
	}
	combined := make([]byte, evidenceVerifierBytes)
	copy(combined, legacy)
	copy(combined[evidenceLegacyKeyBytes:], pqcPublic)
	return ed25519.PublicKey(combined)
}

// splitEvidenceVerifier separates the dual verifier. A bare 32-byte value is the
// legacy-only verifier (used by tests and by callers that only hold the V1 key);
// every other length is rejected so a truncated anchor fails closed.
func splitEvidenceVerifier(verifier ed25519.PublicKey) (legacy ed25519.PublicKey, pqcPublic []byte, err error) {
	switch len(verifier) {
	case evidenceLegacyKeyBytes:
		return verifier, nil, nil
	case evidenceVerifierBytes:
		return verifier[:evidenceLegacyKeyBytes], verifier[evidenceLegacyKeyBytes:], nil
	default:
		return nil, nil, fmt.Errorf("%w: verifier is %d bytes, want %d or %d",
			ErrPQCEnvelope, len(verifier), evidenceLegacyKeyBytes, evidenceVerifierBytes)
	}
}

// evidenceVerifier returns the dual verifier of this ledger. A nil ledger yields
// nil (the verification helpers fail closed on it).
func (l *Ledger) evidenceVerifier() ed25519.PublicKey {
	if l == nil {
		return nil
	}
	if l.pqcSigner == nil {
		return l.publicKey
	}
	return dualEvidenceVerifier(l.publicKey, l.pqcSigner.PublicKeyBytes())
}

// signEvidenceRecordV2 produces the ML-DSA-87 signature of one record digest.
// New records are always V2; a missing signer is an error, never a silent
// Ed25519 fallback.
func (l *Ledger) signEvidenceRecordV2(digest []byte) (string, error) {
	if l == nil || l.pqcSigner == nil {
		return "", fmt.Errorf("%w: evidence ML-DSA-87 signer missing", ErrPQCSignerUnavailable)
	}
	signature, err := l.pqcSigner.Sign(digest)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(signature), nil
}

// verifyEvidenceRecordSignature verifies a record signature with the scheme
// selected by the record version.
//
// Downgrade rules: a V2 record is verified only as ML-DSA-87 (an Ed25519
// signature can never satisfy it), a V1 record is verified only as Ed25519 and
// only while the legacy window is open. Anything else is an error.
func verifyEvidenceRecordSignature(record Record, digest []byte, verifier ed25519.PublicKey) error {
	legacyKey, pqcKey, err := splitEvidenceVerifier(verifier)
	if err != nil {
		return err
	}
	signature, err := base64.RawURLEncoding.DecodeString(record.Signature)
	if err != nil {
		return errors.New("evidence signature is not canonical base64url")
	}
	switch record.Version {
	case evidenceRecordVersion:
		if !pqcLegacyVerifyEnabled() {
			return ErrPQCLegacyVerifyDisabled
		}
		if len(legacyKey) != evidenceLegacyKeyBytes {
			return errors.New("evidence legacy verifier key is unavailable")
		}
		if len(signature) != ed25519.SignatureSize || !ed25519.Verify(legacyKey, digest, signature) {
			return errors.New("evidence signature verification failed")
		}
		return nil
	case evidenceRecordVersionV2:
		if len(pqcKey) != evidencePQCPublicKeyBytes {
			return errors.New("evidence ML-DSA-87 verifier key is unavailable")
		}
		if len(signature) != pqc.MLDSA87SignatureSize {
			return fmt.Errorf("%w: evidence signature is %d bytes, want %d",
				ErrPQCEnvelope, len(signature), pqc.MLDSA87SignatureSize)
		}
		publicKey, decodeErr := pqc.DecodePublicKey(pqcKey)
		if decodeErr != nil {
			return fmt.Errorf("%w: %v", ErrPQCEnvelope, decodeErr)
		}
		if verifyErr := pqc.Verify(publicKey, pqc.DomainEvidenceLedger, digest, signature); verifyErr != nil {
			return fmt.Errorf("%w: evidence signature verification failed", ErrPQCEnvelope)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported evidence record version %d", ErrPQCEnvelope, record.Version)
	}
}
