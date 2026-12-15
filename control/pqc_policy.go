// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2a): dual-verify migration of the signed policy snapshot.
//
// Wire format of a policy document (control/policy.go, PolicyDocument):
//
//	V1 (legacy):  {"envelope":{...}, "signature":"<base64url Ed25519>"}
//	V2 (default): {"envelope":{...}, "signature":"<base64url ML-DSA-87>",
//	               "schema":2, "algorithm":"ml-dsa-87", "key_id":"<hex>",
//	               "created_at":"<RFC3339>"}
//
// The signed bytes stay exactly canonicalPolicy(envelope), so the anti-rollback
// generation floor and every existing envelope rule are unchanged. V2 signatures
// use the FIPS 204 context VGT-GEDEFENSE-POLICY-SNAPSHOT-V2 (control/pqc domains)
// instead of the algorithm-less Ed25519 message.
//
// Migration window: V1 documents are still verified while
// GEDEFENSE_PQC_LEGACY_VERIFY is enabled (default). The next legitimate Persist
// writes a V2 document; Load never rewrites a verified V1 document into V2 in
// place, so a read cannot change the trust anchor on its own. Once the environment
// switch is off, a V1 document is rejected fail-closed and an operator must
// explicitly re-persist the intent with the V2 writer.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

func resolvePinnedPolicyPQCPublicKey(cfg PolicyConfig) ([]byte, []byte, bool, error) {
	var shaPin []byte
	hasPin := false
	if rawHex := strings.TrimSpace(os.Getenv(policyPQCPinnedPubKeySHA256Env)); rawHex != "" {
		decoded, err := hex.DecodeString(rawHex)
		if err != nil || len(decoded) != sha256.Size {
			return nil, nil, true, fmt.Errorf("%w: invalid %s", ErrPQCSignerUnavailable, policyPQCPinnedPubKeySHA256Env)
		}
		shaPin = decoded
		hasPin = true
	}
	requireRoot := strings.TrimSpace(os.Getenv(policyRequireRootPinEnv)) == "1"
	var rawPin []byte
	if pinFile := strings.TrimSpace(os.Getenv(policyPQCPinnedPubKeyFileEnv)); pinFile != "" {
		pinned, err := readPinnedPublicKeyFile(pinFile, pqc.MLDSA87PublicKeySize, requireRoot || isRootPolicyPinPath(pinFile))
		if err != nil {
			return nil, nil, true, fmt.Errorf("%w: policy PQC pin: %v", ErrPQCSignerUnavailable, err)
		}
		rawPin = pinned
		hasPin = true
	} else if isRootPolicyPinPath(cfg.PublicKeyFile + ".mldsa87") {
		if _, err := os.Lstat(cfg.PublicKeyFile + ".mldsa87"); err == nil {
			pinned, pinErr := readPinnedPublicKeyFile(cfg.PublicKeyFile+".mldsa87", pqc.MLDSA87PublicKeySize, true)
			if pinErr != nil {
				return nil, nil, true, fmt.Errorf("%w: policy PQC root public key: %v", ErrPQCSignerUnavailable, pinErr)
			}
			rawPin = pinned
			hasPin = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, true, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
		}
	} else if isProductionPolicyPath(cfg.SigningKeyFile) || isProductionPolicyPath(cfg.PublicKeyFile) {
		if _, err := os.Lstat(defaultEtcPolicyPQCPubKeyPin); err == nil {
			pinned, pinErr := readPinnedPublicKeyFile(defaultEtcPolicyPQCPubKeyPin, pqc.MLDSA87PublicKeySize, true)
			if pinErr != nil {
				return nil, nil, true, fmt.Errorf("%w: policy PQC root pin: %v", ErrPQCSignerUnavailable, pinErr)
			}
			rawPin = pinned
			hasPin = true
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, true, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
		}
	}
	return rawPin, shaPin, hasPin, nil
}

// newPolicyPQCSigner loads/creates the ML-DSA-87 key pair next to the legacy
// Ed25519 policy key. The public key lives in a separate 2592-byte anchor file;
// both paths keep the legacy key's naming scheme plus a ".mldsa87" suffix.
func newPolicyPQCSigner(cfg PolicyConfig, storage *StorageCipher) (*runtimePQCSigner, error) {
	rawPin, shaPin, hasPin, pinErr := resolvePinnedPolicyPQCPublicKey(cfg)
	if pinErr != nil {
		return nil, pinErr
	}
	privPath := cfg.SigningKeyFile + ".mldsa87"
	pubPath := cfg.PublicKeyFile + ".mldsa87"
	if _, err := os.Lstat(privPath); errors.Is(err, os.ErrNotExist) {
		if hasPin {
			return nil, fmt.Errorf("%w: policy PQC signing key missing while external public key pin is configured", ErrPQCSignerUnavailable)
		}
		if _, pubErr := os.Lstat(pubPath); pubErr == nil {
			return nil, fmt.Errorf("%w: policy PQC signing key missing while public key anchor already exists", ErrPQCSignerUnavailable)
		} else if !errors.Is(pubErr, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, pubErr)
		}
	} else if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	signer, err := newRuntimePQCSigner(
		storage,
		privPath,
		pubPath,
		"policy-pqc-signing-key",
		pqc.DomainPolicySnapshot,
	)
	if err != nil {
		return nil, err
	}
	if hasPin {
		pubBytes := signer.PublicKeyBytes()
		if len(rawPin) == pqc.MLDSA87PublicKeySize && !bytes.Equal(pubBytes, rawPin) {
			signer.Zeroize()
			return nil, fmt.Errorf("%w: policy PQC public key does not match external pinned anchor", ErrPQCSignerUnavailable)
		}
		if len(shaPin) == sha256.Size {
			digest := sha256.Sum256(pubBytes)
			if subtle.ConstantTimeCompare(digest[:], shaPin) != 1 {
				signer.Zeroize()
				return nil, fmt.Errorf("%w: policy PQC public key digest does not match external pin", ErrPQCSignerUnavailable)
			}
		}
	}
	return signer, nil
}

// legacyPolicySignerLabel is the operator-facing label of the V1 key.
func (p *PolicyStore) legacyPolicySignerLabel() string {
	if p == nil || len(p.publicKey) != ed25519.PublicKeySize {
		return "ed25519:unavailable"
	}
	return fmt.Sprintf("ed25519:%x", p.publicKey[:8])
}

// policyDocumentSignerLabel reports which signer a parsed document is bound to.
// It is used for status projections of documents that were already verified.
func (p *PolicyStore) policyDocumentSignerLabel(doc PolicyDocument) string {
	if doc.Schema == pqcSchemaV2 {
		if p == nil || p.pqcSigner == nil {
			return ""
		}
		return p.pqcSigner.Label()
	}
	return p.legacyPolicySignerLabel()
}

// signPolicyDocument produces the strict V2 document for one canonical payload.
// There is deliberately no code path that writes an Ed25519 policy document any
// more: after the migration the V1 path is verification-only.
func (p *PolicyStore) signPolicyDocument(envelope PolicyEnvelope, payload []byte) (PolicyDocument, error) {
	if p == nil || p.pqcSigner == nil {
		return PolicyDocument{}, fmt.Errorf("%w: policy ML-DSA-87 signer missing", ErrPQCSignerUnavailable)
	}
	signature, createdAt, err := p.pqcSigner.sign(payload)
	if err != nil {
		return PolicyDocument{}, err
	}
	return PolicyDocument{
		Envelope:  envelope,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
		Schema:    pqcSchemaV2,
		Algorithm: pqcAlgorithmMLDSA87,
		KeyID:     p.pqcSigner.KeyID(),
		CreatedAt: &createdAt,
	}, nil
}

// verifyPolicyDocument verifies one policy document and returns the label of the
// scheme that verified it.
//
// Fail-closed rules:
//   - unknown schema or algorithm is an error (no algorithm agility through the
//     artifact);
//   - a V2 document must carry the active key ID and a well-formed 4627-byte
//     ML-DSA-87 signature; a V2 document can never be accepted by the legacy
//     Ed25519 path because the schema selects the verifier;
//   - a V1 document is only accepted while the dual-verify window is open.
func (p *PolicyStore) verifyPolicyDocument(doc PolicyDocument, payload []byte) (string, error) {
	switch doc.Schema {
	case 0, 1:
		if !pqcLegacyVerifyEnabled() {
			return "", ErrPQCLegacyVerifyDisabled
		}
		if p == nil || len(p.publicKey) != ed25519.PublicKeySize {
			return "", errors.New("policy Ed25519 public key unavailable")
		}
		signature, err := base64.RawURLEncoding.DecodeString(doc.Signature)
		if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(p.publicKey, payload, signature) {
			return "", errors.New("policy Ed25519 signature verification failed")
		}
		return p.legacyPolicySignerLabel(), nil
	case pqcSchemaV2:
		if doc.Algorithm != pqcAlgorithmMLDSA87 {
			return "", fmt.Errorf("%w: unsupported policy algorithm %q", ErrPQCEnvelope, doc.Algorithm)
		}
		if p == nil || p.pqcSigner == nil {
			return "", fmt.Errorf("%w: policy ML-DSA-87 signer missing", ErrPQCSignerUnavailable)
		}
		if doc.KeyID == "" || doc.KeyID != p.pqcSigner.KeyID() {
			return "", fmt.Errorf("%w: policy signature key id %q is not the active key %q",
				ErrPQCEnvelope, doc.KeyID, p.pqcSigner.KeyID())
		}
		if doc.CreatedAt == nil || doc.CreatedAt.IsZero() {
			return "", fmt.Errorf("%w: policy signature is missing its creation timestamp", ErrPQCEnvelope)
		}
		signature, err := decodeRuntimePQCSignature(doc.Signature)
		if err != nil {
			return "", err
		}
		if err := p.pqcSigner.verify(payload, signature); err != nil {
			return "", err
		}
		return p.pqcSigner.Label(), nil
	default:
		return "", fmt.Errorf("%w: unsupported policy signature schema %d", ErrPQCEnvelope, doc.Schema)
	}
}
