// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2a): shared runtime PQC signature facade.
//
// This file owns the ML-DSA-87 (FIPS 204, security category 5) key material for
// runtime trust paths (policy snapshots, forensics exports and, in later B2
// steps, evidence, permits, witness and boot baselines). It sits between the
// production stores and the reviewed foundation in control/pqc:
//
//   - the private key is only ever persisted as the 32-byte FIPS 204 seed inside
//     the existing StorageCipher envelope (same protection class as the legacy
//     Ed25519 policy key); a plaintext seed file exists only in the explicitly
//     configured no-storage mode that already stores the Ed25519 key in the
//     clear. No other file carries the secret.
//   - the public key is a separate 2592-byte anchor file (0644, regular file,
//     no symlink) that is verified against the private key on every start, so a
//     swapped or stale public key fails closed.
//   - signing is domain-separated through the FIPS 204 context (the V2 domain
//     constants from control/pqc); verification pins the exact domain and the
//     key ID. There is no fallback to another algorithm inside the facade.
//
// The legacy Ed25519 verification remains available for artifacts written before
// the migration. It is controlled by GEDEFENSE_PQC_LEGACY_VERIFY (default
// enabled; "0", "false", "off" or "no" disables it after the migration window).

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// pqcAlgorithmMLDSA87 is the wire token of the only runtime signature
	// algorithm this version writes. A verifier must reject everything else.
	pqcAlgorithmMLDSA87 = "ml-dsa-87"

	// pqcSchemaV2 is the signature schema version of ML-DSA-87 signed artifacts.
	// Legacy Ed25519 artifacts carry schema 0/1 (or no schema field at all).
	pqcSchemaV2 = 2

	// pqcLegacyVerifyEnv disables the legacy Ed25519 verification path at the
	// end of the dual-verify window. Default: enabled.
	pqcLegacyVerifyEnv = "GEDEFENSE_PQC_LEGACY_VERIFY"

	// pqcKeyIDBytes is the truncated public-key digest used as a stable, opaque
	// key identifier in envelopes and logs.
	pqcKeyIDBytes = 8
)

var (
	// ErrPQCLegacyVerifyDisabled reports a legacy artifact that was refused
	// because the dual-verify window has been closed by configuration.
	ErrPQCLegacyVerifyDisabled = errors.New("legacy Ed25519 verification disabled by " + pqcLegacyVerifyEnv)
	// ErrPQCSignerUnavailable reports a runtime signer that could not be loaded.
	ErrPQCSignerUnavailable = errors.New("PQC runtime signer unavailable")
	// ErrPQCEnvelope reports a malformed V2 signature envelope.
	ErrPQCEnvelope = errors.New("PQC signature envelope is invalid")
)

// pqcLegacyVerifyEnabled reports whether legacy Ed25519 artifacts are still
// accepted. The default is enabled so an upgrade keeps every old artifact
// verifiable; setting GEDEFENSE_PQC_LEGACY_VERIFY=0 closes the window. A value
// that is not a recognized switch keeps the safe default (enabled) but is not
// silently treated as "disabled".
func pqcLegacyVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(pqcLegacyVerifyEnv))) {
	case "0", "false", "off", "no", "disabled":
		return false
	default:
		return true
	}
}

// runtimePQCSigner is one ML-DSA-87 key pair for one runtime artifact class.
// It is not safe to copy; the retained seed lives in pqc.PrivateKey.
type runtimePQCSigner struct {
	privatePath string
	publicPath  string
	purpose     string
	domain      string
	private     *pqc.PrivateKey
	public      *pqc.PublicKey
	keyID       string
}

// newRuntimePQCSigner loads, or on first start creates, the runtime ML-DSA-87
// key pair. storage may be nil only in the explicitly configured no-storage
// mode, in which the legacy policy key is stored in the clear as well; the seed
// then gets the same 0600 file treatment.
func newRuntimePQCSigner(storage *StorageCipher, privatePath, publicPath, purpose, domain string) (*runtimePQCSigner, error) {
	if !filepath.IsAbs(privatePath) || !filepath.IsAbs(publicPath) {
		return nil, fmt.Errorf("%w: key paths must be absolute", ErrPQCSignerUnavailable)
	}
	if err := pqc.ValidateDomain(domain); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	if purpose == "" || len(purpose) > 96 {
		return nil, fmt.Errorf("%w: invalid storage purpose", ErrPQCSignerUnavailable)
	}
	for _, path := range []string{privatePath, publicPath} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
		}
		if err := rejectSymlink(path); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
		}
	}

	signer := &runtimePQCSigner{
		privatePath: privatePath, publicPath: publicPath, purpose: purpose, domain: domain,
	}
	seed, err := readBoundedPrivateFile(privatePath, 4<<10)
	switch {
	case err == nil:
		if storage != nil {
			// Strict read: an ML-DSA-87 seed file is written by this writer only.
			// A plaintext or foreign envelope is refused instead of migrated.
			plaintext, wasLegacy, decryptErr := storage.Decrypt(privatePath, purpose, seed, nil)
			if decryptErr != nil {
				return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, decryptErr)
			}
			if wasLegacy {
				return nil, fmt.Errorf("%w: PQC signing key is not authenticated", ErrPQCSignerUnavailable)
			}
			seed = plaintext
		}
		if len(seed) != pqc.MLDSA87SeedSize {
			return nil, fmt.Errorf("%w: seed is %d bytes, want %d", ErrPQCSignerUnavailable, len(seed), pqc.MLDSA87SeedSize)
		}
		privateKey, decodeErr := pqc.DecodePrivateKey(seed)
		clear(seed)
		if decodeErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, decodeErr)
		}
		signer.private = privateKey
	case errors.Is(err, os.ErrNotExist):
		privateKey, publicKey, generateErr := pqc.GenerateKey()
		if generateErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, generateErr)
		}
		signer.private, signer.public = privateKey, publicKey
		if persistErr := signer.persistNewSeedLocked(storage); persistErr != nil {
			signer.private.Zeroize()
			return nil, persistErr
		}
	default:
		return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}

	publicKey, err := signer.private.PublicKey()
	if err != nil {
		signer.private.Zeroize()
		return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	signer.public = publicKey
	publicBytes := publicKey.Encode()
	if err := verifyOrWritePQCPublicKey(publicPath, publicBytes); err != nil {
		signer.private.Zeroize()
		return nil, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	signer.keyID = pqcKeyID(publicBytes)
	return signer, nil
}

// persistNewSeedLocked writes a freshly generated seed inside the storage
// envelope and installs the matching public key file atomically.
func (s *runtimePQCSigner) persistNewSeedLocked(storage *StorageCipher) error {
	seed, err := s.private.Encode()
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	encoded := append([]byte(nil), seed...)
	if storage != nil {
		encoded, err = storage.Encrypt(s.privatePath, s.purpose, 0, seed)
		if err != nil {
			clear(seed)
			return fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
		}
		encoded = append(encoded, '\n')
	}
	clear(seed)
	if err := atomicWriteFile(s.privatePath, encoded, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	return nil
}

// verifyOrWritePQCPublicKey pins the public key file to the private key.
func verifyOrWritePQCPublicKey(path string, expected []byte) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return atomicWriteFile(path, expected, 0o644)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() != int64(len(expected)) {
		return errors.New("PQC public key must be a regular non-symlink file of the exact key size")
	}
	actual, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, expected) {
		return errors.New("PQC public key does not match the encrypted private key")
	}
	return nil
}

// pqcKeyID derives the opaque key identifier carried in V2 envelopes.
func pqcKeyID(publicKey []byte) string {
	digest := sha256.Sum256(publicKey)
	return hex.EncodeToString(digest[:pqcKeyIDBytes])
}

// KeyID returns the truncated public-key digest of this signer.
func (s *runtimePQCSigner) KeyID() string {
	if s == nil {
		return ""
	}
	return s.keyID
}

// Domain returns the pinned FIPS 204 context of this signer.
func (s *runtimePQCSigner) Domain() string {
	if s == nil {
		return ""
	}
	return s.domain
}

// Label returns the stable operator-facing signer label used in status
// projections ("ml-dsa-87:<key id>").
func (s *runtimePQCSigner) Label() string {
	if s == nil {
		return ""
	}
	return pqcAlgorithmMLDSA87 + ":" + s.keyID
}

// PublicKeyBytes returns a copy of the encoded ML-DSA-87 public key.
func (s *runtimePQCSigner) PublicKeyBytes() []byte {
	if s == nil || s.public == nil {
		return nil
	}
	return s.public.Encode()
}

// sign creates an ML-DSA-87 signature over payload with this signer's domain.
func (s *runtimePQCSigner) sign(payload []byte) (signature []byte, createdAt time.Time, err error) {
	if s == nil || s.private == nil {
		return nil, time.Time{}, ErrPQCSignerUnavailable
	}
	signature, err = pqc.Sign(s.private, s.domain, payload)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("%w: %v", ErrPQCSignerUnavailable, err)
	}
	return signature, time.Now().UTC(), nil
}

// verify checks an ML-DSA-87 signature over payload with this signer's pinned
// domain and public key.
func (s *runtimePQCSigner) verify(payload, signature []byte) error {
	if s == nil || s.public == nil {
		return ErrPQCSignerUnavailable
	}
	if err := pqc.Verify(s.public, s.domain, payload, signature); err != nil {
		return fmt.Errorf("%w: %v", ErrPQCEnvelope, err)
	}
	return nil
}

// Zeroize erases the retained seed. The signer is unusable afterwards.
func (s *runtimePQCSigner) Zeroize() {
	if s == nil || s.private == nil {
		return
	}
	s.private.Zeroize()
}

// decodeRuntimePQCSignature decodes the base64url signature of a V2 envelope and
// rejects every length that is not the exact ML-DSA-87 signature size.
func decodeRuntimePQCSignature(encoded string) ([]byte, error) {
	signature, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: signature is not base64url: %v", ErrPQCEnvelope, err)
	}
	if len(signature) != pqc.MLDSA87SignatureSize {
		return nil, fmt.Errorf("%w: signature is %d bytes, want %d", ErrPQCEnvelope, len(signature), pqc.MLDSA87SignatureSize)
	}
	return signature, nil
}
