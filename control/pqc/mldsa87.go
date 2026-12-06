package pqc

import (
	"crypto/mldsa"
	"errors"
	"fmt"
	"sync"
)

// ML-DSA-87 (FIPS 204, security category 5) sizes. The values are asserted
// against crypto/mldsa.MLDSA87() in the tests; they are constants here because
// the hybrid envelope and key encodings need the exact fixed sizes without an
// allocation or an API dependency on the parameter set object.
const (
	// MLDSA87SeedSize is the size of the private-key seed (FIPS 204
	// KeyGen_internal input xi).
	MLDSA87SeedSize = 32
	// MLDSA87PublicKeySize is the size of an encoded ML-DSA-87 public key.
	MLDSA87PublicKeySize = 2592
	// MLDSA87SignatureSize is the size of an ML-DSA-87 signature.
	MLDSA87SignatureSize = 4627
)

var (
	// ErrInvalidSeed reports a private-key seed that is not exactly
	// MLDSA87SeedSize bytes.
	ErrInvalidSeed = errors.New("pqc: invalid ML-DSA-87 private key seed")
	// ErrInvalidPublicKey reports a public key that is not exactly
	// MLDSA87PublicKeySize bytes or that crypto/mldsa rejects.
	ErrInvalidPublicKey = errors.New("pqc: invalid ML-DSA-87 public key")
	// ErrInvalidSignature reports a signature with the wrong length.
	ErrInvalidSignature = errors.New("pqc: invalid ML-DSA-87 signature encoding")
	// ErrSignatureVerification reports a signature that does not verify for
	// the supplied public key, context and message.
	ErrSignatureVerification = errors.New("pqc: ML-DSA-87 signature verification failed")
	// ErrPrivateKeyZeroized reports use of a private key after Zeroize.
	ErrPrivateKeyZeroized = errors.New("pqc: ML-DSA-87 private key has been zeroized")
	// ErrMLDSAOperation wraps unexpected crypto/mldsa operational errors,
	// including the FIPS 140-3 module mode where ML-DSA is unavailable and
	// crypto/mldsa returns errors for key generation and verification.
	ErrMLDSAOperation = errors.New("pqc: ML-DSA-87 operation failed")
)

// PrivateKey is an ML-DSA-87 private key stored in its FIPS 204 seed form
// (32 bytes). The expanded signing key is derived from the seed inside Sign and
// only for the duration of the call, so Zeroize can actually erase the retained
// key material. This is a deliberate trade-off for root/offline signing, where
// signatures are infrequent: the extra key expansion per signature is
// negligible, and the long-lived in-memory secret surface stays 32 bytes.
//
// A PrivateKey must not be copied by value; use Encode/Decode to persist it.
// Sign and Verify are safe for concurrent use. Zeroize is serialized against
// concurrent Sign calls, but callers must not re-enable a key after Zeroize.
type PrivateKey struct {
	mu   sync.RWMutex
	seed []byte
}

// PublicKey is an immutable ML-DSA-87 public key in its FIPS 204 encoding
// (2592 bytes). A PublicKey must not be copied by value.
type PublicKey struct {
	raw []byte
}

// GenerateKey generates a fresh ML-DSA-87 key pair from the operating system
// CSPRNG. It returns the private key in seed form and the corresponding public
// key.
//
// crypto/mldsa returns an error when the FIPS 140-3 Go module mode is active
// (ML-DSA unavailable there); the error is propagated instead of falling back to
// a non-approved primitive.
func GenerateKey() (*PrivateKey, *PublicKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrMLDSAOperation, err)
	}
	seed := key.Bytes()
	if len(seed) != MLDSA87SeedSize {
		return nil, nil, fmt.Errorf("%w: crypto/mldsa returned a %d-byte seed", ErrInvalidSeed, len(seed))
	}
	privateKey := &PrivateKey{seed: append([]byte(nil), seed...)}
	publicKey, err := DecodePublicKey(key.PublicKey().Bytes())
	if err != nil {
		privateKey.Zeroize()
		return nil, nil, err
	}
	return privateKey, publicKey, nil
}

// NewPrivateKeyFromSeed reconstructs an ML-DSA-87 private key from a FIPS 204
// seed (exactly MLDSA87SeedSize bytes). The seed is copied.
func NewPrivateKeyFromSeed(seed []byte) (*PrivateKey, error) {
	if len(seed) != MLDSA87SeedSize {
		return nil, fmt.Errorf("%w: %d bytes, want %d", ErrInvalidSeed, len(seed), MLDSA87SeedSize)
	}
	return &PrivateKey{seed: append([]byte(nil), seed...)}, nil
}

// DecodePrivateKey decodes the frozen on-disk/ in-transit private-key encoding
// of this package. It is identical to NewPrivateKeyFromSeed: the only accepted
// encoding is the 32-byte FIPS 204 seed. An expanded key encoding is rejected.
func DecodePrivateKey(encoded []byte) (*PrivateKey, error) {
	return NewPrivateKeyFromSeed(encoded)
}

// Encode returns a copy of the FIPS 204 seed. The caller owns the returned
// bytes and should zero them after use. Encode fails after Zeroize.
func (sk *PrivateKey) Encode() ([]byte, error) {
	return sk.seedCopy()
}

// Zeroize overwrites the retained seed and marks the key as unusable.
//
// Zeroize is best effort: Go's garbage collector may have copied the seed
// bytes, and the expanded signing key exists transiently in Sign. It still
// removes the long-lived in-memory copy, which is the property this package can
// guarantee. Callers must discard all other copies (for example the bytes
// returned by Encode) themselves.
func (sk *PrivateKey) Zeroize() {
	if sk == nil {
		return
	}
	sk.mu.Lock()
	defer sk.mu.Unlock()
	zeroBytes(sk.seed)
	sk.seed = nil
}

// PublicKey derives the ML-DSA-87 public key from the private key seed. It
// fails after Zeroize.
func (sk *PrivateKey) PublicKey() (*PublicKey, error) {
	seed, err := sk.seedCopy()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(seed)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMLDSAOperation, err)
	}
	return DecodePublicKey(key.PublicKey().Bytes())
}

// Encode returns a copy of the ML-DSA-87 public-key encoding.
func (pk *PublicKey) Encode() []byte {
	if pk == nil || pk.raw == nil {
		return nil
	}
	encoded := make([]byte, len(pk.raw))
	copy(encoded, pk.raw)
	return encoded
}

// DecodePublicKey decodes an ML-DSA-87 public key. Only the exact FIPS 204
// encoding (MLDSA87PublicKeySize bytes) is accepted; crypto/mldsa performs the
// structural key check.
func DecodePublicKey(encoded []byte) (*PublicKey, error) {
	if len(encoded) != MLDSA87PublicKeySize {
		return nil, fmt.Errorf("%w: %d bytes, want %d", ErrInvalidPublicKey, len(encoded), MLDSA87PublicKeySize)
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), encoded); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	raw := make([]byte, len(encoded))
	copy(raw, encoded)
	return &PublicKey{raw: raw}, nil
}

// Sign creates an ML-DSA-87 signature over message with the FIPS 204 context
// (domain) set to domain. The domain must be a valid V2 context string; using a
// different domain in Verify makes the signature fail, which is the intended
// cross-protocol separation.
//
// Sign uses the standard (hedged) FIPS 204 signing procedure of crypto/mldsa.
// Use SignDeterministic when reproducible signatures are required (for example
// for offline release manifests that are re-generated and compared).
func Sign(sk *PrivateKey, domain string, message []byte) ([]byte, error) {
	return sign(sk, domain, message, false)
}

// SignDeterministic is Sign with FIPS 204 deterministic signing (the
// randomness input is fixed to zero). Deterministic signatures are reproducible
// and therefore useful for offline release artifacts; they are not used for
// runtime attestations in GeDefense.
func SignDeterministic(sk *PrivateKey, domain string, message []byte) ([]byte, error) {
	return sign(sk, domain, message, true)
}

func sign(sk *PrivateKey, domain string, message []byte, deterministic bool) ([]byte, error) {
	if err := ValidateDomain(domain); err != nil {
		return nil, err
	}
	if sk == nil {
		return nil, ErrPrivateKeyZeroized
	}
	seed, err := sk.seedCopy()
	if err != nil {
		return nil, err
	}
	defer zeroBytes(seed)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMLDSAOperation, err)
	}
	options := &mldsa.Options{Context: domain}
	var signature []byte
	if deterministic {
		signature, err = key.SignDeterministic(message, options)
	} else {
		signature, err = key.Sign(nil, message, options)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMLDSAOperation, err)
	}
	if len(signature) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("%w: crypto/mldsa returned %d bytes", ErrInvalidSignature, len(signature))
	}
	return signature, nil
}

// Verify checks an ML-DSA-87 signature over message under the FIPS 204 context
// domain. A nil public key, a signature with the wrong fixed length, an invalid
// domain and a mismatching context all return an error; there is no silent
// success path.
func Verify(pk *PublicKey, domain string, message, signature []byte) error {
	if err := ValidateDomain(domain); err != nil {
		return err
	}
	if pk == nil || pk.raw == nil {
		return ErrInvalidPublicKey
	}
	if len(signature) != MLDSA87SignatureSize {
		return fmt.Errorf("%w: %d bytes, want %d", ErrInvalidSignature, len(signature), MLDSA87SignatureSize)
	}
	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pk.raw)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPublicKey, err)
	}
	if err := mldsa.Verify(publicKey, message, signature, &mldsa.Options{Context: domain}); err != nil {
		return fmt.Errorf("%w: %v", ErrSignatureVerification, err)
	}
	return nil
}

// seedCopy returns a protected copy of the retained seed.
func (sk *PrivateKey) seedCopy() ([]byte, error) {
	sk.mu.RLock()
	defer sk.mu.RUnlock()
	if sk.seed == nil {
		return nil, ErrPrivateKeyZeroized
	}
	seed := make([]byte, len(sk.seed))
	copy(seed, sk.seed)
	return seed, nil
}
