// STATUS: V6.4.0 AP-5
package slhdsa

import (
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"io"
)

// Public API of the FIPS 205 SLH-DSA-SHAKE-256s implementation.
//
// Signing is deterministic by default: FIPS 205 Section 10.2 fixes OptRand to
// PK.seed for deterministic signing, so Sign(sk, msg) always produces the same
// signature. SignRandomized reads an n-byte OptRand from the caller's source for
// the hedged variant. Verify is strict: only a signature of exactly
// SignatureSize bytes can verify, and any malformed argument returns false.

// Errors returned by this package. Verify reports every invalid input as false
// instead of an error, so a caller cannot accidentally accept a partial match.
var (
	// ErrContextTooLong is returned when a signing context exceeds 255 bytes
	// (FIPS 205, Section 10.2).
	ErrContextTooLong = errors.New("slhdsa: context exceeds 255 bytes")
	// ErrKeyLength is returned by the key parsers for a wrong serialized length.
	ErrKeyLength = errors.New("slhdsa: invalid key length")
	// ErrRandomSource is returned when the configured random source fails.
	ErrRandomSource = errors.New("slhdsa: random source failed")
	// ErrInternal is returned when the SHAKE instance reports an impossible
	// failure. No signature is emitted from a broken hash state.
	ErrInternal = errors.New("slhdsa: internal hash state failure")
)

// maxContextLen is the FIPS 205 limit for the context string (one length byte).
const maxContextLen = 255

// PublicKey is a serialized SLH-DSA-SHAKE-256s public key: PK.seed || PK.root.
// The zero value is not a valid key and only produces failed verifications.
type PublicKey struct {
	seed [n]byte
	root [n]byte
}

// PrivateKey is a serialized SLH-DSA-SHAKE-256s private key:
// SK.seed || SK.prf || PK.seed || PK.root (FIPS 205, Section 9.1).
type PrivateKey struct {
	seed   [n]byte
	prf    [n]byte
	public PublicKey
}

// PublicKey returns the public half of the private key.
func (sk PrivateKey) PublicKey() PublicKey {
	return sk.public
}

// MarshalBinary returns the 64-byte PK.seed || PK.root encoding.
func (pk PublicKey) MarshalBinary() []byte {
	out := make([]byte, PublicKeySize)
	copy(out[:n], pk.seed[:])
	copy(out[n:], pk.root[:])
	return out
}

// MarshalBinary returns the 128-byte SK.seed || SK.prf || PK.seed || PK.root
// encoding.
func (sk PrivateKey) MarshalBinary() []byte {
	out := make([]byte, PrivateKeySize)
	copy(out[:n], sk.seed[:])
	copy(out[n:2*n], sk.prf[:])
	copy(out[2*n:3*n], sk.public.seed[:])
	copy(out[3*n:], sk.public.root[:])
	return out
}

// UnmarshalPublicKey parses a 64-byte public key. It is a strict parser: any
// other length is rejected.
func UnmarshalPublicKey(encoded []byte) (PublicKey, error) {
	if len(encoded) != PublicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key is %d bytes, want %d", ErrKeyLength, len(encoded), PublicKeySize)
	}
	var pk PublicKey
	copy(pk.seed[:], encoded[:n])
	copy(pk.root[:], encoded[n:])
	return pk, nil
}

// UnmarshalPrivateKey parses a 128-byte private key. It is a strict parser: any
// other length is rejected.
func UnmarshalPrivateKey(encoded []byte) (PrivateKey, error) {
	if len(encoded) != PrivateKeySize {
		return PrivateKey{}, fmt.Errorf("%w: private key is %d bytes, want %d", ErrKeyLength, len(encoded), PrivateKeySize)
	}
	var sk PrivateKey
	copy(sk.seed[:], encoded[:n])
	copy(sk.prf[:], encoded[n:2*n])
	copy(sk.public.seed[:], encoded[2*n:3*n])
	copy(sk.public.root[:], encoded[3*n:])
	return sk, nil
}

// GenerateKey creates a new key pair (FIPS 205, Algorithm 21). It reads
// SeedSize bytes (SK.seed || SK.prf || PK.seed) from random; a nil source falls
// back to crypto/rand.Reader, so a caller cannot accidentally key from a weak or
// missing source.
func GenerateKey(random io.Reader) (PrivateKey, PublicKey, error) {
	if random == nil {
		random = cryptorand.Reader
	}
	var material [SeedSize]byte
	if _, err := io.ReadFull(random, material[:]); err != nil {
		return PrivateKey{}, PublicKey{}, fmt.Errorf("%w: %v", ErrRandomSource, err)
	}

	var sk PrivateKey
	copy(sk.seed[:], material[:n])
	copy(sk.prf[:], material[n:2*n])
	copy(sk.public.seed[:], material[2*n:])

	// The public key is the root of the single XMSS tree at the top hypertree
	// layer (FIPS 205, Algorithm 18).
	x := newXOF()
	nodes := make([][n]byte, xmssTreeNodes)
	root := buildXMSSTree(x, &sk.public.seed, &sk.seed, d-1, 0, nodes)
	if x.broken {
		return PrivateKey{}, PublicKey{}, ErrInternal
	}
	sk.public.root = root
	return sk, sk.public, nil
}

// Sign returns the deterministic pure SLH-DSA signature of msg with an empty
// context. OptRand is fixed to PK.seed, so repeated calls return identical
// signatures (FIPS 205, Section 10.2).
func Sign(sk PrivateKey, msg []byte) ([]byte, error) {
	return SignContext(sk, msg, nil)
}

// SignContext is Sign with an explicit FIPS 205 context string (at most 255
// bytes) that is bound into the signature without being signed as message data.
func SignContext(sk PrivateKey, msg, context []byte) ([]byte, error) {
	messagePrime, err := formatMessage(msg, context, false)
	if err != nil {
		return nil, err
	}
	return signMessagePrime(&sk, messagePrime, &sk.public.seed)
}

// SignRandomized returns a hedged pure SLH-DSA signature of msg with an empty
// context: an n-byte OptRand is read from random. A failed read returns an error
// and no signature.
func SignRandomized(sk PrivateKey, msg []byte, random io.Reader) ([]byte, error) {
	return SignRandomizedContext(sk, msg, nil, random)
}

// SignRandomizedContext is SignRandomized with an explicit context string.
func SignRandomizedContext(sk PrivateKey, msg, context []byte, random io.Reader) ([]byte, error) {
	messagePrime, err := formatMessage(msg, context, false)
	if err != nil {
		return nil, err
	}
	if random == nil {
		random = cryptorand.Reader
	}
	var optRand [n]byte
	if _, err := io.ReadFull(random, optRand[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRandomSource, err)
	}
	return signMessagePrime(&sk, messagePrime, &optRand)
}

// Verify reports whether sig is a valid pure SLH-DSA signature of msg under pk
// with an empty context. It is strict by construction: a signature of the wrong
// length is rejected before any computation, and every malformed input returns
// false.
func Verify(pk PublicKey, msg, sig []byte) bool {
	return VerifyContext(pk, msg, nil, sig)
}

// VerifyContext is Verify with an explicit FIPS 205 context string. A context
// longer than 255 bytes is invalid and returns false.
func VerifyContext(pk PublicKey, msg, context, sig []byte) bool {
	messagePrime, err := formatMessage(msg, context, false)
	if err != nil {
		return false
	}
	return verifyMessagePrime(&pk, messagePrime, sig)
}

// signMessagePrime implements FIPS 205, Algorithms 22/23: it signs the already
// formatted M' and returns R || FORS signature || hypertree signature.
func signMessagePrime(sk *PrivateKey, messagePrime []byte, optRand *[n]byte) ([]byte, error) {
	x := newXOF()
	sig := make([]byte, SignatureSize)

	// R = PRF_msg(SK.prf, OptRand, M')
	var r [n]byte
	x.prfMsg(&r, &sk.prf, optRand, messagePrime)
	copy(sig[:n], r[:])

	// Digest = H_msg(R, PK.seed, PK.root, M'); it carries md, idx_tree, idx_leaf.
	digest := make([]byte, m)
	x.hMsg(digest, &r, &sk.public.seed, &sk.public.root, messagePrime)
	parsed := parseMessageDigest(digest)

	// FORS signs md (layer address stays zero for the FORS domain).
	forsAdrs := adrs{}
	forsAdrs.setTree(parsed.treeIdx)
	forsAdrs.setType(adrsForsTree)
	forsAdrs.setKeyPair(parsed.leafIdx)
	forsSig := sig[n : n+forsSigSize]
	nodes := make([][n]byte, treeScratchNodes)
	forsPK := forsSign(x, &sk.public.seed, &sk.seed, parsed.md, &forsAdrs, forsSig, nodes)

	// The hypertree signs the FORS public key.
	htSign(x, &sk.public.seed, &sk.seed, &forsPK, parsed.treeIdx, parsed.leafIdx, sig[n+forsSigSize:], nodes)
	if x.broken {
		return nil, ErrInternal
	}
	return sig, nil
}

// verifyMessagePrime implements FIPS 205, Algorithm 24.
func verifyMessagePrime(pk *PublicKey, messagePrime, sig []byte) bool {
	if len(sig) != SignatureSize {
		return false
	}
	x := newXOF()

	var r [n]byte
	copy(r[:], sig[:n])
	digest := make([]byte, m)
	x.hMsg(digest, &r, &pk.seed, &pk.root, messagePrime)
	parsed := parseMessageDigest(digest)

	forsAdrs := adrs{}
	forsAdrs.setTree(parsed.treeIdx)
	forsAdrs.setType(adrsForsTree)
	forsAdrs.setKeyPair(parsed.leafIdx)
	forsPK := forsPKFromSig(x, &pk.seed, parsed.md, sig[n:n+forsSigSize], &forsAdrs)
	valid := htVerify(x, &pk.seed, &pk.root, &forsPK, parsed.treeIdx, parsed.leafIdx, sig[n+forsSigSize:])
	if x.broken {
		return false
	}
	return valid
}

// formatMessage builds M' as specified in FIPS 205, Section 10.2:
// M' = OP || len(ctx) || ctx || M, where OP is 0x00 for pure signatures and
// 0x01 for pre-hashed signatures. Only pure signatures are exposed by this
// package's public API; prehash is kept as a parameter so the KAT harness can
// exercise the documented formatting helper if it is ever extended.
func formatMessage(message, context []byte, prehash bool) ([]byte, error) {
	if len(context) > maxContextLen {
		return nil, ErrContextTooLong
	}
	messagePrime := make([]byte, 2+len(context)+len(message))
	if prehash {
		messagePrime[0] = 1
	}
	messagePrime[1] = byte(len(context))
	copy(messagePrime[2:], context)
	copy(messagePrime[2+len(context):], message)
	return messagePrime, nil
}
