package pqc

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Hybrid dual-signature envelopes bind root/offline artifacts (release and
// installer manifests, TUF root/feed metadata, GeoIP sidecars) to BOTH an
// ML-DSA-87 signature (FIPS 204, security category 5) and an
// SLH-DSA-SHAKE-256s signature (FIPS 205, security category 5). The two
// primitives are based on different hardness assumptions (module lattices vs.
// hash functions), so a break of one family does not invalidate the other.
//
// Envelope wire format, version 1 (all integers big-endian, no padding):
//
//	offset  size  field
//	     0     8  magic "VGTPQCHB"
//	     8     2  envelope version (1)
//	    10     2  algorithm id (1 = ML-DSA-87 + SLH-DSA-SHAKE-256s)
//	    12     1  flags (bit 0: both key IDs present; all other bits must be 0)
//	    13     1  reserved (must be 0)
//	    14     2  domain length (1..255, reviewed V2 domain context)
//	    16     2  ML-DSA-87 key ID length (0, or 1..64 with flags bit 0)
//	    18     2  SLH-DSA key ID length (0, or 1..64 with flags bit 0)
//	    20     2  ML-DSA-87 signature length (must be 4627)
//	    22     2  SLH-DSA signature length (must be 29792)
//	    24    16  domain bytes (the ML-DSA-87 FIPS 204 context)
//	           N  ML-DSA-87 key ID (optional)
//	           N  SLH-DSA key ID (optional)
//	           N  ML-DSA-87 signature
//	           N  SLH-DSA-SHAKE-256s signature
//
// The parser is strict: unknown version/algorithm/flags, reserved bytes,
// wrong or truncated field lengths, unknown domains, trailing bytes and
// oversized inputs are rejected. Signatures have fixed lengths for the pinned
// parameter sets, so "overlong" or "short" signatures are rejected before any
// cryptographic verification. There is no fallback algorithm and no
// "one-of-two" success: verification requires both signatures over the same
// artifact bytes.
//
// Signature-side contract (documented for B2 integration): the ML-DSA-87
// signature is created over the artifact message with FIPS 204 context set to
// the envelope domain; the SLH-DSA signature is created over
// CanonicalHybridMessage(domain, message) (domain bytes followed by the artifact
// message). If the real SLH-DSA implementation supports the FIPS 205 context
// parameter, a later envelope version can move the domain into that parameter;
// version 1 keeps it as a signed prefix so the verifier interface stays minimal.
const (
	// HybridEnvelopeVersion is the only envelope version this package writes
	// and accepts.
	HybridEnvelopeVersion uint16 = 1

	// HybridAlgorithmMLDSA87SLHDSASHAKE256s is the algorithm identifier for
	// the ML-DSA-87 + SLH-DSA-SHAKE-256s dual signature.
	HybridAlgorithmMLDSA87SLHDSASHAKE256s uint16 = 1

	// MaxSLHDSASHAKE256sSignatureSize is the fixed FIPS 205 signature size of
	// SLH-DSA-SHAKE-256s in bytes (n=32, signature = 29,792 bytes).
	MaxSLHDSASHAKE256sSignatureSize = 29792

	// SLHDSASHAKE256sPublicKeySize is the fixed FIPS 205 public-key size of
	// SLH-DSA-SHAKE-256s in bytes (2n = 64). The injected verifier may report
	// a different size; verification then enforces the verifier's value.
	SLHDSASHAKE256sPublicKeySize = 64

	// MaxHybridKeyIDLen bounds an opaque key identifier (for example a
	// SHA-256 fingerprint) inside the envelope.
	MaxHybridKeyIDLen = 64
)

// Hybrid envelope header layout. Kept as named constants so the parser, the
// marshaler and the negative tests cannot drift apart.
const (
	hybridMagicSize         = 8
	hybridVersionOffset     = hybridMagicSize
	hybridAlgorithmOffset   = hybridVersionOffset + 2
	hybridFlagsOffset       = hybridAlgorithmOffset + 2
	hybridReservedOffset    = hybridFlagsOffset + 1
	hybridDomainLenOffset   = hybridReservedOffset + 1
	hybridMLKeyIDLenOffset  = hybridDomainLenOffset + 2
	hybridSLHKeyIDLenOffset = hybridMLKeyIDLenOffset + 2
	hybridMLSigLenOffset    = hybridSLHKeyIDLenOffset + 2
	hybridSLHSigLenOffset   = hybridMLSigLenOffset + 2
	hybridHeaderSize        = hybridSLHSigLenOffset + 2
)

// hybridEnvelopeMagic identifies the binary hybrid envelope format.
var hybridEnvelopeMagic = [hybridMagicSize]byte{'V', 'G', 'T', 'P', 'Q', 'C', 'H', 'B'}

// hybridFlagHasKeyIDs marks an envelope that carries both optional key IDs.
const hybridFlagHasKeyIDs uint8 = 1 << 0

// MaxHybridEnvelopeSize is the upper bound for an encoded envelope with the
// longest accepted domain and key IDs.
const MaxHybridEnvelopeSize = hybridHeaderSize + DomainMaxLen + 2*MaxHybridKeyIDLen + MLDSA87SignatureSize + MaxSLHDSASHAKE256sSignatureSize

var (
	// ErrHybridParse is the base error for a malformed envelope (magic,
	// structural length mismatch, trailing data).
	ErrHybridParse = errors.New("pqc: invalid hybrid signature envelope")
	// ErrHybridVersion reports an unsupported envelope version.
	ErrHybridVersion = errors.New("pqc: unsupported hybrid envelope version")
	// ErrHybridAlgorithm reports an unsupported algorithm identifier.
	ErrHybridAlgorithm = errors.New("pqc: unsupported hybrid algorithm")
	// ErrHybridFlags reports unknown flag bits or a non-zero reserved byte.
	ErrHybridFlags = errors.New("pqc: invalid hybrid envelope flags")
	// ErrHybridDomain reports a missing, invalid or unreviewed domain context.
	ErrHybridDomain = errors.New("pqc: invalid hybrid envelope domain")
	// ErrHybridKeyID reports inconsistent or oversized key identifiers.
	ErrHybridKeyID = errors.New("pqc: invalid hybrid envelope key id")
	// ErrHybridSignatureEncoding reports a signature with a wrong fixed
	// length.
	ErrHybridSignatureEncoding = errors.New("pqc: invalid hybrid signature encoding")
	// ErrHybridTooLarge reports an input above MaxHybridEnvelopeSize.
	ErrHybridTooLarge = errors.New("pqc: hybrid envelope exceeds the size limit")
	// ErrHybridPublicKey reports a missing or mismatched verifier public key.
	ErrHybridPublicKey = errors.New("pqc: invalid hybrid verifier public key")
	// ErrHybridVerifier reports a missing or unusable SLH-DSA verifier.
	ErrHybridVerifier = errors.New("pqc: invalid SLH-DSA verifier")
	// ErrHybridMLDSAVerification reports an invalid ML-DSA-87 part.
	ErrHybridMLDSAVerification = errors.New("pqc: hybrid envelope ML-DSA-87 signature invalid")
	// ErrHybridSLHDSAVerification reports an invalid SLH-DSA part.
	ErrHybridSLHDSAVerification = errors.New("pqc: hybrid envelope SLH-DSA signature invalid")
)

// SLHDSAVerifier verifies SLH-DSA signatures with an injected implementation.
// The post-quantum package control/pqc/slhdsa is developed separately (FIPS
// 205); this interface is the only coupling point. Verify must return true only
// if signature is a valid SLH-DSA signature of message under publicKey, and it
// must be constant-time with respect to signature validity (standard verifier
// requirement). PublicKeySize reports the expected public-key length in bytes.
type SLHDSAVerifier interface {
	Verify(publicKey, message, signature []byte) bool
	PublicKeySize() int
}

// HybridEnvelope is a parsed, immutable dual-signature envelope. Fields are
// unexported so an envelope can only exist in the validated form produced by
// NewHybridEnvelope or ParseHybridEnvelope.
type HybridEnvelope struct {
	domain       string
	mlKeyID      []byte
	slhKeyID     []byte
	mlSignature  []byte
	slhSignature []byte
}

// NewHybridEnvelope validates the two fixed-length signatures and the optional
// key identifiers and creates an envelope for domain.
//
// Signing-side helper: use Sign for the ML-DSA-87 part over the artifact
// message with FIPS 204 context domain, and sign CanonicalHybridMessage(domain,
// message) for the SLH-DSA part.
func NewHybridEnvelope(domain string, mlSignature, slhSignature, mlKeyID, slhKeyID []byte) (*HybridEnvelope, error) {
	if err := validateHybridDomain(domain); err != nil {
		return nil, err
	}
	if len(mlSignature) != MLDSA87SignatureSize {
		return nil, fmt.Errorf("%w: ML-DSA-87 signature is %d bytes, want %d", ErrHybridSignatureEncoding, len(mlSignature), MLDSA87SignatureSize)
	}
	if len(slhSignature) != MaxSLHDSASHAKE256sSignatureSize {
		return nil, fmt.Errorf("%w: SLH-DSA signature is %d bytes, want %d", ErrHybridSignatureEncoding, len(slhSignature), MaxSLHDSASHAKE256sSignatureSize)
	}
	envelope := &HybridEnvelope{
		domain:       domain,
		mlSignature:  append([]byte(nil), mlSignature...),
		slhSignature: append([]byte(nil), slhSignature...),
	}
	if err := envelope.setKeyIDs(mlKeyID, slhKeyID); err != nil {
		return nil, err
	}
	return envelope, nil
}

func (envelope *HybridEnvelope) setKeyIDs(mlKeyID, slhKeyID []byte) error {
	if (len(mlKeyID) == 0) != (len(slhKeyID) == 0) {
		return fmt.Errorf("%w: both or neither key id must be present", ErrHybridKeyID)
	}
	if len(mlKeyID) > MaxHybridKeyIDLen {
		return fmt.Errorf("%w: ML-DSA-87 key id is %d bytes, max %d", ErrHybridKeyID, len(mlKeyID), MaxHybridKeyIDLen)
	}
	if len(slhKeyID) > MaxHybridKeyIDLen {
		return fmt.Errorf("%w: SLH-DSA key id is %d bytes, max %d", ErrHybridKeyID, len(slhKeyID), MaxHybridKeyIDLen)
	}
	if len(mlKeyID) > 0 {
		envelope.mlKeyID = append([]byte(nil), mlKeyID...)
		envelope.slhKeyID = append([]byte(nil), slhKeyID...)
	}
	return nil
}

// Version returns the envelope version (always HybridEnvelopeVersion for
// envelopes produced by this package).
func (envelope *HybridEnvelope) Version() uint16 { return HybridEnvelopeVersion }

// Algorithm returns the algorithm identifier
// (HybridAlgorithmMLDSA87SLHDSASHAKE256s).
func (envelope *HybridEnvelope) Algorithm() uint16 {
	return HybridAlgorithmMLDSA87SLHDSASHAKE256s
}

// Domain returns the reviewed V2 domain context bound into the envelope.
func (envelope *HybridEnvelope) Domain() string { return envelope.domain }

// MLDSA87Signature returns a copy of the ML-DSA-87 signature.
func (envelope *HybridEnvelope) MLDSA87Signature() []byte {
	return cloneBytes(envelope.mlSignature)
}

// SLHDSASignature returns a copy of the SLH-DSA signature.
func (envelope *HybridEnvelope) SLHDSASignature() []byte {
	return cloneBytes(envelope.slhSignature)
}

// KeyIDs returns copies of the optional key identifiers. Both are nil when the
// envelope carries no key IDs.
func (envelope *HybridEnvelope) KeyIDs() (mlKeyID, slhKeyID []byte) {
	return cloneBytes(envelope.mlKeyID), cloneBytes(envelope.slhKeyID)
}

// MarshalBinary returns the canonical version-1 wire encoding of the envelope.
func (envelope *HybridEnvelope) MarshalBinary() ([]byte, error) {
	if envelope == nil {
		return nil, fmt.Errorf("%w: nil envelope", ErrHybridParse)
	}
	if err := validateHybridDomain(envelope.domain); err != nil {
		return nil, err
	}
	if len(envelope.mlSignature) != MLDSA87SignatureSize || len(envelope.slhSignature) != MaxSLHDSASHAKE256sSignatureSize {
		return nil, fmt.Errorf("%w: fixed-length signature fields are inconsistent", ErrHybridSignatureEncoding)
	}
	flags := uint8(0)
	if len(envelope.mlKeyID) > 0 || len(envelope.slhKeyID) > 0 {
		if (len(envelope.mlKeyID) == 0) != (len(envelope.slhKeyID) == 0) || len(envelope.mlKeyID) > MaxHybridKeyIDLen || len(envelope.slhKeyID) > MaxHybridKeyIDLen {
			return nil, fmt.Errorf("%w: inconsistent key id fields", ErrHybridKeyID)
		}
		flags |= hybridFlagHasKeyIDs
	}

	encoded := make([]byte, hybridHeaderSize, hybridHeaderSize+len(envelope.domain)+len(envelope.mlKeyID)+len(envelope.slhKeyID)+len(envelope.mlSignature)+len(envelope.slhSignature))
	copy(encoded[0:hybridMagicSize], hybridEnvelopeMagic[:])
	binary.BigEndian.PutUint16(encoded[hybridVersionOffset:], HybridEnvelopeVersion)
	binary.BigEndian.PutUint16(encoded[hybridAlgorithmOffset:], HybridAlgorithmMLDSA87SLHDSASHAKE256s)
	encoded[hybridFlagsOffset] = flags
	encoded[hybridReservedOffset] = 0
	binary.BigEndian.PutUint16(encoded[hybridDomainLenOffset:], uint16(len(envelope.domain)))
	binary.BigEndian.PutUint16(encoded[hybridMLKeyIDLenOffset:], uint16(len(envelope.mlKeyID)))
	binary.BigEndian.PutUint16(encoded[hybridSLHKeyIDLenOffset:], uint16(len(envelope.slhKeyID)))
	binary.BigEndian.PutUint16(encoded[hybridMLSigLenOffset:], uint16(len(envelope.mlSignature)))
	binary.BigEndian.PutUint16(encoded[hybridSLHSigLenOffset:], uint16(len(envelope.slhSignature)))
	encoded = append(encoded, envelope.domain...)
	encoded = append(encoded, envelope.mlKeyID...)
	encoded = append(encoded, envelope.slhKeyID...)
	encoded = append(encoded, envelope.mlSignature...)
	encoded = append(encoded, envelope.slhSignature...)
	return encoded, nil
}

// ParseHybridEnvelope strictly decodes the canonical version-1 wire format.
// Every structural violation is rejected before any signature verification.
func ParseHybridEnvelope(encoded []byte) (*HybridEnvelope, error) {
	if len(encoded) > MaxHybridEnvelopeSize {
		return nil, fmt.Errorf("%w: %d bytes, max %d", ErrHybridTooLarge, len(encoded), MaxHybridEnvelopeSize)
	}
	if len(encoded) < hybridHeaderSize {
		return nil, fmt.Errorf("%w: %d bytes is shorter than the %d-byte header", ErrHybridParse, len(encoded), hybridHeaderSize)
	}
	if string(encoded[0:hybridMagicSize]) != string(hybridEnvelopeMagic[:]) {
		return nil, fmt.Errorf("%w: bad magic", ErrHybridParse)
	}
	version := binary.BigEndian.Uint16(encoded[hybridVersionOffset:])
	if version != HybridEnvelopeVersion {
		return nil, fmt.Errorf("%w: version %d", ErrHybridVersion, version)
	}
	algorithm := binary.BigEndian.Uint16(encoded[hybridAlgorithmOffset:])
	if algorithm != HybridAlgorithmMLDSA87SLHDSASHAKE256s {
		return nil, fmt.Errorf("%w: algorithm %d", ErrHybridAlgorithm, algorithm)
	}
	flags := encoded[hybridFlagsOffset]
	if flags&^hybridFlagHasKeyIDs != 0 {
		return nil, fmt.Errorf("%w: unknown flag bits 0x%02x", ErrHybridFlags, flags&^hybridFlagHasKeyIDs)
	}
	if encoded[hybridReservedOffset] != 0 {
		return nil, fmt.Errorf("%w: reserved byte is 0x%02x", ErrHybridFlags, encoded[hybridReservedOffset])
	}

	domainLen := int(binary.BigEndian.Uint16(encoded[hybridDomainLenOffset:]))
	mlKeyIDLen := int(binary.BigEndian.Uint16(encoded[hybridMLKeyIDLenOffset:]))
	slhKeyIDLen := int(binary.BigEndian.Uint16(encoded[hybridSLHKeyIDLenOffset:]))
	mlSigLen := int(binary.BigEndian.Uint16(encoded[hybridMLSigLenOffset:]))
	slhSigLen := int(binary.BigEndian.Uint16(encoded[hybridSLHSigLenOffset:]))
	expectedBody := domainLen + mlKeyIDLen + slhKeyIDLen + mlSigLen + slhSigLen
	actualBody := len(encoded) - hybridHeaderSize
	switch {
	case expectedBody > actualBody:
		return nil, fmt.Errorf("%w: header declares %d body bytes, only %d present", ErrHybridParse, expectedBody, actualBody)
	case expectedBody < actualBody:
		return nil, fmt.Errorf("%w: %d trailing bytes after the declared fields", ErrHybridParse, actualBody-expectedBody)
	}

	if domainLen == 0 || domainLen > DomainMaxLen {
		return nil, fmt.Errorf("%w: domain length %d", ErrHybridDomain, domainLen)
	}
	if mlSigLen != MLDSA87SignatureSize {
		return nil, fmt.Errorf("%w: ML-DSA-87 signature is %d bytes, want %d", ErrHybridSignatureEncoding, mlSigLen, MLDSA87SignatureSize)
	}
	if slhSigLen != MaxSLHDSASHAKE256sSignatureSize {
		return nil, fmt.Errorf("%w: SLH-DSA signature is %d bytes, want %d", ErrHybridSignatureEncoding, slhSigLen, MaxSLHDSASHAKE256sSignatureSize)
	}
	keyIDsPresent := flags&hybridFlagHasKeyIDs != 0
	if keyIDsPresent {
		if mlKeyIDLen == 0 || slhKeyIDLen == 0 || mlKeyIDLen > MaxHybridKeyIDLen || slhKeyIDLen > MaxHybridKeyIDLen {
			return nil, fmt.Errorf("%w: key id lengths ml=%d slh=%d", ErrHybridKeyID, mlKeyIDLen, slhKeyIDLen)
		}
	} else if mlKeyIDLen != 0 || slhKeyIDLen != 0 {
		return nil, fmt.Errorf("%w: key id lengths without the key id flag", ErrHybridKeyID)
	}

	offset := hybridHeaderSize
	domain := string(encoded[offset : offset+domainLen])
	offset += domainLen
	var mlKeyID, slhKeyID []byte
	if mlKeyIDLen > 0 {
		mlKeyID = cloneBytes(encoded[offset : offset+mlKeyIDLen])
	}
	offset += mlKeyIDLen
	if slhKeyIDLen > 0 {
		slhKeyID = cloneBytes(encoded[offset : offset+slhKeyIDLen])
	}
	offset += slhKeyIDLen
	mlSignature := cloneBytes(encoded[offset : offset+MLDSA87SignatureSize])
	offset += MLDSA87SignatureSize
	slhSignature := cloneBytes(encoded[offset : offset+MaxSLHDSASHAKE256sSignatureSize])

	if err := validateHybridDomain(domain); err != nil {
		return nil, err
	}
	return &HybridEnvelope{
		domain:       domain,
		mlKeyID:      mlKeyID,
		slhKeyID:     slhKeyID,
		mlSignature:  mlSignature,
		slhSignature: slhSignature,
	}, nil
}

// CanonicalHybridMessage returns the exact byte string the SLH-DSA side must
// sign for domain and message: the domain bytes followed by the artifact
// message. The returned slice is a fresh allocation.
func CanonicalHybridMessage(domain string, message []byte) ([]byte, error) {
	if err := validateHybridDomain(domain); err != nil {
		return nil, err
	}
	canonical := make([]byte, 0, len(domain)+len(message))
	canonical = append(canonical, domain...)
	canonical = append(canonical, message...)
	return canonical, nil
}

// VerifyHybridEnvelope verifies both signatures of envelope over message.
//
// expectedDomain is the caller's pinned trust purpose; the envelope domain must
// match it exactly, so an envelope from another purpose cannot be replayed.
// mlPublicKey must be the ML-DSA-87 key that signed the message with FIPS 204
// context expectedDomain. slhPublicKey must be an SLH-DSA-SHAKE-256s public key
// of the length reported by verifier.PublicKeySize(); verifier must have
// validated the SLH-DSA signature over CanonicalHybridMessage(expectedDomain,
// message).
//
// Both signatures must verify; a missing or invalid part is an error and there
// is no partial success.
func VerifyHybridEnvelope(envelope *HybridEnvelope, expectedDomain string, message []byte, mlPublicKey *PublicKey, slhPublicKey []byte, verifier SLHDSAVerifier) error {
	if envelope == nil {
		return fmt.Errorf("%w: nil envelope", ErrHybridParse)
	}
	if err := validateHybridDomain(expectedDomain); err != nil {
		return err
	}
	if envelope.domain != expectedDomain {
		return fmt.Errorf("%w: envelope domain %q does not match the expected domain %q", ErrHybridDomain, envelope.domain, expectedDomain)
	}
	if mlPublicKey == nil {
		return fmt.Errorf("%w: nil ML-DSA-87 public key", ErrHybridPublicKey)
	}
	if verifier == nil {
		return fmt.Errorf("%w: nil SLH-DSA verifier", ErrHybridVerifier)
	}
	publicKeySize := verifier.PublicKeySize()
	if publicKeySize <= 0 {
		return fmt.Errorf("%w: verifier reports public key size %d", ErrHybridVerifier, publicKeySize)
	}
	if len(slhPublicKey) != publicKeySize {
		return fmt.Errorf("%w: SLH-DSA public key is %d bytes, verifier expects %d", ErrHybridPublicKey, len(slhPublicKey), publicKeySize)
	}

	if err := Verify(mlPublicKey, envelope.domain, message, envelope.mlSignature); err != nil {
		return fmt.Errorf("%w: %v", ErrHybridMLDSAVerification, err)
	}
	canonical, err := CanonicalHybridMessage(envelope.domain, message)
	if err != nil {
		return err
	}
	if !verifier.Verify(slhPublicKey, canonical, envelope.slhSignature) {
		return fmt.Errorf("%w: verifier rejected the SLH-DSA part", ErrHybridSLHDSAVerification)
	}
	return nil
}

// VerifyHybrid parses an encoded envelope and verifies both signatures. It is a
// convenience wrapper around ParseHybridEnvelope and VerifyHybridEnvelope.
func VerifyHybrid(encoded []byte, expectedDomain string, message []byte, mlPublicKey *PublicKey, slhPublicKey []byte, verifier SLHDSAVerifier) error {
	envelope, err := ParseHybridEnvelope(encoded)
	if err != nil {
		return err
	}
	return VerifyHybridEnvelope(envelope, expectedDomain, message, mlPublicKey, slhPublicKey, verifier)
}

// validateHybridDomain enforces the reviewed closed V2 domain set. Domain
// syntax violations are wrapped with ErrHybridDomain in addition to the
// underlying ErrInvalidDomain so callers can classify envelope parse failures
// and domain-contract failures independently.
func validateHybridDomain(domain string) error {
	if err := ValidateDomain(domain); err != nil {
		return fmt.Errorf("%w: %w", ErrHybridDomain, err)
	}
	if !IsV2Domain(domain) {
		return fmt.Errorf("%w: unreviewed domain %q", ErrHybridDomain, domain)
	}
	return nil
}

// cloneBytes returns an independent copy of value (nil stays nil).
func cloneBytes(value []byte) []byte {
	if value == nil {
		return nil
	}
	clone := make([]byte, len(value))
	copy(clone, value)
	return clone
}
