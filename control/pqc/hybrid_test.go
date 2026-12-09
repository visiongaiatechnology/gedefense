package pqc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// fakeSLHDSAVerifier is the injected SLH-DSA verification stand-in for the
// hybrid envelope tests. The real FIPS 205 implementation lives in the separate
// control/pqc/slhdsa package and is wired in later (B2); this fake pins the
// envelope contract: both signatures over the same artifact bytes, strict key
// size, no partial success.
type fakeSLHDSAVerifier struct {
	publicKeySize     int
	accept            bool
	expectedPublicKey []byte
	expectedSignature []byte
	expectedMessage   []byte
	gotMessage        []byte
	calls             int
}

func (verifier *fakeSLHDSAVerifier) Verify(publicKey, message, signature []byte) bool {
	verifier.calls++
	verifier.gotMessage = append([]byte(nil), message...)
	if !verifier.accept {
		return false
	}
	if verifier.expectedPublicKey != nil && !bytes.Equal(publicKey, verifier.expectedPublicKey) {
		return false
	}
	if verifier.expectedMessage != nil && !bytes.Equal(message, verifier.expectedMessage) {
		return false
	}
	if verifier.expectedSignature != nil && !bytes.Equal(signature, verifier.expectedSignature) {
		return false
	}
	return true
}

func (verifier *fakeSLHDSAVerifier) PublicKeySize() int { return verifier.publicKeySize }

type hybridFixture struct {
	privateKey   *PrivateKey
	publicKey    *PublicKey
	message      []byte
	domain       string
	slhPublicKey []byte
	slhSignature []byte
	verifier     *fakeSLHDSAVerifier
	envelope     *HybridEnvelope
	encoded      []byte
}

func newHybridFixture(t *testing.T) *hybridFixture {
	t.Helper()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	message := []byte("canonical release manifest bytes")
	domain := DomainReleaseManifest
	mlSignature, err := Sign(privateKey, domain, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	slhPublicKey := bytes.Repeat([]byte{0x11}, SLHDSASHAKE256sPublicKeySize)
	slhSignature := bytes.Repeat([]byte{0x22}, MaxSLHDSASHAKE256sSignatureSize)
	canonical := make([]byte, 0, len(domain)+len(message))
	canonical = append(canonical, domain...)
	canonical = append(canonical, message...)
	verifier := &fakeSLHDSAVerifier{
		publicKeySize:     SLHDSASHAKE256sPublicKeySize,
		accept:            true,
		expectedPublicKey: slhPublicKey,
		expectedSignature: slhSignature,
		expectedMessage:   canonical,
	}
	envelope, err := NewHybridEnvelope(domain, mlSignature, slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	return &hybridFixture{
		privateKey:   privateKey,
		publicKey:    publicKey,
		message:      message,
		domain:       domain,
		slhPublicKey: slhPublicKey,
		slhSignature: slhSignature,
		verifier:     verifier,
		envelope:     envelope,
		encoded:      encoded,
	}
}

// TestHybridEnvelopeRoundTrip covers canonical marshal/parse and the getters.
func TestHybridEnvelopeRoundTrip(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	if len(fixture.encoded) > MaxHybridEnvelopeSize {
		t.Fatalf("envelope size %d exceeds MaxHybridEnvelopeSize %d", len(fixture.encoded), MaxHybridEnvelopeSize)
	}
	parsed, err := ParseHybridEnvelope(fixture.encoded)
	if err != nil {
		t.Fatalf("ParseHybridEnvelope: %v", err)
	}
	if parsed.Version() != HybridEnvelopeVersion {
		t.Fatalf("version: got %d", parsed.Version())
	}
	if parsed.Algorithm() != HybridAlgorithmMLDSA87SLHDSASHAKE256s {
		t.Fatalf("algorithm: got %d", parsed.Algorithm())
	}
	if parsed.Domain() != fixture.domain {
		t.Fatalf("domain: got %q, want %q", parsed.Domain(), fixture.domain)
	}
	if !bytes.Equal(parsed.MLDSA87Signature(), fixture.envelope.MLDSA87Signature()) {
		t.Fatal("ML-DSA-87 signature mismatch after round-trip")
	}
	if !bytes.Equal(parsed.SLHDSASignature(), fixture.slhSignature) {
		t.Fatal("SLH-DSA signature mismatch after round-trip")
	}
	mlKeyID, slhKeyID := parsed.KeyIDs()
	if mlKeyID != nil || slhKeyID != nil {
		t.Fatal("envelope without key ids must report nil key ids")
	}
	remarshaled, err := parsed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(parsed): %v", err)
	}
	if !bytes.Equal(remarshaled, fixture.encoded) {
		t.Fatal("marshal(parse(x)) must be byte-identical to x")
	}
}

// TestHybridEnvelopeKeyIDs covers the optional key identifiers and their
// consistency rules.
func TestHybridEnvelopeKeyIDs(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	mlKeyID := bytes.Repeat([]byte{0xa1}, 32)
	slhKeyID := bytes.Repeat([]byte{0xb2}, 16)
	envelope, err := NewHybridEnvelope(fixture.domain, fixture.envelope.MLDSA87Signature(), fixture.slhSignature, mlKeyID, slhKeyID)
	if err != nil {
		t.Fatalf("NewHybridEnvelope with key ids: %v", err)
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	parsed, err := ParseHybridEnvelope(encoded)
	if err != nil {
		t.Fatalf("ParseHybridEnvelope: %v", err)
	}
	gotML, gotSLH := parsed.KeyIDs()
	if !bytes.Equal(gotML, mlKeyID) || !bytes.Equal(gotSLH, slhKeyID) {
		t.Fatal("key ids did not round-trip")
	}
	// Returned key ids are copies.
	gotML[0] ^= 0xff
	remarshaled, err := parsed.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if !bytes.Equal(remarshaled, encoded) {
		t.Fatal("mutating a returned key id must not change the envelope")
	}
	if _, err := NewHybridEnvelope(fixture.domain, fixture.envelope.MLDSA87Signature(), fixture.slhSignature, mlKeyID, nil); !errors.Is(err, ErrHybridKeyID) {
		t.Fatalf("mixed key ids: got %v, want ErrHybridKeyID", err)
	}
	oversize := bytes.Repeat([]byte{0x01}, MaxHybridKeyIDLen+1)
	if _, err := NewHybridEnvelope(fixture.domain, fixture.envelope.MLDSA87Signature(), fixture.slhSignature, oversize, oversize); !errors.Is(err, ErrHybridKeyID) {
		t.Fatalf("oversize key ids: got %v, want ErrHybridKeyID", err)
	}
}

// TestHybridVerifyBothValid proves the positive path and that the verifier
// receives the canonical signed message (domain bytes followed by the artifact
// message).
func TestHybridVerifyBothValid(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); err != nil {
		t.Fatalf("VerifyHybridEnvelope: %v", err)
	}
	canonical, err := CanonicalHybridMessage(fixture.domain, fixture.message)
	if err != nil {
		t.Fatalf("CanonicalHybridMessage: %v", err)
	}
	if !bytes.Equal(fixture.verifier.gotMessage, canonical) {
		t.Fatal("SLH-DSA verifier did not receive canonical domain||message bytes")
	}
	if fixture.verifier.calls != 1 {
		t.Fatalf("SLH-DSA verifier calls: got %d, want 1", fixture.verifier.calls)
	}
	if err := VerifyHybrid(fixture.encoded, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); err != nil {
		t.Fatalf("VerifyHybrid: %v", err)
	}
}

// TestHybridVerifyMLTampered rejects a single-bit change in the ML-DSA-87 part.
func TestHybridVerifyMLTampered(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	mlSignature := fixture.envelope.MLDSA87Signature()
	mlSignature[len(mlSignature)/2] ^= 0x01
	envelope, err := NewHybridEnvelope(fixture.domain, mlSignature, fixture.slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	if err := VerifyHybridEnvelope(envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridMLDSAVerification) {
		t.Fatalf("tampered ML-DSA-87 part: got %v, want ErrHybridMLDSAVerification", err)
	}
}

// TestHybridVerifySLHTampered rejects a changed SLH-DSA part even when the
// ML-DSA-87 part is valid: both signatures are mandatory.
func TestHybridVerifySLHTampered(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	slhSignature := append([]byte(nil), fixture.slhSignature...)
	slhSignature[len(slhSignature)-1] ^= 0x01
	envelope, err := NewHybridEnvelope(fixture.domain, fixture.envelope.MLDSA87Signature(), slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	if err := VerifyHybridEnvelope(envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridSLHDSAVerification) {
		t.Fatalf("tampered SLH-DSA part: got %v, want ErrHybridSLHDSAVerification", err)
	}
	// A verifier that rejects everything must fail the hybrid verification.
	fixture.verifier.accept = false
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridSLHDSAVerification) {
		t.Fatalf("rejecting verifier: got %v, want ErrHybridSLHDSAVerification", err)
	}
}

// TestHybridVerifyNoPartialSuccess covers both-invalid and single-invalid
// combinations: there is no one-of-two success path.
func TestHybridVerifyNoPartialSuccess(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	mlSignature := fixture.envelope.MLDSA87Signature()
	mlSignature[0] ^= 0x01
	slhSignature := append([]byte(nil), fixture.slhSignature...)
	slhSignature[0] ^= 0x01
	envelope, err := NewHybridEnvelope(fixture.domain, mlSignature, slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	if err := VerifyHybridEnvelope(envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); err == nil {
		t.Fatal("both-invalid envelope must not verify")
	}
	mlValid, err := NewHybridEnvelope(fixture.domain, fixture.envelope.MLDSA87Signature(), slhSignature, nil, nil)
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	if err := VerifyHybridEnvelope(mlValid, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridSLHDSAVerification) {
		t.Fatalf("SLH-invalid envelope: got %v, want ErrHybridSLHDSAVerification", err)
	}
}

// TestHybridVerifyDomainMismatch binds the envelope to the caller's pinned
// trust purpose.
func TestHybridVerifyDomainMismatch(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	if err := VerifyHybridEnvelope(fixture.envelope, DomainForensics, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridDomain) {
		t.Fatalf("wrong expected domain: got %v, want ErrHybridDomain", err)
	}
	if _, err := NewHybridEnvelope("VGT-GEDEFENSE-UNREVIEWED-V2\n", fixture.envelope.MLDSA87Signature(), fixture.slhSignature, nil, nil); !errors.Is(err, ErrHybridDomain) {
		t.Fatalf("unreviewed domain: got %v, want ErrHybridDomain", err)
	}
}

// TestHybridVerifyMissingComponents rejects nil/invalid verification inputs.
func TestHybridVerifyMissingComponents(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	if err := VerifyHybridEnvelope(nil, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridParse) {
		t.Fatalf("nil envelope: got %v, want ErrHybridParse", err)
	}
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, nil, fixture.slhPublicKey, fixture.verifier); !errors.Is(err, ErrHybridPublicKey) {
		t.Fatalf("nil ML-DSA-87 key: got %v, want ErrHybridPublicKey", err)
	}
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, nil); !errors.Is(err, ErrHybridVerifier) {
		t.Fatalf("nil verifier: got %v, want ErrHybridVerifier", err)
	}
	brokenVerifier := &fakeSLHDSAVerifier{publicKeySize: 0, accept: true}
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey, brokenVerifier); !errors.Is(err, ErrHybridVerifier) {
		t.Fatalf("verifier with zero key size: got %v, want ErrHybridVerifier", err)
	}
	if err := VerifyHybridEnvelope(fixture.envelope, fixture.domain, fixture.message, fixture.publicKey, fixture.slhPublicKey[:32], fixture.verifier); !errors.Is(err, ErrHybridPublicKey) {
		t.Fatalf("short SLH-DSA key: got %v, want ErrHybridPublicKey", err)
	}
}

// TestHybridEnvelopeStrictSignatureLengths rejects non-fixed-size signatures at
// construction time.
func TestHybridEnvelopeStrictSignatureLengths(t *testing.T) {
	t.Parallel()
	fixture := newHybridFixture(t)
	mlSignature := fixture.envelope.MLDSA87Signature()
	if _, err := NewHybridEnvelope(fixture.domain, mlSignature[:len(mlSignature)-1], fixture.slhSignature, nil, nil); !errors.Is(err, ErrHybridSignatureEncoding) {
		t.Fatalf("short ML-DSA-87 signature: got %v, want ErrHybridSignatureEncoding", err)
	}
	if _, err := NewHybridEnvelope(fixture.domain, append(mlSignature, 0x00), fixture.slhSignature, nil, nil); !errors.Is(err, ErrHybridSignatureEncoding) {
		t.Fatalf("long ML-DSA-87 signature: got %v, want ErrHybridSignatureEncoding", err)
	}
	if _, err := NewHybridEnvelope(fixture.domain, mlSignature, fixture.slhSignature[:1024], nil, nil); !errors.Is(err, ErrHybridSignatureEncoding) {
		t.Fatalf("short SLH-DSA signature: got %v, want ErrHybridSignatureEncoding", err)
	}
}

// TestHybridParseStrictRejection mutates a valid encoding and proves every
// structural violation is rejected.
func TestHybridParseStrictRejection(t *testing.T) {
	t.Parallel()
	base := newHybridFixture(t).encoded
	domainLen := int(binary.BigEndian.Uint16(base[hybridDomainLenOffset:]))

	cases := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr error
	}{
		{
			name:    "bad magic",
			mutate:  func(encoded []byte) []byte { encoded[0] ^= 0xff; return encoded },
			wantErr: ErrHybridParse,
		},
		{
			name: "unsupported version",
			mutate: func(encoded []byte) []byte {
				binary.BigEndian.PutUint16(encoded[hybridVersionOffset:], 2)
				return encoded
			},
			wantErr: ErrHybridVersion,
		},
		{
			name: "unsupported algorithm",
			mutate: func(encoded []byte) []byte {
				binary.BigEndian.PutUint16(encoded[hybridAlgorithmOffset:], 99)
				return encoded
			},
			wantErr: ErrHybridAlgorithm,
		},
		{
			name: "unknown flag bits",
			mutate: func(encoded []byte) []byte {
				encoded[hybridFlagsOffset] |= 0x80
				return encoded
			},
			wantErr: ErrHybridFlags,
		},
		{
			name: "nonzero reserved byte",
			mutate: func(encoded []byte) []byte {
				encoded[hybridReservedOffset] = 0x01
				return encoded
			},
			wantErr: ErrHybridFlags,
		},
		{
			name: "declared body too long",
			mutate: func(encoded []byte) []byte {
				binary.BigEndian.PutUint16(encoded[hybridMLSigLenOffset:], uint16(MLDSA87SignatureSize+1))
				return encoded
			},
			wantErr: ErrHybridParse,
		},
		{
			name: "declared body too short",
			mutate: func(encoded []byte) []byte {
				binary.BigEndian.PutUint16(encoded[hybridMLSigLenOffset:], uint16(MLDSA87SignatureSize-1))
				return encoded
			},
			wantErr: ErrHybridParse,
		},
		{
			name: "wrong ML-DSA-87 signature length with balanced body",
			mutate: func(encoded []byte) []byte {
				binary.BigEndian.PutUint16(encoded[hybridMLSigLenOffset:], uint16(MLDSA87SignatureSize-1))
				binary.BigEndian.PutUint16(encoded[hybridSLHSigLenOffset:], uint16(MaxSLHDSASHAKE256sSignatureSize+1))
				return encoded
			},
			wantErr: ErrHybridSignatureEncoding,
		},
		{
			name: "trailing byte",
			mutate: func(encoded []byte) []byte {
				return append(encoded, 0x00)
			},
			wantErr: ErrHybridParse,
		},
		{
			name: "invalid domain content",
			mutate: func(encoded []byte) []byte {
				encoded[hybridHeaderSize+domainLen-1] = 'X'
				return encoded
			},
			wantErr: ErrHybridDomain,
		},
		{
			name: "unreviewed domain content",
			mutate: func(encoded []byte) []byte {
				// Same length as DomainReleaseManifest, V2 -> V3.
				copy(encoded[hybridHeaderSize:hybridHeaderSize+domainLen], "VGT-GEDEFENSE-RELEASE-MANIFEST-V3\n")
				return encoded
			},
			wantErr: ErrHybridDomain,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			encoded := testCase.mutate(append([]byte(nil), base...))
			_, err := ParseHybridEnvelope(encoded)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("got %v, want %v", err, testCase.wantErr)
			}
		})
	}

	// Key id fields without the flag are rejected.
	withKeyIDs := newHybridFixture(t)
	envelopeWithKeyIDs, err := NewHybridEnvelope(withKeyIDs.domain, withKeyIDs.envelope.MLDSA87Signature(), withKeyIDs.slhSignature, bytes.Repeat([]byte{0x01}, 8), bytes.Repeat([]byte{0x02}, 8))
	if err != nil {
		t.Fatalf("NewHybridEnvelope: %v", err)
	}
	encodedWithKeyIDs, err := envelopeWithKeyIDs.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	encodedWithKeyIDs[hybridFlagsOffset] &^= hybridFlagHasKeyIDs
	if _, err := ParseHybridEnvelope(encodedWithKeyIDs); !errors.Is(err, ErrHybridKeyID) {
		t.Fatalf("key id lengths without flag: got %v, want ErrHybridKeyID", err)
	}

	// Oversized input is rejected before parsing.
	oversized := make([]byte, MaxHybridEnvelopeSize+1)
	if _, err := ParseHybridEnvelope(oversized); !errors.Is(err, ErrHybridTooLarge) {
		t.Fatalf("oversized input: got %v, want ErrHybridTooLarge", err)
	}

	// Truncated input is rejected.
	if _, err := ParseHybridEnvelope(base[:len(base)-1]); !errors.Is(err, ErrHybridParse) {
		t.Fatalf("truncated input: got %v, want ErrHybridParse", err)
	}
}

// TestCanonicalHybridMessage pins the canonical signed bytes.
func TestCanonicalHybridMessage(t *testing.T) {
	t.Parallel()
	message := []byte("artifact bytes")
	canonical, err := CanonicalHybridMessage(DomainReleaseManifest, message)
	if err != nil {
		t.Fatalf("CanonicalHybridMessage: %v", err)
	}
	want := append([]byte(DomainReleaseManifest), message...)
	if !bytes.Equal(canonical, want) {
		t.Fatalf("canonical bytes mismatch: got %x", canonical)
	}
	if _, err := CanonicalHybridMessage("", message); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("invalid domain: got %v, want ErrInvalidDomain", err)
	}
}
