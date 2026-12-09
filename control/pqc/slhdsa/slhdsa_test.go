// STATUS: V6.4.0 AP-5
package slhdsa

// Behavioural tests for the public SLH-DSA-SHAKE-256s API. The known-answer
// vectors live in kat_test.go; this file covers round trips, the deterministic and
// randomized signing modes, tamper detection, strict length/key parsing, context
// handling and the negative paths that must never panic.

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"
)

// fixtureKey loads the private half of the first NIST key generation vector. The
// values are public test vectors, not secret material, and reusing them keeps the
// behavioural tests independent of crypto/rand.
func fixtureKey(t testing.TB) PrivateKey {
	t.Helper()
	vectors := loadKATVectors(t)
	sk, err := UnmarshalPrivateKey(mustHex(t, vectors.KeyGen[0].Sk))
	if err != nil {
		t.Fatalf("parse fixture private key: %v", err)
	}
	return sk
}

// fixturePositiveVerify returns one NIST signature verification vector that is
// expected to pass (the pk/message/signature triple is fully embedded).
func fixturePositiveVerify(t testing.TB) katSigVerVector {
	t.Helper()
	vectors := loadKATVectors(t)
	for _, vector := range vectors.SigVer {
		if vector.Expected {
			return vector
		}
	}
	t.Fatal("no positive KAT verification vector")
	return katSigVerVector{}
}

func TestKeySizesAndStrictParsers(t *testing.T) {
	t.Parallel()
	if SignatureSize != 29792 || PublicKeySize != 64 || PrivateKeySize != 128 || SeedSize != 96 {
		t.Fatalf("unexpected sizes: sig=%d pk=%d sk=%d seed=%d", SignatureSize, PublicKeySize, PrivateKeySize, SeedSize)
	}
	sk := fixtureKey(t)
	if len(sk.MarshalBinary()) != PrivateKeySize {
		t.Fatalf("private key marshals to %d bytes", len(sk.MarshalBinary()))
	}
	pk := sk.PublicKey()
	if len(pk.MarshalBinary()) != PublicKeySize {
		t.Fatalf("public key marshals to %d bytes", len(pk.MarshalBinary()))
	}
	roundTripSK, err := UnmarshalPrivateKey(sk.MarshalBinary())
	if err != nil || !bytes.Equal(roundTripSK.MarshalBinary(), sk.MarshalBinary()) {
		t.Fatalf("private key does not round trip: %v", err)
	}
	roundTripPK, err := UnmarshalPublicKey(pk.MarshalBinary())
	if err != nil || !bytes.Equal(roundTripPK.MarshalBinary(), pk.MarshalBinary()) {
		t.Fatalf("public key does not round trip: %v", err)
	}

	for _, length := range []int{0, 1, 63, 65, 127, 129, 256} {
		material := make([]byte, length)
		if _, err := UnmarshalPublicKey(material); !errors.Is(err, ErrKeyLength) {
			t.Fatalf("UnmarshalPublicKey(%d bytes) error = %v, want ErrKeyLength", length, err)
		}
		if _, err := UnmarshalPrivateKey(material); !errors.Is(err, ErrKeyLength) {
			t.Fatalf("UnmarshalPrivateKey(%d bytes) error = %v, want ErrKeyLength", length, err)
		}
	}
}

func TestGenerateKeyUsesProvidedSource(t *testing.T) {
	t.Parallel()
	material := bytes.Repeat([]byte{0x5a}, SeedSize)
	sk, pk, err := GenerateKey(bytes.NewReader(material))
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(pk.MarshalBinary()) != PublicKeySize || len(sk.MarshalBinary()) != PrivateKeySize {
		t.Fatal("generated keys have an unexpected size")
	}
	if !bytes.Equal(sk.PublicKey().MarshalBinary(), pk.MarshalBinary()) {
		t.Fatal("generated private key carries a different public key")
	}

	// A short random source must fail instead of deriving a key from partial
	// material.
	if _, _, err := GenerateKey(bytes.NewReader(material[:SeedSize-1])); err == nil {
		t.Fatal("GenerateKey accepted a short random source")
	}
	// A failing source must fail, not fall back to another source.
	if _, _, err := GenerateKey(failingReader{}); err == nil {
		t.Fatal("GenerateKey ignored a failing random source")
	}
	// A nil source is documented to fall back to crypto/rand; only the absence of
	// an error is checked here because the material is not reproducible.
	if _, _, err := GenerateKey(nil); err != nil {
		t.Fatalf("GenerateKey(nil) failed: %v", err)
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("injected reader failure") }

// TestSignVerifyRoundTripAndTamper also serves as the performance smoke test: the
// timings are logged, not asserted, so a slow CI host cannot fail the suite.
func TestSignVerifyRoundTripAndTamper(t *testing.T) {
	t.Parallel()
	sk := fixtureKey(t)
	pk := sk.PublicKey()
	message := []byte("GeDefense AP 5 SLH-DSA-SHAKE-256s round trip")

	start := time.Now()
	signature, err := Sign(sk, message)
	signDuration := time.Since(start)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(signature) != SignatureSize {
		t.Fatalf("signature is %d bytes, want %d", len(signature), SignatureSize)
	}

	start = time.Now()
	if !Verify(pk, message, signature) {
		t.Fatal("a freshly produced signature does not verify")
	}
	verifyDuration := time.Since(start)
	t.Logf("performance smoke: sign=%v verify=%v (targets on the build host: sign <= 5s, verify <= 500ms)",
		signDuration, verifyDuration)
	if signDuration > 30*time.Second {
		t.Logf("WARNING: signing took %v; the package target is about 1.8s on a current host", signDuration)
	}
	if verifyDuration > 5*time.Second {
		t.Logf("WARNING: verification took %v; the package target is a few milliseconds", verifyDuration)
	}

	if Verify(pk, []byte("a different message"), signature) {
		t.Fatal("verified a signature for a different message")
	}
	if !Verify(pk, message, append([]byte(nil), signature...)) {
		t.Fatal("copying the signature changed the verdict")
	}

	tamperedMessage := append([]byte(nil), message...)
	tamperedMessage[0] ^= 0x01
	if Verify(pk, tamperedMessage, signature) {
		t.Fatal("verified a single-bit message tamper")
	}

	tamperedSignature := append([]byte(nil), signature...)
	tamperedSignature[SignatureSize/2] ^= 0x80
	if Verify(pk, message, tamperedSignature) {
		t.Fatal("verified a single-bit signature tamper")
	}

	tamperedPK := pk.MarshalBinary()
	tamperedPK[PublicKeySize-1] ^= 0x01
	tamperedKey, err := UnmarshalPublicKey(tamperedPK)
	if err != nil {
		t.Fatalf("parse tampered public key: %v", err)
	}
	if Verify(tamperedKey, message, signature) {
		t.Fatal("verified against a single-bit public key tamper")
	}
}

func TestSignatureLengthIsStrict(t *testing.T) {
	t.Parallel()
	vector := fixturePositiveVerify(t)
	pk, err := UnmarshalPublicKey(mustHex(t, vector.Pk))
	if err != nil {
		t.Fatalf("parse KAT public key: %v", err)
	}
	signature := mustHex(t, vector.Signature)
	message := mustHex(t, vector.Message)
	context := mustHex(t, vector.Context)
	if !VerifyContext(pk, message, context, signature) {
		t.Fatal("the NIST positive vector does not verify")
	}
	if VerifyContext(pk, message, context, nil) {
		t.Fatal("verified a nil signature")
	}
	for _, length := range []int{SignatureSize - 1, SignatureSize + 1, SignatureSize + 32} {
		candidate := make([]byte, length)
		copy(candidate, signature)
		if VerifyContext(pk, message, context, candidate) {
			t.Fatalf("verified a %d-byte signature", length)
		}
	}
	// A zero-value public key must fail instead of panicking.
	if Verify(PublicKey{}, message, signature) {
		t.Fatal("verified against the zero public key")
	}
}

func TestSignModes(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 4x SLH-DSA-256s signing modes in -short mode")
	}
	t.Parallel()
	sk := fixtureKey(t)
	pk := sk.PublicKey()
	message := []byte("deterministic vs randomized")

	var (
		first, second               []byte
		randomizedOne, randomizedTwo []byte
		err1, err2, err3, err4      error
	)
	randomizer := bytes.Repeat([]byte{0x42}, n)
	var wg sync.WaitGroup
	wg.Add(4)
	go func() { defer wg.Done(); first, err1 = Sign(sk, message) }()
	go func() { defer wg.Done(); second, err2 = Sign(sk, message) }()
	go func() { defer wg.Done(); randomizedOne, err3 = SignRandomized(sk, message, bytes.NewReader(randomizer)) }()
	go func() { defer wg.Done(); randomizedTwo, err4 = SignRandomized(sk, message, bytes.NewReader(randomizer)) }()
	wg.Wait()
	if err1 != nil {
		t.Fatalf("Sign: %v", err1)
	}
	if err2 != nil {
		t.Fatalf("second Sign: %v", err2)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("Sign is not deterministic although OptRand is fixed to PK.seed")
	}
	if !Verify(pk, message, first) {
		t.Fatal("deterministic signature does not verify")
	}
	if err3 != nil {
		t.Fatalf("SignRandomized: %v", err3)
	}
	if err4 != nil {
		t.Fatalf("second SignRandomized: %v", err4)
	}
	if !bytes.Equal(randomizedOne, randomizedTwo) {
		t.Fatal("SignRandomized is not deterministic for identical OptRand")
	}
	if bytes.Equal(randomizedOne, first) {
		t.Fatal("randomized signing equals deterministic signing with the same key")
	}
	if !Verify(pk, message, randomizedOne) {
		t.Fatal("randomized signature does not verify")
	}

	if _, err := SignRandomized(sk, message, failingReader{}); err == nil {
		t.Fatal("SignRandomized ignored a failing random source")
	}
}

func TestContextHandling(t *testing.T) {
	t.Parallel()
	sk := fixtureKey(t)
	pk := sk.PublicKey()
	message := []byte("context-bound message")
	context := []byte("VGT-GEDEFENSE-OFFLINE-ROOT-V2")

	signature, err := SignContext(sk, message, context)
	if err != nil {
		t.Fatalf("SignContext: %v", err)
	}
	if !VerifyContext(pk, message, context, signature) {
		t.Fatal("context-bound signature does not verify with its context")
	}
	if Verify(pk, message, signature) {
		t.Fatal("context-bound signature verified with an empty context")
	}
	if VerifyContext(pk, message, []byte("other-context"), signature) {
		t.Fatal("context-bound signature verified with a different context")
	}

	maxContext := bytes.Repeat([]byte{0x7f}, maxContextLen)
	if _, err := SignContext(sk, message, maxContext); err != nil {
		t.Fatalf("255-byte context was rejected: %v", err)
	}
	if _, err := SignContext(sk, message, bytes.Repeat([]byte{0x7f}, maxContextLen+1)); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("256-byte context error = %v, want ErrContextTooLong", err)
	}
	if VerifyContext(pk, message, bytes.Repeat([]byte{0x7f}, maxContextLen+1), signature) {
		t.Fatal("verified a signature with an over-long context")
	}

	// The KAT verification vectors also carry non-empty NIST contexts; refusing a
	// mismatching context must not be caused by an empty-context shortcut.
	vector := fixturePositiveVerify(t)
	katPK, err := UnmarshalPublicKey(mustHex(t, vector.Pk))
	if err != nil {
		t.Fatalf("parse KAT public key: %v", err)
	}
	if !VerifyContext(katPK, mustHex(t, vector.Message), mustHex(t, vector.Context), mustHex(t, vector.Signature)) {
		t.Fatal("NIST vector with context does not verify")
	}
	if VerifyContext(katPK, mustHex(t, vector.Message), nil, mustHex(t, vector.Signature)) {
		t.Fatal("NIST context-bound vector verified with an empty context")
	}
}

func TestNilAndEmptyInputsDoNotPanic(t *testing.T) {
	t.Parallel()
	sk := fixtureKey(t)
	pk := sk.PublicKey()
	if Verify(PublicKey{}, nil, nil) {
		t.Fatal("zero key verified a nil signature")
	}
	if Verify(pk, nil, make([]byte, SignatureSize)) {
		t.Fatal("all-zero signature verified")
	}
	if Verify(pk, nil, make([]byte, SignatureSize-1)) {
		t.Fatal("short all-zero signature verified")
	}
	// Neither a nil message nor a nil context may turn into a positive verdict.
	if Verify(pk, []byte{}, make([]byte, SignatureSize)) {
		t.Fatal("empty message with an all-zero signature verified")
	}
	if VerifyContext(pk, nil, nil, make([]byte, SignatureSize)) {
		t.Fatal("nil message/context with an all-zero signature verified")
	}
}

func TestFORSIndexExtractionIsBoundedAndDeterministic(t *testing.T) {
	t.Parallel()
	md := make([]byte, forsMessageBytes)
	for i := range md {
		md[i] = byte(i * 7)
	}
	first := forsIndices(md)
	second := forsIndices(md)
	if first != second {
		t.Fatal("FORS index extraction is not deterministic")
	}
	mask := uint32(1<<a) - 1
	for i, index := range first {
		if index > mask {
			t.Fatalf("FORS index %d = %d exceeds the %d-bit range", i, index, a)
		}
	}
	// The extraction must be bounded for the exact doc-defined digest length and
	// must not read past md even when the caller passes a longer buffer.
	longer := make([]byte, forsMessageBytes+16)
	copy(longer, md)
	if again := forsIndices(longer); again != first {
		t.Fatal("FORS index extraction depends on bytes past the digest boundary")
	}
}

func TestFormatMessageEncoding(t *testing.T) {
	t.Parallel()
	message := []byte{0xaa, 0xbb}
	context := []byte{0x01, 0x02, 0x03}

	pure, err := formatMessage(message, context, false)
	if err != nil {
		t.Fatalf("formatMessage pure: %v", err)
	}
	wantCompact := []byte{0x00, 0x03, 0x01, 0x02, 0x03, 0xaa, 0xbb}
	if !bytes.Equal(pure, wantCompact) {
		t.Fatalf("pure M' = %x, want %x", pure, wantCompact)
	}
	prehashed, err := formatMessage(message, context, true)
	if err != nil {
		t.Fatalf("formatMessage prehash: %v", err)
	}
	if prehashed[0] != 0x01 || !bytes.Equal(prehashed[1:], pure[1:]) {
		t.Fatalf("prehash M' = %x, want the 0x01 operator byte in front of %x", prehashed, pure[1:])
	}
	if _, err := formatMessage(message, bytes.Repeat([]byte{0}, maxContextLen+1), false); !errors.Is(err, ErrContextTooLong) {
		t.Fatalf("over-long context error = %v", err)
	}
	// M' of an empty message and empty context is exactly the two operator bytes.
	empty, err := formatMessage(nil, nil, false)
	if err != nil || !bytes.Equal(empty, []byte{0x00, 0x00}) {
		t.Fatalf("empty M' = %x (%v), want 0000", empty, err)
	}
}

func TestDecodeErrorsAreTyped(t *testing.T) {
	t.Parallel()
	if _, err := UnmarshalPrivateKey([]byte("short")); !errors.Is(err, ErrKeyLength) {
		t.Fatalf("private key parser error = %v, want ErrKeyLength", err)
	}
	if _, err := UnmarshalPublicKey([]byte("short")); !errors.Is(err, ErrKeyLength) {
		t.Fatalf("public key parser error = %v, want ErrKeyLength", err)
	}
}
