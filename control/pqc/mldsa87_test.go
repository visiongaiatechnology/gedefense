package pqc

import (
	"bytes"
	"crypto/mldsa"
	"errors"
	"testing"
)

func mustMLDSA87KeyPair(t *testing.T) (*PrivateKey, *PublicKey) {
	t.Helper()
	privateKey, publicKey, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	t.Cleanup(privateKey.Zeroize)
	return privateKey, publicKey
}

// TestMLDSA87Sizes pins the exported size constants to crypto/mldsa.
func TestMLDSA87Sizes(t *testing.T) {
	t.Parallel()
	parameters := mldsa.MLDSA87()
	if got, want := parameters.PublicKeySize(), MLDSA87PublicKeySize; got != want {
		t.Fatalf("PublicKeySize: got %d, want %d", got, want)
	}
	if got, want := parameters.SignatureSize(), MLDSA87SignatureSize; got != want {
		t.Fatalf("SignatureSize: got %d, want %d", got, want)
	}
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	seed, err := privateKey.Encode()
	if err != nil {
		t.Fatalf("Encode private key: %v", err)
	}
	if len(seed) != MLDSA87SeedSize {
		t.Fatalf("seed size: got %d, want %d", len(seed), MLDSA87SeedSize)
	}
	if len(publicKey.Encode()) != MLDSA87PublicKeySize {
		t.Fatalf("public key size: got %d, want %d", len(publicKey.Encode()), MLDSA87PublicKeySize)
	}
	signature, err := Sign(privateKey, DomainReleaseManifest, []byte("message"))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if len(signature) != MLDSA87SignatureSize {
		t.Fatalf("signature size: got %d, want %d", len(signature), MLDSA87SignatureSize)
	}
}

// TestMLDSA87SignVerifyRoundTrip covers the happy path, including an empty
// message and FIPS 204 context binding.
func TestMLDSA87SignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	for _, message := range [][]byte{[]byte("canonical-release-manifest"), {}, bytes.Repeat([]byte{0xab}, 4096)} {
		signature, err := Sign(privateKey, DomainReleaseManifest, message)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if err := Verify(publicKey, DomainReleaseManifest, message, signature); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	}
}

// TestMLDSA87DeterministicSigning checks that SignDeterministic is reproducible
// while the standard Sign remains verifiable (hedged signing may randomize the
// nonce).
func TestMLDSA87DeterministicSigning(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	message := []byte("offline-release-manifest")
	first, err := SignDeterministic(privateKey, DomainReleaseManifest, message)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	second, err := SignDeterministic(privateKey, DomainReleaseManifest, message)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("deterministic ML-DSA-87 signatures must be reproducible")
	}
	hedged, err := Sign(privateKey, DomainReleaseManifest, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(publicKey, DomainReleaseManifest, message, hedged); err != nil {
		t.Fatalf("Verify hedged signature: %v", err)
	}
}

// TestMLDSA87DomainSeparation proves that the FIPS 204 context separates
// purposes: a signature for one domain does not verify under another.
func TestMLDSA87DomainSeparation(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	message := []byte("same message, different trust purpose")
	releaseSignature, err := Sign(privateKey, DomainReleaseManifest, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(publicKey, DomainReleaseManifest, message, releaseSignature); err != nil {
		t.Fatalf("Verify with the signing domain: %v", err)
	}
	for _, other := range []string{DomainForensics, DomainEvidenceLedger, DomainIPC} {
		if err := Verify(publicKey, other, message, releaseSignature); !errors.Is(err, ErrSignatureVerification) {
			t.Fatalf("cross-domain verification under %q: got %v, want ErrSignatureVerification", other, err)
		}
	}
	// Every reviewed V2 domain must produce a verifiable signature pair, and
	// must not verify under the other domains (spot-checked above).
	for _, domain := range V2Domains() {
		signature, err := Sign(privateKey, domain, message)
		if err != nil {
			t.Fatalf("Sign in domain %q: %v", domain, err)
		}
		if err := Verify(publicKey, domain, message, signature); err != nil {
			t.Fatalf("Verify in domain %q: %v", domain, err)
		}
	}
}

// TestMLDSA87TamperRejection covers one-bit modifications of message,
// signature and public key.
func TestMLDSA87TamperRejection(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	message := []byte("tamper-evident payload")
	signature, err := Sign(privateKey, DomainForensics, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	tamperedMessage := append([]byte(nil), message...)
	tamperedMessage[0] ^= 0x01
	if err := Verify(publicKey, DomainForensics, tamperedMessage, signature); !errors.Is(err, ErrSignatureVerification) {
		t.Fatalf("tampered message: got %v, want ErrSignatureVerification", err)
	}

	tamperedSignature := append([]byte(nil), signature...)
	tamperedSignature[len(tamperedSignature)/2] ^= 0x01
	if err := Verify(publicKey, DomainForensics, message, tamperedSignature); !errors.Is(err, ErrSignatureVerification) {
		t.Fatalf("tampered signature: got %v, want ErrSignatureVerification", err)
	}

	tamperedPublicKey := append([]byte(nil), publicKey.Encode()...)
	tamperedPublicKey[0] ^= 0x01
	decoded, decodeErr := DecodePublicKey(tamperedPublicKey)
	if decodeErr == nil {
		if verifyErr := Verify(decoded, DomainForensics, message, signature); verifyErr == nil {
			t.Fatal("tampered public key must not verify the signature")
		}
	}

	if err := Verify(publicKey, DomainForensics, message, signature[:len(signature)-1]); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("truncated signature: got %v, want ErrInvalidSignature", err)
	}
}

// TestMLDSA87StrictEncodings checks the strict key encoding lengths.
func TestMLDSA87StrictEncodings(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	seed, err := privateKey.Encode()
	if err != nil {
		t.Fatalf("Encode private key: %v", err)
	}
	for _, length := range []int{0, 1, MLDSA87SeedSize - 1, MLDSA87SeedSize + 1} {
		if _, err := DecodePrivateKey(make([]byte, length)); !errors.Is(err, ErrInvalidSeed) {
			t.Fatalf("DecodePrivateKey(%d bytes): got %v, want ErrInvalidSeed", length, err)
		}
	}
	reconstructed, err := DecodePrivateKey(seed)
	if err != nil {
		t.Fatalf("DecodePrivateKey: %v", err)
	}
	t.Cleanup(reconstructed.Zeroize)
	reconstructedPublic, err := reconstructed.PublicKey()
	if err != nil {
		t.Fatalf("PublicKey of decoded key: %v", err)
	}
	if !bytes.Equal(reconstructedPublic.Encode(), publicKey.Encode()) {
		t.Fatal("decoded private key must derive the original public key")
	}

	encodedPublicKey := publicKey.Encode()
	for _, length := range []int{0, 1, MLDSA87PublicKeySize - 1, MLDSA87PublicKeySize + 1} {
		if _, err := DecodePublicKey(make([]byte, length)); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("DecodePublicKey(%d bytes): got %v, want ErrInvalidPublicKey", length, err)
		}
	}
	decodedPublicKey, err := DecodePublicKey(encodedPublicKey)
	if err != nil {
		t.Fatalf("DecodePublicKey: %v", err)
	}
	if !bytes.Equal(decodedPublicKey.Encode(), encodedPublicKey) {
		t.Fatal("public key encode/decode must round-trip")
	}
	// Returned encodings are copies: mutating them must not change the key.
	mutatedCopy := decodedPublicKey.Encode()
	mutatedCopy[0] ^= 0xff
	if !bytes.Equal(decodedPublicKey.Encode(), encodedPublicKey) {
		t.Fatal("mutating a returned encoding must not change the public key")
	}
}

// TestMLDSA87DomainValidation checks the strict V2 domain contract on the
// ML-DSA-87 wrapper.
func TestMLDSA87DomainValidation(t *testing.T) {
	t.Parallel()
	privateKey, publicKey := mustMLDSA87KeyPair(t)
	invalidDomains := []string{
		"",
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2",     // no trailing newline
		"VGT-GEDEFENSE-RELEASE-MANIFEST-V2\x00", // NUL instead of newline
		"VGT-GEDEFENSE-\x01-V2\n",               // control byte
		"VGT-GEDEFENSE-" + string(bytes.Repeat([]byte{'a'}, 260)) + "\n", // too long
	}
	for _, domain := range invalidDomains {
		if _, err := Sign(privateKey, domain, []byte("message")); !errors.Is(err, ErrInvalidDomain) {
			t.Fatalf("Sign with invalid domain %q: got %v, want ErrInvalidDomain", domain, err)
		}
		if err := Verify(publicKey, domain, []byte("message"), make([]byte, MLDSA87SignatureSize)); !errors.Is(err, ErrInvalidDomain) {
			t.Fatalf("Verify with invalid domain %q: got %v, want ErrInvalidDomain", domain, err)
		}
	}
	for _, domain := range V2Domains() {
		if err := ValidateDomain(domain); err != nil {
			t.Fatalf("V2 domain %q failed validation: %v", domain, err)
		}
	}
}

// TestMLDSA87Zeroize checks that a zeroized key refuses to sign, encode or
// derive a public key, and that repeated Zeroize is safe.
func TestMLDSA87Zeroize(t *testing.T) {
	t.Parallel()
	privateKey, _ := mustMLDSA87KeyPair(t)
	privateKey.Zeroize()
	privateKey.Zeroize()
	if _, err := Sign(privateKey, DomainReleaseManifest, []byte("message")); !errors.Is(err, ErrPrivateKeyZeroized) {
		t.Fatalf("Sign after Zeroize: got %v, want ErrPrivateKeyZeroized", err)
	}
	if _, err := privateKey.Encode(); !errors.Is(err, ErrPrivateKeyZeroized) {
		t.Fatalf("Encode after Zeroize: got %v, want ErrPrivateKeyZeroized", err)
	}
	if _, err := privateKey.PublicKey(); !errors.Is(err, ErrPrivateKeyZeroized) {
		t.Fatalf("PublicKey after Zeroize: got %v, want ErrPrivateKeyZeroized", err)
	}
}

// TestMLDSA87WrongKeyRejected checks that a signature does not verify under a
// different key.
func TestMLDSA87WrongKeyRejected(t *testing.T) {
	t.Parallel()
	privateKey, _ := mustMLDSA87KeyPair(t)
	_, otherPublicKey := mustMLDSA87KeyPair(t)
	message := []byte("wrong-key payload")
	signature, err := Sign(privateKey, DomainPolicySnapshot, message)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(otherPublicKey, DomainPolicySnapshot, message, signature); !errors.Is(err, ErrSignatureVerification) {
		t.Fatalf("wrong public key: got %v, want ErrSignatureVerification", err)
	}
}
