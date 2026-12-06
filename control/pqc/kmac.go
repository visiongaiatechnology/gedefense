package pqc

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"io"
)

// KMAC256 (NIST SP 800-185, section 4) is derived from cSHAKE256:
//
//	KMAC256(K, X, L, S) =
//	    cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L,
//	              "KMAC", S)
//
// KMACXOF256 uses right_encode(0) instead of right_encode(L) so the output is an
// extendable output function. The rate of cSHAKE256/KMAC256 is 136 bytes.
const (
	// KMAC256RateBytes is the cSHAKE256 rate in bytes (1088-bit rate,
	// 512-bit capacity) from FIPS 202.
	KMAC256RateBytes = 136

	// KMAC256MinOutputLen is the smallest supported tag length in bytes.
	KMAC256MinOutputLen = 1
	// KMAC256MaxOutputLen bounds the output allocation of this package. The
	// SP 800-185 construction itself is unbounded; GeDefense only needs short
	// MACs and KDF outputs, so a hard ceiling keeps accidental huge
	// allocations out of the control plane.
	KMAC256MaxOutputLen = 64 * 1024
	// KMAC256MaxKeyLen bounds the key input. There is no cryptographic upper
	// bound in SP 800-185; the limit keeps callers from passing unbounded
	// buffers into a MAC/KDF helper.
	KMAC256MaxKeyLen = 1024
	// KMAC256MaxCustomLen bounds the customization string. SP 800-185 allows
	// arbitrary customization strings; GeDefense only uses short domain
	// labels (NIST's example uses 20 bytes).
	KMAC256MaxCustomLen = 1024
	// MinProductionKMACKeyLen is the minimum key length recommended for
	// production KMAC256 use (256-bit security margin). KMAC256 itself also
	// accepts shorter or empty keys for SP 800-185 edge-case testing; callers
	// must not use them for real key material.
	MinProductionKMACKeyLen = 32
)

var (
	// ErrKMACOutputLength reports an output length outside
	// [KMAC256MinOutputLen, KMAC256MaxOutputLen].
	ErrKMACOutputLength = errors.New("pqc: KMAC256 output length out of range")
	// ErrKMACKeyLength reports a key longer than KMAC256MaxKeyLen.
	ErrKMACKeyLength = errors.New("pqc: KMAC256 key length out of range")
	// ErrKMACCustomLength reports a customization string longer than
	// KMAC256MaxCustomLen.
	ErrKMACCustomLength = errors.New("pqc: KMAC256 customization length out of range")
	// ErrKMACWrite reports an unexpected failure while absorbing data into the
	// cSHAKE256 state (the SHAKE writer does not fail in practice).
	ErrKMACWrite = errors.New("pqc: KMAC256 absorb failure")
)

// KMAC256 computes a fixed-length KMAC256 tag as specified by NIST SP 800-185.
//
// key is the MAC key, custom is the customization string S (use one of the
// Domain* constants), data is the message X and outLen is the tag length in
// bytes. outLen is converted with right_encode(outLen*8) exactly as SP 800-185
// requires, so a 32-byte tag is not a truncation of a 64-byte tag.
//
// An empty key is accepted for SP 800-185 edge-case compatibility but must
// never be used for production data: use at least MinProductionKMACKeyLen
// bytes (KMAC256 with a 256-bit key provides the intended 256-bit security
// strength).
func KMAC256(key, custom, data []byte, outLen int) ([]byte, error) {
	return kmac256(key, custom, data, outLen, false)
}

// KMAC256XOF computes an extendable-output KMAC256 stream (KMACXOF256). The
// first bytes of a longer output are a prefix of a shorter output at the same
// inputs, unlike fixed-length KMAC256.
func KMAC256XOF(key, custom, data []byte, outLen int) ([]byte, error) {
	return kmac256(key, custom, data, outLen, true)
}

// DeriveKey derives a key of outLen bytes from a master key with KMAC256 as the
// KDF. domain must be one of the reviewed V2 domains (typically DomainKDF) and
// masterKey must contain at least MinProductionKMACKeyLen bytes. label is the
// derivation info/hierarchy label (for example a purpose string) and is passed
// as the cSHAKE/KMAC data; an empty label is allowed.
func DeriveKey(masterKey []byte, domain string, label []byte, outLen int) ([]byte, error) {
	if err := ValidateDomain(domain); err != nil {
		return nil, err
	}
	if !IsV2Domain(domain) {
		return nil, fmt.Errorf("%w: unreviewed KDF domain %q", ErrInvalidDomain, domain)
	}
	if len(masterKey) < MinProductionKMACKeyLen {
		return nil, fmt.Errorf("%w: master key has %d bytes, need at least %d", ErrKMACKeyLength, len(masterKey), MinProductionKMACKeyLen)
	}
	return kmac256(masterKey, []byte(domain), label, outLen, false)
}

func kmac256(key, custom, data []byte, outLen int, xof bool) ([]byte, error) {
	if outLen < KMAC256MinOutputLen || outLen > KMAC256MaxOutputLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrKMACOutputLength, outLen)
	}
	if len(key) > KMAC256MaxKeyLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrKMACKeyLength, len(key))
	}
	if len(custom) > KMAC256MaxCustomLen {
		return nil, fmt.Errorf("%w: %d bytes", ErrKMACCustomLength, len(custom))
	}

	// cSHAKE256 with N="KMAC" and S=custom, exactly as SP 800-185 section 4.3
	// defines KMAC.
	shake := sha3.NewCSHAKE256([]byte("KMAC"), custom)

	// bytepad(encode_string(K), 136). The padded buffer contains the key, so
	// it is zeroed once it has been absorbed.
	paddedKey := bytepad(encodeString(key), KMAC256RateBytes)
	defer zeroBytes(paddedKey)
	if _, err := shake.Write(paddedKey); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKMACWrite, err)
	}
	if _, err := shake.Write(data); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKMACWrite, err)
	}
	encodedLength := uint64(outLen) * 8
	if xof {
		encodedLength = 0
	}
	if _, err := shake.Write(rightEncode(encodedLength)); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKMACWrite, err)
	}

	out := make([]byte, outLen)
	if _, err := io.ReadFull(shake, out); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKMACWrite, err)
	}
	return out, nil
}

// encodeString implements SP 800-185 section 2.3.2: left_encode(len(S)*8) || S.
func encodeString(value []byte) []byte {
	prefix := leftEncode(uint64(len(value)) * 8)
	out := make([]byte, 0, len(prefix)+len(value))
	out = append(out, prefix...)
	out = append(out, value...)
	return out
}

// bytepad implements SP 800-185 section 2.3.3:
// left_encode(w) || X || 0-padding up to a multiple of w bytes.
func bytepad(value []byte, widthBytes int) []byte {
	prefix := leftEncode(uint64(widthBytes))
	out := make([]byte, 0, len(prefix)+len(value)+widthBytes)
	out = append(out, prefix...)
	out = append(out, value...)
	for len(out)%widthBytes != 0 {
		out = append(out, 0)
	}
	return out
}

// leftEncode implements SP 800-185 section 2.3.1: the minimal big-endian
// encoding of value prefixed by its byte length.
func leftEncode(value uint64) []byte {
	encoded := minimalBigEndian(value)
	out := make([]byte, 0, 1+len(encoded))
	out = append(out, byte(len(encoded)))
	out = append(out, encoded...)
	return out
}

// rightEncode implements SP 800-185 section 2.3.1: the minimal big-endian
// encoding of value followed by its byte length.
func rightEncode(value uint64) []byte {
	encoded := minimalBigEndian(value)
	out := make([]byte, 0, len(encoded)+1)
	out = append(out, encoded...)
	out = append(out, byte(len(encoded)))
	return out
}

// minimalBigEndian returns the minimal big-endian encoding of value; zero is
// encoded as a single 0x00 byte as required by SP 800-185.
func minimalBigEndian(value uint64) []byte {
	encoded := make([]byte, 8)
	for index := 7; index >= 0; index-- {
		encoded[index] = byte(value)
		value >>= 8
	}
	start := 0
	for start < 7 && encoded[start] == 0 {
		start++
	}
	return encoded[start:]
}

// zeroBytes overwrites b with zeros. Used for temporary key material buffers.
func zeroBytes(b []byte) {
	for index := range b {
		b[index] = 0
	}
}
