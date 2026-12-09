package pqc

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

// Known-answer-test sources for this file (accessed 2026-12-03):
//
//   - NIST SP 800-185, "SHA-3 Derived Functions: cSHAKE, KMAC, TupleHash and
//     ParallelHash" (December 2016):
//     https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-185.pdf
//   - Official NIST example values, KMAC_samples.pdf and
//     KMACXOF_samples.pdf:
//     https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values
//     The published fixed-length KMAC256 samples use a 512-bit (64-byte)
//     output. The published KMACXOF256 samples also use a 512-bit output for
//     the two 200-byte inputs. The values below are mirrored verbatim in the
//     OpenSSL test corpus,
//     https://github.com/openssl/openssl/blob/master/test/recipes/30-test_evp_data/evpmac_common.txt
//     and were cross-checked against that copy.
//   - The 32-byte-tag and empty-key vectors further below are NOT published
//     NIST KATs: NIST's samples only use non-empty keys and L=512. They were
//     generated with an independent pure-Python Keccak-f[1600] / SP 800-185
//     reference implementation whose Keccak core passes the FIPS 202
//     SHA3-256 and SHAKE256 known-answer tests. They are regression
//     cross-checks, not conformance claims.

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("invalid test hex: %v", err)
	}
	return decoded
}

// nistKMACKey is the 256-bit key used by every NIST SP 800-185 KMAC sample:
// 0x40, 0x41, ..., 0x5f.
func nistKMACKey(t *testing.T) []byte {
	t.Helper()
	return mustHex(t, "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")
}

func nistKMACMessage4(t *testing.T) []byte {
	t.Helper()
	return mustHex(t, "00010203")
}

func nistKMACMessage200(t *testing.T) []byte {
	t.Helper()
	message := make([]byte, 0xC8)
	for index := range message {
		message[index] = byte(index)
	}
	return message
}

// TestKMAC256NISTKnownAnswers checks the three published NIST SP 800-185
// KMAC256 samples (64-byte tags).
func TestKMAC256NISTKnownAnswers(t *testing.T) {
	t.Parallel()
	key := nistKMACKey(t)
	cases := []struct {
		name    string
		custom  []byte
		message []byte
		want    string
	}{
		{
			name:    "custom string, 32-bit message",
			custom:  []byte("My Tagged Application"),
			message: nistKMACMessage4(t),
			want:    "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd",
		},
		{
			name:    "empty custom string, 1600-bit message",
			custom:  []byte{},
			message: nistKMACMessage200(t),
			want:    "75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69",
		},
		{
			name:    "custom string, 1600-bit message",
			custom:  []byte("My Tagged Application"),
			message: nistKMACMessage200(t),
			want:    "b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d970fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := KMAC256(key, testCase.custom, testCase.message, 64)
			if err != nil {
				t.Fatalf("KMAC256: %v", err)
			}
			if want := mustHex(t, testCase.want); !bytes.Equal(got, want) {
				t.Fatalf("KMAC256 mismatch\n got %x\nwant %x", got, want)
			}
		})
	}
}

// TestKMAC256XOFNISTKnownAnswers checks the three published NIST SP 800-185
// KMACXOF256 samples (64-byte output).
func TestKMAC256XOFNISTKnownAnswers(t *testing.T) {
	t.Parallel()
	key := nistKMACKey(t)
	cases := []struct {
		name    string
		custom  []byte
		message []byte
		want    string
	}{
		{
			name:    "custom string, 32-bit message",
			custom:  []byte("My Tagged Application"),
			message: nistKMACMessage4(t),
			want:    "1755133f1534752aad0748f2c706fb5c784512cab835cd15676b16c0c6647fa96faa7af634a0bf8ff6df39374fa00fad9a39e322a7c92065a64eb1fb0801eb2b",
		},
		{
			name:    "empty custom string, 1600-bit message",
			custom:  []byte{},
			message: nistKMACMessage200(t),
			want:    "ff7b171f1e8a2b24683eed37830ee797538ba8dc563f6da1e667391a75edc02ca633079f81ce12a25f45615ec89972031d18337331d24ceb8f8ca8e6a19fd98b",
		},
		{
			name:    "custom string, 1600-bit message",
			custom:  []byte("My Tagged Application"),
			message: nistKMACMessage200(t),
			want:    "d5be731c954ed7732846bb59dbe3a8e30f83e77a4bff4459f2f1c2b4ecebb8ce67ba01c62e8ab8578d2d499bd1bb276768781190020a306a97de281dcc30305d",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := KMAC256XOF(key, testCase.custom, testCase.message, 64)
			if err != nil {
				t.Fatalf("KMAC256XOF: %v", err)
			}
			if want := mustHex(t, testCase.want); !bytes.Equal(got, want) {
				t.Fatalf("KMAC256XOF mismatch\n got %x\nwant %x", got, want)
			}
		})
	}
}

// TestKMAC256ReferenceCrossChecks covers the tag lengths and edge cases that
// NIST's published samples do not cover (32-byte tags and an empty key). The
// expected values come from the independent reference implementation described
// in the file header; they are regression cross-checks, not NIST KATs.
func TestKMAC256ReferenceCrossChecks(t *testing.T) {
	t.Parallel()
	key := nistKMACKey(t)
	message := nistKMACMessage4(t)
	custom := []byte("My Tagged Application")
	cases := []struct {
		name   string
		key    []byte
		custom []byte
		outLen int
		want   string
	}{
		{
			name:   "32-byte tag, custom string",
			key:    key,
			custom: custom,
			outLen: 32,
			want:   "f2d95c33c9a201eb10c524b9084b4bacae0092f869122df7d7870b92c842e05b",
		},
		{
			name:   "32-byte tag, empty custom string",
			key:    key,
			custom: []byte{},
			outLen: 32,
			want:   "b423798ac38d465560a058b982f56f7ff5d62a5cfa813ab8522998ed32e00a38",
		},
		{
			name:   "32-byte tag, empty key",
			key:    []byte{},
			custom: []byte{},
			outLen: 32,
			want:   "0072550c3ed804352724ce60ca60d2e36cdab097ae60ba93f515d16e76c9552c",
		},
		{
			name:   "64-byte tag, empty key, custom string",
			key:    []byte{},
			custom: custom,
			outLen: 64,
			want:   "339254ba3f513b3e57c6948e7fb7c9075a4b37a7614e1c5200e31eb15def7572127727f8c65ff74778785b87903232619ff94c0e21f44cbb2651fa3b7367e86d",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			got, err := KMAC256(testCase.key, testCase.custom, message, testCase.outLen)
			if err != nil {
				t.Fatalf("KMAC256: %v", err)
			}
			if want := mustHex(t, testCase.want); !bytes.Equal(got, want) {
				t.Fatalf("KMAC256 mismatch\n got %x\nwant %x", got, want)
			}
		})
	}
}

// TestKMAC256OutputLengthIsNotTruncation proves that the fixed-length
// construction binds L (right_encode(L)): a 32-byte tag is not the prefix of a
// 64-byte tag at the same inputs.
func TestKMAC256OutputLengthIsNotTruncation(t *testing.T) {
	t.Parallel()
	key := nistKMACKey(t)
	message := nistKMACMessage4(t)
	custom := []byte("My Tagged Application")
	short, err := KMAC256(key, custom, message, 32)
	if err != nil {
		t.Fatalf("KMAC256(32): %v", err)
	}
	long, err := KMAC256(key, custom, message, 64)
	if err != nil {
		t.Fatalf("KMAC256(64): %v", err)
	}
	if bytes.Equal(short, long[:32]) {
		t.Fatal("32-byte KMAC256 tag must not equal the prefix of the 64-byte tag (right_encode(L) must be bound)")
	}
}

// TestKMAC256XOFPrefixProperty proves the extendable-output prefix property.
func TestKMAC256XOFPrefixProperty(t *testing.T) {
	t.Parallel()
	key := nistKMACKey(t)
	message := nistKMACMessage200(t)
	short, err := KMAC256XOF(key, []byte("domain"), message, 32)
	if err != nil {
		t.Fatalf("KMAC256XOF(32): %v", err)
	}
	long, err := KMAC256XOF(key, []byte("domain"), message, 96)
	if err != nil {
		t.Fatalf("KMAC256XOF(96): %v", err)
	}
	if !bytes.Equal(short, long[:32]) {
		t.Fatal("KMACXOF256 output must be prefix-consistent for different output lengths")
	}
}

// TestKMAC256DomainAndKeySeparation checks that the customization string and
// the key contribute to the tag.
func TestKMAC256DomainAndKeySeparation(t *testing.T) {
	t.Parallel()
	message := nistKMACMessage4(t)
	first, err := KMAC256([]byte("0123456789abcdef0123456789abcdef"), []byte("domain-a"), message, 32)
	if err != nil {
		t.Fatalf("KMAC256: %v", err)
	}
	second, err := KMAC256([]byte("0123456789abcdef0123456789abcdef"), []byte("domain-b"), message, 32)
	if err != nil {
		t.Fatalf("KMAC256: %v", err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("different customization strings must produce different tags")
	}
	third, err := KMAC256([]byte("fedcba9876543210fedcba9876543210"), []byte("domain-a"), message, 32)
	if err != nil {
		t.Fatalf("KMAC256: %v", err)
	}
	if bytes.Equal(first, third) {
		t.Fatal("different keys must produce different tags")
	}
}

// TestKMAC256StrictBounds checks the documented input bounds.
func TestKMAC256StrictBounds(t *testing.T) {
	t.Parallel()
	if _, err := KMAC256(nil, nil, nil, 0); !errors.Is(err, ErrKMACOutputLength) {
		t.Fatalf("zero output length: got %v, want ErrKMACOutputLength", err)
	}
	if _, err := KMAC256(nil, nil, nil, -1); !errors.Is(err, ErrKMACOutputLength) {
		t.Fatalf("negative output length: got %v, want ErrKMACOutputLength", err)
	}
	if _, err := KMAC256(nil, nil, nil, KMAC256MaxOutputLen+1); !errors.Is(err, ErrKMACOutputLength) {
		t.Fatalf("oversized output length: got %v, want ErrKMACOutputLength", err)
	}
	if _, err := KMAC256(make([]byte, KMAC256MaxKeyLen+1), nil, nil, 32); !errors.Is(err, ErrKMACKeyLength) {
		t.Fatalf("oversized key: got %v, want ErrKMACKeyLength", err)
	}
	if _, err := KMAC256(nil, make([]byte, KMAC256MaxCustomLen+1), nil, 32); !errors.Is(err, ErrKMACCustomLength) {
		t.Fatalf("oversized customization: got %v, want ErrKMACCustomLength", err)
	}
	if _, err := KMAC256(nil, nil, nil, KMAC256MinOutputLen); err != nil {
		t.Fatalf("minimum output length must be accepted: %v", err)
	}
	if _, err := KMAC256(nil, nil, nil, KMAC256MaxOutputLen); err != nil {
		t.Fatalf("maximum output length must be accepted: %v", err)
	}
}

// TestDeriveKey checks the KDF helper, including its strict domain and master
// key requirements.
func TestDeriveKey(t *testing.T) {
	t.Parallel()
	master := bytes.Repeat([]byte{0x5a}, 32)
	first, err := DeriveKey(master, DomainKDF, []byte("evidence-key"), 32)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	second, err := DeriveKey(master, DomainKDF, []byte("evidence-key"), 32)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("DeriveKey must be deterministic for identical inputs")
	}
	other, err := DeriveKey(master, DomainKDF, []byte("forensics-key"), 32)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	if bytes.Equal(first, other) {
		t.Fatal("different labels must derive different keys")
	}
	if _, err := DeriveKey(master[:31], DomainKDF, nil, 32); !errors.Is(err, ErrKMACKeyLength) {
		t.Fatalf("short master key: got %v, want ErrKMACKeyLength", err)
	}
	if _, err := DeriveKey(master, "VGT-GEDEFENSE-UNKNOWN-V2\n", nil, 32); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("unreviewed domain: got %v, want ErrInvalidDomain", err)
	}
	if _, err := DeriveKey(master, "not-a-domain", nil, 32); !errors.Is(err, ErrInvalidDomain) {
		t.Fatalf("invalid domain syntax: got %v, want ErrInvalidDomain", err)
	}
}

// TestSP800185Encoders checks the SP 800-185 section 2.3 encoding helpers
// against directly derived expectations (left_encode(0), left_encode(24),
// right_encode(0), encode_string("abc") and bytepad).
func TestSP800185Encoders(t *testing.T) {
	t.Parallel()
	if got := leftEncode(0); !bytes.Equal(got, []byte{0x01, 0x00}) {
		t.Fatalf("leftEncode(0): got %x", got)
	}
	if got := leftEncode(24); !bytes.Equal(got, []byte{0x01, 0x18}) {
		t.Fatalf("leftEncode(24): got %x", got)
	}
	if got := leftEncode(0x0102); !bytes.Equal(got, []byte{0x02, 0x01, 0x02}) {
		t.Fatalf("leftEncode(0x0102): got %x", got)
	}
	if got := rightEncode(0); !bytes.Equal(got, []byte{0x00, 0x01}) {
		t.Fatalf("rightEncode(0): got %x", got)
	}
	if got := encodeString([]byte("abc")); !bytes.Equal(got, []byte{0x01, 0x18, 'a', 'b', 'c'}) {
		t.Fatalf("encodeString(abc): got %x", got)
	}
	if got := bytepad(encodeString([]byte("abc")), 8); !bytes.Equal(got, []byte{0x01, 0x08, 0x01, 0x18, 'a', 'b', 'c', 0x00}) {
		t.Fatalf("bytepad(encodeString(abc), 8): got %x", got)
	}
}
