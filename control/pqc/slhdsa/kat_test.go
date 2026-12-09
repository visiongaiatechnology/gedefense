// STATUS: V6.4.0 AP-5
package slhdsa

// Known-answer tests against the NIST ACVP-Server test vectors for
// FIPS 205 SLH-DSA-SHAKE-256s.
//
// Source:
//   https://github.com/usnistgov/ACVP-Server
//   commit c719d09ba78c58c8a2083f0967c23fafb2e088bc (retrieved 2026-12-03)
//
// Original files and their SHA-256 (as downloaded and hashed on retrieval):
//   gen-val/json-files/SLH-DSA-keyGen-FIPS205/prompt.json
//     20a6614abc77fb6e9a6046727e07eddcd1d49bfad6d9b2cd6b8f01b5e05c2dc6
//   gen-val/json-files/SLH-DSA-keyGen-FIPS205/expectedResults.json
//     d3f5ba0b5e729b1dfe7907ef8fd600b6318e98c2879baec73dbad8c1e55ad092
//   gen-val/json-files/SLH-DSA-sigGen-FIPS205/prompt.json
//     b261941fdb250fa3f8613a1109b344d40fc96907afc327b0517780b387d4ed8a
//   gen-val/json-files/SLH-DSA-sigGen-FIPS205/expectedResults.json
//     4e0954ddcb751fd081ac46dcf96333cffb628ac6d1fcf1302804cd685b5cdeaf
//   gen-val/json-files/SLH-DSA-sigVer-FIPS205/prompt.json
//     42c00dcb860901b310ab6b3b3e25c6cb18d473306cb6a173a8675e93c88245ad
//   gen-val/json-files/SLH-DSA-sigVer-FIPS205/expectedResults.json
//     f7a5744806df55bd603fbefc637f438756246f963cd5160c5596ec3c7919d3fe
//
// The embedded testdata/vectors.json is a byte-exact subset of these files
// (SHA-256 of the extracted file: dd97c02ba583f9040dda62cf8a35085186d3e6371bb582efae23d320a8ba3528):
//   - keyGen:  SLH-DSA-SHAKE-256s group 10, tcIds 91, 92, 93
//   - sigGen:  group 29 (external, pure, deterministic), tcIds 252, 253, 257
//   - sigVer:  group 29 (external, pure), tcIds 393, 394, 396, 398, 405
//              (398 and 405 are valid; 393/396 are negative cases with a
//              signature that is one byte too long/short, 394 is a negative case
//              with the correct signature length)
//
// No vector was modified; hex strings are copied verbatim from the NIST files.
// The sigGen vectors are "external pure deterministic", which matches this
// package's deterministic signing mode (OptRand = PK.seed) exactly.

import (
	"bytes"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
)

// testdata/vectors.json is generated from the NIST files listed above.
//
//go:embed testdata/vectors.json
var katVectorsJSON []byte

type katSourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type katSource struct {
	Standard   string          `json:"standard"`
	Repository string          `json:"repository"`
	Commit     string          `json:"commit"`
	Retrieved  string          `json:"retrieved"`
	Files      []katSourceFile `json:"files"`
	Extraction string          `json:"extraction"`
}

type katKeyGenVector struct {
	TgID   int    `json:"tgId"`
	TcID   int    `json:"tcId"`
	SkSeed string `json:"skSeed"`
	SkPrf  string `json:"skPrf"`
	PkSeed string `json:"pkSeed"`
	Sk     string `json:"sk"`
	Pk     string `json:"pk"`
}

type katSigGenVector struct {
	TgID      int    `json:"tgId"`
	TcID      int    `json:"tcId"`
	Sk        string `json:"sk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
}

type katSigVerVector struct {
	TgID      int    `json:"tgId"`
	TcID      int    `json:"tcId"`
	Pk        string `json:"pk"`
	Message   string `json:"message"`
	Context   string `json:"context"`
	Signature string `json:"signature"`
	Expected  bool   `json:"expected"`
}

type katVectors struct {
	Source katSource         `json:"source"`
	KeyGen []katKeyGenVector `json:"keyGen"`
	SigGen []katSigGenVector `json:"sigGen"`
	SigVer []katSigVerVector `json:"sigVer"`
}

func loadKATVectors(t testing.TB) katVectors {
	t.Helper()
	var vectors katVectors
	if err := json.Unmarshal(katVectorsJSON, &vectors); err != nil {
		t.Fatalf("decode embedded KAT vectors: %v", err)
	}
	if len(vectors.KeyGen) < 3 || len(vectors.SigGen) < 3 || len(vectors.SigVer) < 3 {
		t.Fatalf("embedded KAT vectors are incomplete: keyGen=%d sigGen=%d sigVer=%d",
			len(vectors.KeyGen), len(vectors.SigGen), len(vectors.SigVer))
	}
	return vectors
}

func mustHex(t testing.TB, value string) []byte {
	t.Helper()
	decoded, err := hex.DecodeString(value)
	if err != nil {
		t.Fatalf("decode hex vector: %v", err)
	}
	return decoded
}

// TestKATSourceProvenance pins that the embedded vector file still names the
// upstream NIST files it was extracted from.
func TestKATSourceProvenance(t *testing.T) {
	t.Parallel()
	vectors := loadKATVectors(t)
	source := vectors.Source
	if !strings.Contains(source.Repository, "github.com/usnistgov/ACVP-Server") {
		t.Fatalf("KAT source repository missing: %q", source.Repository)
	}
	if source.Commit == "" || source.Retrieved == "" || source.Standard == "" {
		t.Fatalf("KAT source metadata incomplete: %+v", source)
	}
	if len(source.Files) != 6 {
		t.Fatalf("KAT source names %d NIST files, want 6", len(source.Files))
	}
	for _, file := range source.Files {
		if len(file.SHA256) != 64 || !strings.Contains(file.Path, "SLH-DSA-") {
			t.Fatalf("KAT source file entry invalid: %+v", file)
		}
	}
}

// TestKATKeyGen checks KeyGen byte-exactly against the NIST keyGen vectors: the
// 96 seed bytes are fed through the API, and both the serialized sk and pk must
// match.
func TestKATKeyGen(t *testing.T) {
	t.Parallel()
	vectors := loadKATVectors(t)
	for _, vector := range vectors.KeyGen {
		vector := vector
		t.Run(testName(vector.TgID, vector.TcID), func(t *testing.T) {
			t.Parallel()
			seedMaterial := make([]byte, 0, SeedSize)
			seedMaterial = append(seedMaterial, mustHex(t, vector.SkSeed)...)
			seedMaterial = append(seedMaterial, mustHex(t, vector.SkPrf)...)
			seedMaterial = append(seedMaterial, mustHex(t, vector.PkSeed)...)
			if len(seedMaterial) != SeedSize {
				t.Fatalf("key generation seed is %d bytes, want %d", len(seedMaterial), SeedSize)
			}

			sk, pk, err := GenerateKey(bytes.NewReader(seedMaterial))
			if err != nil {
				t.Fatalf("GenerateKey: %v", err)
			}
			if got, want := hex.EncodeToString(sk.MarshalBinary()), strings.ToLower(vector.Sk); got != want {
				t.Fatalf("serialized private key mismatch:\n got %s\nwant %s", got, want)
			}
			if got, want := hex.EncodeToString(pk.MarshalBinary()), strings.ToLower(vector.Pk); got != want {
				t.Fatalf("serialized public key mismatch:\n got %s\nwant %s", got, want)
			}
			// The public half of the private key must be the returned public key.
			if got := hex.EncodeToString(sk.PublicKey().MarshalBinary()); got != hex.EncodeToString(pk.MarshalBinary()) {
				t.Fatalf("private key carries a different public key")
			}
		})
	}
}

// TestKATSignDeterministic checks deterministic signing byte-exactly against the
// NIST sigGen vectors (external, pure, deterministic). It also verifies the
// generated signature, which proves that sign and verify agree on the same
// NIST-derived message formatting.
func TestKATSignDeterministic(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping slow NIST SLH-DSA-256s KAT signing in -short mode")
	}
	t.Parallel()
	vectors := loadKATVectors(t)
	for _, vector := range vectors.SigGen {
		vector := vector
		t.Run(testName(vector.TgID, vector.TcID), func(t *testing.T) {
			t.Parallel()
			sk, err := UnmarshalPrivateKey(mustHex(t, vector.Sk))
			if err != nil {
				t.Fatalf("parse private key vector: %v", err)
			}
			message := mustHex(t, vector.Message)
			context := mustHex(t, vector.Context)
			messagePrime, err := formatMessage(message, context, false)
			if err != nil {
				t.Fatalf("format message: %v", err)
			}
			wantSignature := mustHex(t, vector.Signature)
			if len(wantSignature) != SignatureSize {
				t.Fatalf("NIST signature is %d bytes, want %d", len(wantSignature), SignatureSize)
			}

			signature, err := signMessagePrime(&sk, messagePrime, &sk.public.seed)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if !bytes.Equal(signature, wantSignature) {
				t.Fatalf("deterministic signature mismatch at byte %d:\n got %x\nwant %x",
					firstDifference(signature, wantSignature),
					prefix(signature), prefix(wantSignature))
			}
			if !verifyMessagePrime(&sk.public, messagePrime, signature) {
				t.Fatal("the signature this package produced does not verify")
			}
			if !verifyMessagePrime(&sk.public, messagePrime, wantSignature) {
				t.Fatal("the NIST signature does not verify under the NIST public key")
			}
			// The exported API path must agree with the internal one. Only the
			// empty-context vector can be checked against Sign(), because Sign()
			// always uses an empty context; this still proves that the public
			// message formatting feeds the same deterministic signing path.
			if len(context) == 0 {
				apiSignature, err := Sign(sk, message)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if !bytes.Equal(apiSignature, wantSignature) {
					t.Fatalf("Sign() differs from the NIST signature at byte %d",
						firstDifference(apiSignature, wantSignature))
				}
				if !Verify(sk.PublicKey(), message, apiSignature) {
					t.Fatal("Verify() rejected the signature Sign() produced")
				}
			}
		})
	}
}

// TestKATVerify checks the strict Verify path against positive and negative NIST
// sigVer vectors. Negative cases include signatures that are one byte too
// long/short and a same-length invalid signature; all must return false.
func TestKATVerify(t *testing.T) {
	t.Parallel()
	vectors := loadKATVectors(t)
	var positives atomic.Int64
	t.Run("vectors", func(t *testing.T) {
		for _, vector := range vectors.SigVer {
			vector := vector
			t.Run(testName(vector.TgID, vector.TcID), func(t *testing.T) {
				t.Parallel()
				pk, err := UnmarshalPublicKey(mustHex(t, vector.Pk))
				if err != nil {
					t.Fatalf("parse public key vector: %v", err)
				}
				messagePrime, err := formatMessage(mustHex(t, vector.Message), mustHex(t, vector.Context), false)
				if err != nil {
					t.Fatalf("format message: %v", err)
				}
				got := verifyMessagePrime(&pk, messagePrime, mustHex(t, vector.Signature))
				if got != vector.Expected {
					t.Fatalf("verification result = %v, want %v", got, vector.Expected)
				}
				if vector.Expected {
					positives.Add(1)
				}
			})
		}
	})
	if positives.Load() < 2 {
		t.Fatalf("KAT verify set has %d positive vectors, want at least 2", positives.Load())
	}
}

func testName(group, caseID int) string {
	return "tg" + itoa(group) + "_tc" + itoa(caseID)
}

func itoa(value int) string {
	if value == 0 {
		return "0"
	}
	var digits [20]byte
	pos := len(digits)
	for value > 0 {
		pos--
		digits[pos] = byte('0' + value%10)
		value /= 10
	}
	return string(digits[pos:])
}

func firstDifference(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) < len(b) {
		return len(a)
	}
	return len(b)
}

func prefix(b []byte) []byte {
	if len(b) > 16 {
		return b[:16]
	}
	return b
}
