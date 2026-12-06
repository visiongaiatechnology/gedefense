// STATUS: V6.4.0 AP-5
package slhdsa

// Negative-input robustness: Verify must return false (never panic, never a false
// positive) for arbitrary public keys, messages, contexts and signatures. The
// seed corpus contains one valid NIST vector so the fuzz target starts from a
// path that reaches the full verification computation.

import (
	"encoding/json"
	"testing"
)

func FuzzVerify(f *testing.F) {
	var vectors katVectors
	if err := json.Unmarshal(katVectorsJSON, &vectors); err != nil {
		f.Fatalf("decode embedded KAT vectors: %v", err)
	}
	var valid katSigVerVector
	for _, vector := range vectors.SigVer {
		if vector.Expected {
			valid = vector
			break
		}
	}
	if valid.Pk == "" {
		f.Fatal("no positive KAT verification vector for the fuzz seed corpus")
	}
	f.Add(mustHex(f, valid.Pk), mustHex(f, valid.Message), mustHex(f, valid.Context), mustHex(f, valid.Signature))

	// A valid key with truncated, empty and zero signatures: the strict length
	// gate must reject all of them before any expensive computation.
	f.Add(mustHex(f, valid.Pk), mustHex(f, valid.Message), mustHex(f, valid.Context), []byte(nil))
	f.Add(mustHex(f, valid.Pk), []byte(nil), []byte(nil), make([]byte, 16))
	f.Add([]byte(nil), []byte("message"), []byte("context"), make([]byte, SignatureSize))
	// A wrong-length public key must be rejected by the parser, not by Verify.
	f.Add([]byte{0x01}, []byte("message"), []byte("context"), make([]byte, SignatureSize))

	f.Fuzz(func(t *testing.T, pkBytes, message, context, signature []byte) {
		pk, err := UnmarshalPublicKey(pkBytes)
		if err != nil {
			return
		}
		if VerifyContext(pk, message, context, signature) {
			// A positive verdict is only allowed for a correctly sized signature.
			if len(signature) != SignatureSize {
				t.Fatalf("VerifyContext accepted a %d-byte signature (want %d)", len(signature), SignatureSize)
			}
			if len(context) > maxContextLen {
				t.Fatalf("VerifyContext accepted an over-long context (%d bytes)", len(context))
			}
		}
	})
}
