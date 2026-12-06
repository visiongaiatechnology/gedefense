// STATUS: V6.4.0 AP-5
package slhdsa

// Benchmarks. Sign is intentionally expensive (SLH-DSA-256s, see doc.go); run it
// with a bounded iteration count, for example:
//
//	go test ./pqc/slhdsa/ -run '^$' -bench . -benchtime=1x

import "testing"

func BenchmarkVerify(b *testing.B) {
	vectors := loadKATVectors(b)
	var vector katSigVerVector
	for _, candidate := range vectors.SigVer {
		if candidate.Expected {
			vector = candidate
			break
		}
	}
	if vector.Pk == "" {
		b.Fatal("no positive KAT verification vector")
	}
	pk, err := UnmarshalPublicKey(mustHex(b, vector.Pk))
	if err != nil {
		b.Fatalf("parse public key: %v", err)
	}
	signature := mustHex(b, vector.Signature)
	messagePrime, err := formatMessage(mustHex(b, vector.Message), mustHex(b, vector.Context), false)
	if err != nil {
		b.Fatalf("format message: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !verifyMessagePrime(&pk, messagePrime, signature) {
			b.Fatal("NIST vector failed to verify")
		}
	}
}

func BenchmarkSign(b *testing.B) {
	sk := fixtureKey(b)
	message := []byte("benchmark message for SLH-DSA-SHAKE-256s")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		signature, err := Sign(sk, message)
		if err != nil {
			b.Fatalf("Sign: %v", err)
		}
		if len(signature) != SignatureSize {
			b.Fatalf("signature size = %d, want %d", len(signature), SignatureSize)
		}
	}
}
