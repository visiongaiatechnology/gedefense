// Package slhdsa implements the FIPS 205 stateless hash-based signature scheme
// SLH-DSA for the single parameter set SLH-DSA-SHAKE-256s. It exists for the
// offline/root dual signature of GeDefense (AP 5) and is deliberately free of
// external dependencies: only the Go standard library is used, in particular
// crypto/sha3 for the SHAKE256 instantiation.
//
// # Parameter set
//
// FIPS 205, Table 2 (SLH-DSA-SHAKE-256s), NIST security category 5:
//
//	n=32  h=64  d=8  h'=8  a=14  k=22  m=47  lg_w=4  w=16
//	public key 64 B, private key 128 B, signature 29792 B
//
// The parameter sets of FIPS 205 are easy to mix up: SLH-DSA-SHAKE-256f uses
// h=68, d=17, h'=4, a=9, k=35, m=49. The values above are the "256s" set and are
// pinned by compile-time checks in params.go as well as by the NIST ACVP key
// generation, signature generation and verification vectors in kat_test.go.
//
// # API
//
//	GenerateKey(random)          -> (PrivateKey, PublicKey, error)
//	Sign(sk, msg)                -> deterministic pure signature (OptRand = PK.seed)
//	SignRandomized(sk, msg, rnd) -> hedged pure signature with an n-byte OptRand
//	Verify(pk, msg, sig)         -> bool
//
// SignContext/VerifyContext expose the FIPS 205 context string (at most 255
// bytes) for domain separation. All keys and signatures have fixed sizes, are
// serialized as the plain FIPS 205 byte strings (PK.seed||PK.root,
// SK.seed||SK.prf||PK.seed||PK.root) and are parsed strictly: a wrong length is
// rejected, never padded or truncated.
//
// # Correctness evidence
//
// The implementation is verified byte-for-byte against NIST ACVP-Server test
// vectors for SLH-DSA-SHAKE-256s: three key generation vectors (sk and pk exact),
// three deterministic signature generation vectors (signature exact) and five
// signature verification vectors (two valid, three negative including
// over/under-length signatures). The upstream files, their SHA-256 digests and
// the extracted subset are documented in kat_test.go and testdata/vectors.json.
// The standard reference is FIPS 205, DOI 10.6028/NIST.FIPS.205; the test
// vectors come from https://github.com/usnistgov/ACVP-Server.
//
// # Security properties and limitations
//
// SLH-DSA is an EUF-CMA-secure, stateless signature scheme; the implementation
// is deterministic by default and does not need per-signature state, so a cloned
// or restored private key cannot produce a catastrophic key reuse the way a
// stateful hash-based scheme can.
//
// This implementation is not hardened against microarchitectural side channels
// and makes no constant-time claim. All WOTS+ chain lengths, FORS tree indices
// and XMSS traversal positions are derived from public values (the message, the
// digest and the randomizer), never from SK.seed/SK.prf, but the secret seeds are
// hashed in variable-time SHAKE256 and the code does not zeroize secret
// material. Verification handles public data only and is therefore
// timing-insensitive by design; for signing, treat local timing side-channel
// access as out of scope unless reviewed separately.
//
// The package is not wired into a production path yet; AP 5 integrates it into
// the offline/root dual signature after this standalone validation.
//
// # Performance
//
// Measured on the development host (Go 1.27.4, linux/amd64, single core):
// Sign about 1.8 s per signature, Verify about 3 ms. SLH-DSA-256s signing is
// inherently expensive (FORS trees with 2^14 leaves plus eight XMSS layers); the
// cost model is dominated by about 2.2 million SHAKE256 calls, which is why the
// 1 MiB tree scratch is reused sequentially between FORS and the hypertree.
package slhdsa

// STATUS: V6.4.0 AP-5
