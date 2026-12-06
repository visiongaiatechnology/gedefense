// STATUS: V6.4.0 AP-5
package slhdsa

import "crypto/sha3"

// FIPS 205, Section 11.1: the SHAKE-based instantiations of the SLH-DSA hash
// functions. Every function is a plain SHAKE256 call over the concatenation of
// its inputs; there is no additional domain separator, as specified for the
// SHAKE parameter sets. (The SHA2-based sets use padded prefix blocks and MGF1
// instead; this package does not implement them.)
//
//	PRF(PK.seed, SK.seed, ADRS)      = SHAKE256(PK.seed || ADRS || SK.seed, n)
//	F(PK.seed, ADRS, M1)             = SHAKE256(PK.seed || ADRS || M1, n)
//	H(PK.seed, ADRS, M2)             = SHAKE256(PK.seed || ADRS || M2, n)
//	T_l(PK.seed, ADRS, M)            = SHAKE256(PK.seed || ADRS || M, n)
//	PRF_msg(SK.prf, OptRand, M)      = SHAKE256(SK.prf || OptRand || M, n)
//	H_msg(R, PK.seed, PK.root, M)    = SHAKE256(R || PK.seed || PK.root || M, m)
type xof struct {
	state *sha3.SHAKE
	// broken records an impossible XOF failure (crypto/sha3 only fails for a
	// nil/invalid receiver, and a reset SHAKE256 always absorbs and squeezes the
	// requested length). Callers turn it into a returned error instead of
	// emitting a signature or a verification verdict derived from zero bytes.
	broken bool
}

// newXOF returns a reusable SHAKE256 instance.
func newXOF() *xof {
	return &xof{state: sha3.NewSHAKE256()}
}

// reset starts a new absorption phase. It must be called before every hash
// function; crypto/sha3 panics on Write after Read, and a silent reuse would
// produce non-FIPS output.
func (x *xof) reset() {
	x.state.Reset()
}

// absorb writes one part of the hash input.
func (x *xof) absorb(part []byte) {
	if len(part) == 0 {
		return
	}
	if written, err := x.state.Write(part); err != nil || written != len(part) {
		x.broken = true
	}
}

// squeeze reads the requested output length.
func (x *xof) squeeze(out []byte) {
	if len(out) == 0 {
		return
	}
	if read, err := x.state.Read(out); err != nil || read != len(out) {
		clear(out)
		x.broken = true
	}
}

// prf implements PRF(PK.seed, SK.seed, ADRS).
func (x *xof) prf(out, pkSeed *[n]byte, ad *adrs, skSeed *[n]byte) {
	x.reset()
	x.absorb(pkSeed[:])
	x.absorb(ad[:])
	x.absorb(skSeed[:])
	x.squeeze(out[:])
}

// f implements F(PK.seed, ADRS, M1).
func (x *xof) f(out, pkSeed *[n]byte, ad *adrs, msg *[n]byte) {
	x.reset()
	x.absorb(pkSeed[:])
	x.absorb(ad[:])
	x.absorb(msg[:])
	x.squeeze(out[:])
}

// h implements H(PK.seed, ADRS, M2), with M2 = left || right.
func (x *xof) h(out, pkSeed *[n]byte, ad *adrs, left, right *[n]byte) {
	x.reset()
	x.absorb(pkSeed[:])
	x.absorb(ad[:])
	x.absorb(left[:])
	x.absorb(right[:])
	x.squeeze(out[:])
}

// prfMsg implements PRF_msg(SK.prf, OptRand, M).
func (x *xof) prfMsg(out, skPrf, optRand *[n]byte, messagePrime []byte) {
	x.reset()
	x.absorb(skPrf[:])
	x.absorb(optRand[:])
	x.absorb(messagePrime)
	x.squeeze(out[:])
}

// hMsg implements H_msg(R, PK.seed, PK.root, M) and writes its m-byte output.
func (x *xof) hMsg(out []byte, r, pkSeed, pkRoot *[n]byte, messagePrime []byte) {
	x.reset()
	x.absorb(r[:])
	x.absorb(pkSeed[:])
	x.absorb(pkRoot[:])
	x.absorb(messagePrime)
	x.squeeze(out)
}

// tStart begins T_l(PK.seed, ADRS, M); the caller appends M with tWrite and
// finishes with tFinish. Streaming avoids concatenating the WOTS+ public-key
// values and the FORS roots into one buffer per hash.
func (x *xof) tStart(pkSeed *[n]byte, ad *adrs) {
	x.reset()
	x.absorb(pkSeed[:])
	x.absorb(ad[:])
}

// tWrite appends one part of M to the running T_l hash.
func (x *xof) tWrite(part []byte) {
	x.absorb(part)
}

// tFinish squeezes the n-byte T_l output.
func (x *xof) tFinish(out *[n]byte) {
	x.squeeze(out[:])
}
