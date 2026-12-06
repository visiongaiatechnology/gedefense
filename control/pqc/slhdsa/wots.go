// STATUS: V6.4.0 AP-5
package slhdsa

// FIPS 205, Section 5: the Winternitz one-time signature scheme WOTS+ used by
// XMSS. For this parameter set the Winternitz parameter is w = 16 (lg_w = 4), so
// one WOTS+ signature is 67 n-byte chains: 64 message nibbles plus 3 checksum
// nibbles.
//
// The base address passed to every function below must already carry the layer,
// tree and key-pair (leaf) address of the WOTS+ key; this file switches only the
// address type and the chain/hash words, which is what FIPS 205 requires.

// wotsChain applies the WOTS+ hash chain to value for steps iterations starting
// at chain index start (FIPS 205, Algorithm 5). The address carries WOTS_HASH
// with the key-pair and chain address set; the hash word is advanced per step.
func wotsChain(x *xof, pkSeed *[n]byte, ad *adrs, value *[n]byte, start, steps uint32) {
	for j := start; j < start+steps; j++ {
		ad.setHash(j)
		x.f(value, pkSeed, ad, value)
	}
}

// wotsDigits converts an n-byte XMSS message into the len_1 message nibbles and
// appends the len_2 checksum nibbles (FIPS 205, Section 5.1). Inputs are
// big-endian nibbles: the high nibble of each message byte comes first.
func wotsDigits(msg *[n]byte) [wotsLen]uint32 {
	var digits [wotsLen]uint32
	checksum := uint32(wotsLen1 * (wotsW - 1))
	for i := 0; i < wotsLen1; i++ {
		shift := uint(4 * (1 - (i & 1)))
		digit := uint32((msg[i/2] >> shift) & (wotsW - 1))
		digits[i] = digit
		checksum -= digit
	}
	// len_2 = 3 checksum nibbles, most significant first.
	for i := 0; i < wotsLen2; i++ {
		digits[wotsLen1+i] = (checksum >> uint(4*(wotsLen2-1-i))) & (wotsW - 1)
	}
	return digits
}

// wotsPKGen computes the WOTS+ public key of one leaf (FIPS 205, Algorithm 6):
// chain every secret value to the end and compress the 67 chain endpoints with
// T_len.
func wotsPKGen(x *xof, pkSeed, skSeed *[n]byte, base *adrs, out *[n]byte) {
	prfAdrs := *base
	prfAdrs.setType(adrsWotsPrf)
	prfAdrs.setKeyPair(base.keyPair())

	hashAdrs := *base
	hashAdrs.setType(adrsWotsHash)
	hashAdrs.setKeyPair(base.keyPair())

	var pkValues [wotsLen][n]byte
	for i := 0; i < wotsLen; i++ {
		prfAdrs.setChain(uint32(i))
		x.prf(&pkValues[i], pkSeed, &prfAdrs, skSeed)

		hashAdrs.setChain(uint32(i))
		wotsChain(x, pkSeed, &hashAdrs, &pkValues[i], 0, wotsW-1)
	}

	pkAdrs := *base
	pkAdrs.setType(adrsWotsPk)
	pkAdrs.setKeyPair(base.keyPair())
	x.tStart(pkSeed, &pkAdrs)
	for i := 0; i < wotsLen; i++ {
		x.tWrite(pkValues[i][:])
	}
	x.tFinish(out)
}

// wotsSign produces one WOTS+ signature (FIPS 205, Algorithm 7). sig must be
// exactly wotsSigSize bytes; the caller owns the buffer.
func wotsSign(x *xof, pkSeed, skSeed *[n]byte, msg *[n]byte, base *adrs, sig []byte) {
	digits := wotsDigits(msg)

	prfAdrs := *base
	prfAdrs.setType(adrsWotsPrf)
	prfAdrs.setKeyPair(base.keyPair())

	hashAdrs := *base
	hashAdrs.setType(adrsWotsHash)
	hashAdrs.setKeyPair(base.keyPair())

	for i := 0; i < wotsLen; i++ {
		prfAdrs.setChain(uint32(i))
		var value [n]byte
		x.prf(&value, pkSeed, &prfAdrs, skSeed)

		hashAdrs.setChain(uint32(i))
		wotsChain(x, pkSeed, &hashAdrs, &value, 0, digits[i])
		copy(sig[i*n:(i+1)*n], value[:])
	}
}

// wotsPKFromSig recomputes the WOTS+ public key from a signature (FIPS 205,
// Algorithm 8). It is the verification-side counterpart of wotsSign; sig must be
// exactly wotsSigSize bytes.
func wotsPKFromSig(x *xof, pkSeed *[n]byte, msg *[n]byte, sig []byte, base *adrs, out *[n]byte) {
	digits := wotsDigits(msg)

	hashAdrs := *base
	hashAdrs.setType(adrsWotsHash)
	hashAdrs.setKeyPair(base.keyPair())

	var pkValues [wotsLen][n]byte
	for i := 0; i < wotsLen; i++ {
		copy(pkValues[i][:], sig[i*n:(i+1)*n])
		hashAdrs.setChain(uint32(i))
		wotsChain(x, pkSeed, &hashAdrs, &pkValues[i], digits[i], wotsW-1-digits[i])
	}

	pkAdrs := *base
	pkAdrs.setType(adrsWotsPk)
	pkAdrs.setKeyPair(base.keyPair())
	x.tStart(pkSeed, &pkAdrs)
	for i := 0; i < wotsLen; i++ {
		x.tWrite(pkValues[i][:])
	}
	x.tFinish(out)
}
