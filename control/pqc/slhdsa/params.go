// STATUS: V6.4.0 AP-5
package slhdsa

// FIPS 205 parameter set "SLH-DSA-SHAKE-256s".
//
// The values below are Table 2 of FIPS 205 for the only parameter set this
// package implements. The task brief that commissioned this package listed
// h=68/d=17/h'=4/k=35, which are the SLH-DSA-*-256f values mixed with a=14/k=35;
// those values are inconsistent with the 29792-byte signature of
// SLH-DSA-SHAKE-256s and with the NIST ACVP vectors this package is tested
// against. The FIPS 205 Table 2 values are used here and are pinned by the
// compile-time size checks below.
const (
	// ParameterSet is the FIPS 205 name of the implemented parameter set.
	ParameterSet = "SLH-DSA-SHAKE-256s"

	// SecurityCategory is the NIST security category of this parameter set.
	SecurityCategory = 5

	// n is the security parameter: the byte length of a hash output, of the
	// WOTS+ message and of one FORS secret/key value.
	n = 32
	// h is the total hypertree height.
	h = 64
	// d is the number of XMSS layers of the hypertree.
	d = 8
	// hPrime is the height of one XMSS tree (h/d).
	hPrime = h / d
	// a is the height of one FORS tree.
	a = 14
	// k is the number of FORS trees.
	k = 22
	// m is the length in bytes of the H_msg digest.
	m = 47
	// lgW is log2(w) of the WOTS+ Winternitz parameter, w = 16.
	lgW = 4
)

// WOTS+ (FIPS 205 Section 5) constants. len_1 = 2n nibbles for an n-byte
// message, len_2 = 3 checksum nibbles for w = 16, so one WOTS+ key pair is
// len = 67 n-byte chains.
const (
	wotsW    = 1 << lgW // 16
	wotsLen1 = 2 * n    // 64
	wotsLen2 = 3
	wotsLen  = wotsLen1 + wotsLen2
)

// Derived FIPS 205 sizes.
const (
	// SeedSize is the number of random bytes GenerateKey consumes:
	// SK.seed || SK.prf || PK.seed.
	SeedSize = 3 * n
	// PublicKeySize is len(PK.seed || PK.root).
	PublicKeySize = 2 * n
	// PrivateKeySize is len(SK.seed || SK.prf || PK.seed || PK.root).
	PrivateKeySize = 4 * n

	wotsSigSize = wotsLen * n

	// forsMessageBytes is l_1 = ceil(k*a/8): the first l_1 digest bytes carry
	// the k FORS indices of a bits each.
	forsMessageBytes = (k*a + 7) / 8
	forsSigSize      = k * (n + a*n)

	xmssAuthPathSize = hPrime * n
	xmssSigSize      = wotsSigSize + xmssAuthPathSize
	htSigSize        = d * xmssSigSize

	// SignatureSize is the exact FIPS 205 signature length: R || FORS || HT.
	SignatureSize = n + forsSigSize + htSigSize

	// treeIndexBytes is l_2 = ceil((h-h')/8): the number of digest bytes that
	// encode the hypertree index.
	treeIndexBytes = (h - hPrime + 7) / 8
	// leafIndexBytes is l_3 = ceil(h'/8): the number of digest bytes that encode
	// the leaf index of the first XMSS layer.
	leafIndexBytes = (hPrime + 7) / 8
	// digestBytes must equal m: l_1 + l_2 + l_3 = 47 for this parameter set.
	digestBytes = forsMessageBytes + treeIndexBytes + leafIndexBytes
)

// Compile-time checks against FIPS 205 Table 2.
var (
	_ = [1]struct{}{}[SignatureSize-29792]
	_ = [1]struct{}{}[PublicKeySize-64]
	_ = [1]struct{}{}[PrivateKeySize-128]
	_ = [1]struct{}{}[digestBytes-m]
	_ = [1]struct{}{}[wotsSigSize-2144]
	_ = [1]struct{}{}[forsSigSize-10560]
	_ = [1]struct{}{}[htSigSize-19200]
)

// messageDigest is the decoded H_msg digest: the FORS message digest md, the
// hypertree index and the leaf index of the first XMSS layer.
type messageDigest struct {
	md      []byte // first forsMessageBytes bytes of the digest
	treeIdx uint64 // h-h' bit hypertree index
	leafIdx uint32 // h' bit leaf index of layer 0
}

// parseMessageDigest splits the m-byte H_msg output as specified in FIPS 205,
// Section 9.2 (Algorithm 16): md = digest[0:l_1], idx_tree and idx_leaf follow
// big-endian and are truncated to (h-h') and h' bits respectively.
func parseMessageDigest(digest []byte) messageDigest {
	if len(digest) < digestBytes {
		return messageDigest{}
	}
	treeStart := forsMessageBytes
	leafStart := treeStart + treeIndexBytes
	return messageDigest{
		md:      digest[:forsMessageBytes],
		treeIdx: beUint(digest[treeStart:leafStart]) & ((uint64(1) << (h - hPrime)) - 1),
		leafIdx: uint32(beUint(digest[leafStart:digestBytes])) & ((1 << hPrime) - 1),
	}
}

// beUint reads up to eight bytes as a big-endian unsigned integer.
func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

// forsIndices extracts the k FORS indices of a bits each from the digest
// message md (FIPS 205 Algorithm 16). The bits are consumed most significant
// first; the remaining bits of md are ignored. A too-short md yields an all-zero
// index set instead of an out-of-bounds read; production callers always pass the
// l_1 bytes carved out by parseMessageDigest.
func forsIndices(md []byte) [k]uint32 {
	var indices [k]uint32
	if len(md) < forsMessageBytes {
		return indices
	}
	bitPos := 0
	for i := 0; i < k; i++ {
		var index uint32
		for b := 0; b < a; b++ {
			byteIndex := bitPos >> 3
			bit := uint(7 - (bitPos & 7))
			index = index<<1 | uint32((md[byteIndex]>>bit)&1)
			bitPos++
		}
		indices[i] = index
	}
	return indices
}
