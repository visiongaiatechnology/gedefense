// STATUS: V6.4.0 AP-5
package slhdsa

import "encoding/binary"

// FIPS 205, Section 4.2: uncompressed 32-byte address for SHAKE-based parameter
// sets (the SHA2-based sets use a 22-byte compressed address; this package only
// implements SLH-DSA-SHAKE-256s, so only the uncompressed form is needed).
//
// Layout:
//
//	[0:4]   layer address
//	[4:16]  tree address (96-bit big-endian; h-h' = 56 bits are used)
//	[16:20] type
//	[20:32] three 32-bit words whose meaning depends on the type
type adrs [32]byte

// Address types from FIPS 205, Table 1 / Section 4.2.
const (
	adrsWotsHash = iota
	adrsWotsPk
	adrsTree
	adrsForsTree
	adrsForsRoots
	adrsWotsPrf
	adrsForsPrf
)

// setLayer sets the layer address.
func (ad *adrs) setLayer(layer uint32) {
	binary.BigEndian.PutUint32(ad[0:4], layer)
}

// setTree sets the tree address as a 96-bit big-endian value. This parameter set
// uses at most h-h' = 56 bits, which fit into a uint64; the upper bytes stay zero.
func (ad *adrs) setTree(tree uint64) {
	clear(ad[4:16])
	binary.BigEndian.PutUint64(ad[8:16], tree)
}

// setType sets the address type and clears the three type-specific words. Every
// caller must set the words it uses after calling setType; stale words would
// change the hash input and break FIPS 205 conformance.
func (ad *adrs) setType(addrType uint32) {
	binary.BigEndian.PutUint32(ad[16:20], addrType)
	clear(ad[20:32])
}

// setKeyPair sets the key pair address (word 1).
func (ad *adrs) setKeyPair(keyPair uint32) {
	binary.BigEndian.PutUint32(ad[20:24], keyPair)
}

// keyPair returns the key pair address (word 1).
func (ad *adrs) keyPair() uint32 {
	return binary.BigEndian.Uint32(ad[20:24])
}

// setChain sets the WOTS+ chain address (word 2 of WOTS_HASH/WOTS_PRF).
func (ad *adrs) setChain(chain uint32) {
	binary.BigEndian.PutUint32(ad[24:28], chain)
}

// setHash sets the WOTS+ hash address (word 3 of WOTS_HASH/WOTS_PRF).
func (ad *adrs) setHash(hash uint32) {
	binary.BigEndian.PutUint32(ad[28:32], hash)
}

// setTreeHeight sets the tree height (word 2 of TREE/FORS_TREE).
func (ad *adrs) setTreeHeight(height uint32) {
	binary.BigEndian.PutUint32(ad[24:28], height)
}

// setTreeIndex sets the tree index (word 3 of TREE/FORS_TREE/FORS_PRF).
func (ad *adrs) setTreeIndex(index uint32) {
	binary.BigEndian.PutUint32(ad[28:32], index)
}
