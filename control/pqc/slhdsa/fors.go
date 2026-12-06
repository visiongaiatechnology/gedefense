// STATUS: V6.4.0 AP-5
package slhdsa

import "math/bits"

// FIPS 205, Section 8: the Forest Of Random Subsets (FORS) few-time signature
// scheme. The H_msg digest selects one leaf per FORS tree; the signature reveals
// that leaf's secret value plus the authentication path to the tree root, and the
// k roots are compressed into the FORS public key with T_k.
//
// The base address passed to these functions must already carry the tree address
// and the key-pair (leaf) address of the hypertree leaf; layer address is zero for
// FORS as specified in FIPS 205, Section 9.2.

const (
	// forsTreeLeaves is the number of leaves of one FORS tree (2^a).
	forsTreeLeaves = 1 << a
	// forsTreeNodes is the size of the heap-indexed scratch array holding one
	// complete FORS tree; index 0 is unused and the root is at index 1.
	forsTreeNodes = 2 * forsTreeLeaves
	// forsSignatureEntry is the signature size of one FORS tree:
	// n-byte secret value followed by the a authentication nodes.
	forsSignatureEntry = n + a*n
	// treeScratchNodes bounds the reusable tree scratch. It is sized for the
	// largest tree (FORS); XMSS uses the same scratch sequentially.
	treeScratchNodes = forsTreeNodes
)

// forsSign signs md with one FORS private key per tree and returns the FORS public
// key (FIPS 205, Algorithm 16). sig must be exactly forsSigSize bytes; nodes is
// workspace of at least forsTreeNodes entries.
func forsSign(x *xof, pkSeed, skSeed *[n]byte, md []byte, base *adrs, sig []byte, nodes [][n]byte) (pk [n]byte) {
	indices := forsIndices(md)

	prfAdrs := *base
	prfAdrs.setType(adrsForsPrf)
	prfAdrs.setKeyPair(base.keyPair())

	treeAdrs := *base
	treeAdrs.setType(adrsForsTree)
	treeAdrs.setKeyPair(base.keyPair())

	var roots [k][n]byte
	for i := 0; i < k; i++ {
		selected := indices[i]

		// Leaves: F(PK.seed, ADRS(FORS_TREE, height 0, leaf), SK) where SK is the
		// PRF output of the leaf. The selected leaf's secret value is revealed by
		// the signature instead of its hash.
		var selectedSK [n]byte
		for leaf := 0; leaf < forsTreeLeaves; leaf++ {
			global := uint32(i)<<a + uint32(leaf)
			prfAdrs.setTreeIndex(global)
			var sk [n]byte
			x.prf(&sk, pkSeed, &prfAdrs, skSeed)
			if leaf == int(selected) {
				selectedSK = sk
			}
			treeAdrs.setTreeHeight(0)
			treeAdrs.setTreeIndex(global)
			x.f(&nodes[forsTreeLeaves+leaf], pkSeed, &treeAdrs, &sk)
		}

		// Internal nodes, bottom-up. The heap stores the tree root at index 1, so a
		// node at heap index idx sits depth=floor(log2(idx)) levels below the root:
		// its forest-wide index at height a-depth is i*2^depth + (idx-2^depth).
		for idx := forsTreeLeaves - 1; idx >= 1; idx-- {
			depth := bits.Len(uint(idx)) - 1
			local := uint32(idx) - (uint32(1) << depth)
			global := uint32(i)<<depth + local
			treeAdrs.setTreeHeight(a - uint32(depth))
			treeAdrs.setTreeIndex(global)
			x.h(&nodes[idx], pkSeed, &treeAdrs, &nodes[2*idx], &nodes[2*idx+1])
		}

		roots[i] = nodes[1]

		// Signature: SK of the selected leaf, then the authentication path from the
		// leaf level upwards.
		entry := sig[i*forsSignatureEntry : (i+1)*forsSignatureEntry]
		copy(entry[:n], selectedSK[:])
		heapIndex := forsTreeLeaves + int(selected)
		for level := 0; level < a; level++ {
			copy(entry[n+level*n:n+(level+1)*n], nodes[heapIndex^1][:])
			heapIndex >>= 1
		}
	}

	// FORS public key: T_k over the k tree roots.
	rootsAdrs := *base
	rootsAdrs.setType(adrsForsRoots)
	rootsAdrs.setKeyPair(base.keyPair())
	x.tStart(pkSeed, &rootsAdrs)
	for i := 0; i < k; i++ {
		x.tWrite(roots[i][:])
	}
	x.tFinish(&pk)
	return pk
}

// forsPKFromSig recomputes the FORS public key from a signature (FIPS 205,
// Algorithm 17). It is the verification-side counterpart of forsSign; sig must be
// exactly forsSigSize bytes.
func forsPKFromSig(x *xof, pkSeed *[n]byte, md []byte, sig []byte, base *adrs) (pk [n]byte) {
	indices := forsIndices(md)

	treeAdrs := *base
	treeAdrs.setType(adrsForsTree)
	treeAdrs.setKeyPair(base.keyPair())

	var roots [k][n]byte
	var node [n]byte
	var authNode [n]byte
	for i := 0; i < k; i++ {
		entry := sig[i*forsSignatureEntry : (i+1)*forsSignatureEntry]

		// Recompute the leaf hash from the revealed secret value.
		treeIndex := uint32(i)<<a + indices[i]
		treeAdrs.setTreeHeight(0)
		treeAdrs.setTreeIndex(treeIndex)
		copy(authNode[:], entry[:n])
		x.f(&node, pkSeed, &treeAdrs, &authNode)

		// Climb the authentication path. The tree index is forest-wide, matching
		// the address calculation in forsSign.
		for level := 0; level < a; level++ {
			copy(authNode[:], entry[n+level*n:n+(level+1)*n])
			parentIndex := treeIndex >> 1
			if (indices[i]>>uint(level))&1 != 0 {
				parentIndex = (treeIndex - 1) >> 1
			}
			treeAdrs.setTreeHeight(uint32(level + 1))
			treeAdrs.setTreeIndex(parentIndex)
			if (indices[i]>>uint(level))&1 == 0 {
				x.h(&node, pkSeed, &treeAdrs, &node, &authNode)
			} else {
				x.h(&node, pkSeed, &treeAdrs, &authNode, &node)
			}
			treeIndex = parentIndex
		}
		roots[i] = node
	}

	rootsAdrs := *base
	rootsAdrs.setType(adrsForsRoots)
	rootsAdrs.setKeyPair(base.keyPair())
	x.tStart(pkSeed, &rootsAdrs)
	for i := 0; i < k; i++ {
		x.tWrite(roots[i][:])
	}
	x.tFinish(&pk)
	return pk
}
