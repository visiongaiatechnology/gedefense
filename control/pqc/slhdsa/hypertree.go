// STATUS: V6.4.0 AP-5
package slhdsa

import (
	"crypto/subtle"
	"math/bits"
)

// FIPS 205, Sections 6 and 7: XMSS signatures (a WOTS+ key pair per leaf of a
// Merkle tree) and the hypertree that chains d XMSS layers. The hypertree signs
// the FORS public key in layer 0 and each layer's root in the layers above it.
//
// The XMSS address carries layer and tree address; the key-pair word is the leaf
// index inside that XMSS tree and the TREE-type words are the local node height
// and index, exactly as specified in FIPS 205, Section 6.

const (
	// xmssLeaves is the number of leaves of one XMSS tree (2^h').
	xmssLeaves = 1 << hPrime
	// xmssTreeNodes is the heap-indexed scratch size of one XMSS tree; index 0 is
	// unused and the root is at index 1.
	xmssTreeNodes = 2 * xmssLeaves
)

// buildXMSSTree computes the root of the XMSS tree at (layer, tree) and leaves its
// heap-indexed nodes in nodes[1:2*xmssLeaves]. nodes must be at least
// xmssTreeNodes entries long.
func buildXMSSTree(x *xof, pkSeed, skSeed *[n]byte, layer uint32, tree uint64, nodes [][n]byte) (root [n]byte) {
	base := adrs{}
	base.setLayer(layer)
	base.setTree(tree)

	// Leaves: WOTS+ public keys of all 2^h' leaves.
	leafAdrs := base
	leafAdrs.setType(adrsWotsHash)
	for leaf := 0; leaf < xmssLeaves; leaf++ {
		leafAdrs.setKeyPair(uint32(leaf))
		wotsPKGen(x, pkSeed, skSeed, &leafAdrs, &nodes[xmssLeaves+leaf])
	}

	// Internal nodes, bottom-up. The XMSS TREE address uses the local node index
	// within this tree, not a hypertree-wide index. The heap stores the root at
	// index 1, so a node at heap index idx sits floor(log2(idx)) levels below the
	// root: its height is h'-depth and its local index is idx-2^depth.
	treeAdrs := base
	treeAdrs.setType(adrsTree)
	for idx := xmssLeaves - 1; idx >= 1; idx-- {
		depth := bits.Len(uint(idx)) - 1
		local := uint32(idx) - (uint32(1) << depth)
		treeAdrs.setTreeHeight(hPrime - uint32(depth))
		treeAdrs.setTreeIndex(local)
		x.h(&nodes[idx], pkSeed, &treeAdrs, &nodes[2*idx], &nodes[2*idx+1])
	}
	root = nodes[1]
	return root
}

// xmssSign builds the XMSS tree at (layer, tree), signs msg with the WOTS+ key of
// leaf idx and writes the XMSS signature (WOTS+ signature followed by the h'
// authentication nodes) to sig. It returns the XMSS root.
func xmssSign(x *xof, pkSeed, skSeed *[n]byte, msg *[n]byte, idx uint32, layer uint32, tree uint64, sig []byte, nodes [][n]byte) (root [n]byte) {
	root = buildXMSSTree(x, pkSeed, skSeed, layer, tree, nodes)

	base := adrs{}
	base.setLayer(layer)
	base.setTree(tree)

	wotsAdrs := base
	wotsAdrs.setType(adrsWotsHash)
	wotsAdrs.setKeyPair(idx)
	wotsSign(x, pkSeed, skSeed, msg, &wotsAdrs, sig[:wotsSigSize])

	heapIndex := xmssLeaves + int(idx)
	for level := 0; level < hPrime; level++ {
		copy(sig[wotsSigSize+level*n:wotsSigSize+(level+1)*n], nodes[heapIndex^1][:])
		heapIndex >>= 1
	}
	return root
}

// xmssPKFromSig recomputes the XMSS root from one XMSS signature (FIPS 205,
// Algorithm 11). sig must be exactly xmssSigSize bytes.
func xmssPKFromSig(x *xof, pkSeed *[n]byte, msg *[n]byte, idx uint32, layer uint32, tree uint64, sig []byte) (root [n]byte) {
	base := adrs{}
	base.setLayer(layer)
	base.setTree(tree)

	wotsAdrs := base
	wotsAdrs.setType(adrsWotsHash)
	wotsAdrs.setKeyPair(idx)
	var node [n]byte
	wotsPKFromSig(x, pkSeed, msg, sig[:wotsSigSize], &wotsAdrs, &node)

	treeAdrs := base
	treeAdrs.setType(adrsTree)

	var authNode [n]byte
	treeIndex := idx
	for level := 0; level < hPrime; level++ {
		copy(authNode[:], sig[wotsSigSize+level*n:wotsSigSize+(level+1)*n])
		parentIndex := treeIndex >> 1
		if (idx>>uint(level))&1 != 0 {
			parentIndex = (treeIndex - 1) >> 1
		}
		treeAdrs.setTreeHeight(uint32(level + 1))
		treeAdrs.setTreeIndex(parentIndex)
		if (idx>>uint(level))&1 == 0 {
			x.h(&node, pkSeed, &treeAdrs, &node, &authNode)
		} else {
			x.h(&node, pkSeed, &treeAdrs, &authNode, &node)
		}
		treeIndex = parentIndex
	}
	root = node
	return root
}

// htSign signs the FORS public key with the d-layer hypertree (FIPS 205,
// Algorithm 12) and writes d XMSS signatures to sig. nodes is tree scratch.
func htSign(x *xof, pkSeed, skSeed *[n]byte, forsPK *[n]byte, treeIdx uint64, leafIdx uint32, sig []byte, nodes [][n]byte) {
	msg := *forsPK
	idxLeaf := leafIdx

	xmssSign(x, pkSeed, skSeed, &msg, idxLeaf, 0, treeIdx, sig[:xmssSigSize], nodes)

	for layer := uint32(1); layer < d; layer++ {
		// Root of the layer just signed, computed from its signature exactly like a
		// verifier does.
		prev := sig[(layer-1)*xmssSigSize : layer*xmssSigSize]
		root := xmssPKFromSig(x, pkSeed, &msg, idxLeaf, layer-1, treeIdx, prev)

		// The next leaf index is the low h' bits of the hypertree index; the index
		// itself moves up by h' bits per layer.
		idxLeaf = uint32(treeIdx) & (xmssLeaves - 1)
		treeIdx >>= hPrime
		msg = root
		xmssSign(x, pkSeed, skSeed, &msg, idxLeaf, layer, treeIdx, sig[layer*xmssSigSize:(layer+1)*xmssSigSize], nodes)
	}
}

// htVerify verifies the d-layer hypertree signature and reports whether the final
// root matches pkRoot (FIPS 205, Algorithm 13). sig must be exactly htSigSize
// bytes.
func htVerify(x *xof, pkSeed, pkRoot *[n]byte, forsPK *[n]byte, treeIdx uint64, leafIdx uint32, sig []byte) bool {
	msg := *forsPK
	idxLeaf := leafIdx

	node := xmssPKFromSig(x, pkSeed, &msg, idxLeaf, 0, treeIdx, sig[:xmssSigSize])
	for layer := uint32(1); layer < d; layer++ {
		idxLeaf = uint32(treeIdx) & (xmssLeaves - 1)
		treeIdx >>= hPrime
		msg = node
		node = xmssPKFromSig(x, pkSeed, &msg, idxLeaf, layer, treeIdx, sig[layer*xmssSigSize:(layer+1)*xmssSigSize])
	}
	return subtle.ConstantTimeCompare(node[:], pkRoot[:]) == 1
}
