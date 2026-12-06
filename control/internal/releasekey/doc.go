// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

// Package releasekey implements the deterministic GeDefense release-root key
// derivation shared by the offline release tooling (scripts/release-tool.py)
// and the Go root-of-trust signer (control/cmd/vgt-release-sign).
//
// The KDF is fixed and versioned; it is NOT a general-purpose password hash
// configuration knob:
//
//	DOMAIN  = "VGT-RELEASE-ROOT-KEY-DERIVE-V1\n"
//	salt    = SHA-512(DOMAIN || "scrypt-salt-v1")
//	IKM     = scrypt(password, salt, N=2^15, r=8, p=1, dkLen=64)   (RFC 7914)
//	subkey  = HKDF-SHA-512(secret=IKM, salt=DOMAIN,
//	                       info=DOMAIN || purpose || 0x00 || u32be(index), L)
//
// Purposes: ed25519-release-v1 (L=32), mldsa87-release-v1 (L=32),
// slhdsa-shake256s-release-v1 (L=128). The Python stdlib path (hashlib.scrypt)
// implements the same construction; cross-language tests pin the same public
// (never private) fixtures.
//
// Security: master input and derived private seeds stay in memory unless the
// caller explicitly writes them; this package never logs or serializes private
// material. SQLite-style per-process concurrency: functions are pure and safe
// for concurrent use.
package releasekey

const (
	// Domain is the versioned KDF domain separator (trailing newline included).
	Domain = "VGT-RELEASE-ROOT-KEY-DERIVE-V1\n"
	// ScryptSaltLabel is concatenated with Domain before the SHA-512 salt hash.
	ScryptSaltLabel = "scrypt-salt-v1"

	// ScryptN, ScryptR, ScryptP and ScryptKeyLen are the fixed RFC 7914 cost
	// parameters. Changing any of them is a new Domain version, not a tweak.
	ScryptN      = 1 << 15
	ScryptR      = 8
	ScryptP      = 1
	ScryptKeyLen = 64
	// MasterMinBytes/MasterMaxBytes bound one master input/passphrase.
	MasterMinBytes = 1
	MasterMaxBytes = 4096
)

// Derivation purposes (wire contract with scripts/release-tool.py).
const (
	PurposeEd25519 = "ed25519-release-v1"
	PurposeMLDSA87 = "mldsa87-release-v1"
	PurposeSLHDSA  = "slhdsa-shake256s-release-v1"
)

// Output sizes of the derived purposes.
const (
	Ed25519SeedLen = 32
	MLDSASeedLen   = 32
	SLHDSALen      = 128
)
