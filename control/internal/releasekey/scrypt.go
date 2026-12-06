// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package releasekey

// RFC 7914 scrypt, implemented with the Go standard library only. The Go
// standard library has no scrypt, and adding an external module is not allowed;
// this is a small, reviewable implementation validated against the official
// RFC 7914 test vectors in scrypt_test.go.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
)

const (
	salsaBlockWords = 16
	salsaBlockBytes = 64
	// maxScryptMemoryBytes bounds one stretch to keep a malformed parameter set
	// from turning into an allocation bomb; the fixed production parameter set
	// needs ~32 MiB.
	maxScryptMemoryBytes = 512 << 20
)

var (
	// ErrScryptParams reports an invalid RFC 7914 parameter set.
	ErrScryptParams = errors.New("releasekey: invalid scrypt parameters")
	// ErrScryptKeyLength reports an output length outside the RFC bound.
	ErrScryptKeyLength = errors.New("releasekey: invalid scrypt output length")
)

// scryptKey is RFC 7914 scrypt(password, salt, N, r, p, dkLen).
func scryptKey(password, salt []byte, n, r, p, keyLen int) ([]byte, error) {
	return scryptKeyWithMemoryLimit(password, salt, n, r, p, keyLen, maxScryptMemoryBytes)
}

// scryptKeyWithMemoryLimit is the testable form; the memory limit is fixed in
// production through scryptKey.
func scryptKeyWithMemoryLimit(password, salt []byte, n, r, p, keyLen, memoryLimit int) ([]byte, error) {
	if n <= 1 || n&(n-1) != 0 || r <= 0 || p <= 0 || keyLen <= 0 {
		return nil, ErrScryptParams
	}
	if keyLen > (1<<32-1)*32 {
		return nil, ErrScryptKeyLength
	}
	blockBytes, err := checkedProduct(128, r)
	if err != nil {
		return nil, err
	}
	totalBytes, err := checkedProduct(blockBytes, p)
	if err != nil {
		return nil, err
	}
	romBytes, err := checkedProduct(n*r, 128)
	if err != nil {
		return nil, err
	}
	if romBytes > memoryLimit || romBytes <= 0 {
		return nil, ErrScryptParams
	}
	initial := pbkdf2SHA256(password, salt, 1, totalBytes)
	mixed := make([]byte, totalBytes)
	for index := 0; index < p; index++ {
		copy(mixed[index*blockBytes:(index+1)*blockBytes], initial[index*blockBytes:(index+1)*blockBytes])
		if err := smix(mixed[index*blockBytes:(index+1)*blockBytes], r, n); err != nil {
			return nil, err
		}
	}
	derived := pbkdf2SHA256(password, mixed, 1, keyLen)
	clear(initial)
	return derived, nil
}

// smix is the scrypt ROMix function over one 128*r-byte block.
func smix(block []byte, r, n int) error {
	blockBytes, err := checkedProduct(128, r)
	if err != nil || len(block) != blockBytes {
		return ErrScryptParams
	}
	v := make([]byte, n*blockBytes)
	x := make([]byte, blockBytes)
	copy(x, block)
	for index := 0; index < n; index++ {
		copy(v[index*blockBytes:(index+1)*blockBytes], x)
		if err := blockMix(x, r); err != nil {
			return err
		}
	}
	for index := 0; index < n; index++ {
		j := int(integerify(x, r) % uint64(n))
		offset := j * blockBytes
		for word := 0; word < blockBytes; word++ {
			x[word] ^= v[offset+word]
		}
		if err := blockMix(x, r); err != nil {
			return err
		}
	}
	copy(block, x)
	return nil
}

// blockMix is the scrypt BlockMix with the Salsa20/8 core.
func blockMix(block []byte, r int) error {
	blockBytes, err := checkedProduct(128, r)
	if err != nil || len(block) != blockBytes {
		return ErrScryptParams
	}
	var x [salsaBlockWords]uint32
	y := make([]byte, blockBytes)
	for index := 0; index < salsaBlockWords; index++ {
		x[index] = binary.LittleEndian.Uint32(block[(2*r-1)*salsaBlockBytes+index*4:])
	}
	for index := 0; index < 2*r; index++ {
		offset := index * salsaBlockBytes
		for word := 0; word < salsaBlockWords; word++ {
			x[word] ^= binary.LittleEndian.Uint32(block[offset+word*4:])
		}
		salsa208(&x)
		destination := ((index / 2) + (index&1)*r) * salsaBlockBytes
		for word := 0; word < salsaBlockWords; word++ {
			binary.LittleEndian.PutUint32(y[destination+word*4:], x[word])
		}
	}
	copy(block, y)
	return nil
}

// integerify reads the last 64-byte block of X as a little-endian integer.
func integerify(block []byte, r int) uint64 {
	offset := (2*r - 1) * salsaBlockBytes
	return binary.LittleEndian.Uint64(block[offset:])
}

// salsa208 is the Salsa20/8 core over 16 little-endian words (in place).
func salsa208(block *[salsaBlockWords]uint32) {
	x := *block
	for round := 0; round < 8; round += 2 {
		x[4] ^= bits.RotateLeft32(x[0]+x[12], 7)
		x[8] ^= bits.RotateLeft32(x[4]+x[0], 9)
		x[12] ^= bits.RotateLeft32(x[8]+x[4], 13)
		x[0] ^= bits.RotateLeft32(x[12]+x[8], 18)
		x[9] ^= bits.RotateLeft32(x[5]+x[1], 7)
		x[13] ^= bits.RotateLeft32(x[9]+x[5], 9)
		x[1] ^= bits.RotateLeft32(x[13]+x[9], 13)
		x[5] ^= bits.RotateLeft32(x[1]+x[13], 18)
		x[14] ^= bits.RotateLeft32(x[10]+x[6], 7)
		x[2] ^= bits.RotateLeft32(x[14]+x[10], 9)
		x[6] ^= bits.RotateLeft32(x[2]+x[14], 13)
		x[10] ^= bits.RotateLeft32(x[6]+x[2], 18)
		x[3] ^= bits.RotateLeft32(x[15]+x[11], 7)
		x[7] ^= bits.RotateLeft32(x[3]+x[15], 9)
		x[11] ^= bits.RotateLeft32(x[7]+x[3], 13)
		x[15] ^= bits.RotateLeft32(x[11]+x[7], 18)
		x[1] ^= bits.RotateLeft32(x[0]+x[3], 7)
		x[2] ^= bits.RotateLeft32(x[1]+x[0], 9)
		x[3] ^= bits.RotateLeft32(x[2]+x[1], 13)
		x[0] ^= bits.RotateLeft32(x[3]+x[2], 18)
		x[6] ^= bits.RotateLeft32(x[5]+x[4], 7)
		x[7] ^= bits.RotateLeft32(x[6]+x[5], 9)
		x[4] ^= bits.RotateLeft32(x[7]+x[6], 13)
		x[5] ^= bits.RotateLeft32(x[4]+x[7], 18)
		x[11] ^= bits.RotateLeft32(x[10]+x[9], 7)
		x[8] ^= bits.RotateLeft32(x[11]+x[10], 9)
		x[9] ^= bits.RotateLeft32(x[8]+x[11], 13)
		x[10] ^= bits.RotateLeft32(x[9]+x[8], 18)
		x[12] ^= bits.RotateLeft32(x[15]+x[14], 7)
		x[13] ^= bits.RotateLeft32(x[12]+x[15], 9)
		x[14] ^= bits.RotateLeft32(x[13]+x[12], 13)
		x[15] ^= bits.RotateLeft32(x[14]+x[13], 18)
	}
	for index := 0; index < salsaBlockWords; index++ {
		block[index] += x[index]
	}
}

// pbkdf2SHA256 is PBKDF2-HMAC-SHA256 (RFC 2898) used by scrypt. scrypt passes
// iteration 1; the generic form keeps the RFC 7914 structure reviewable.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	hashLen := sha256.Size
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buffer := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		binary.BigEndian.PutUint32(buffer, uint32(block))
		mac := hmac.New(sha256.New, password)
		_, _ = mac.Write(salt)
		_, _ = mac.Write(buffer)
		u := mac.Sum(nil)
		result := append([]byte(nil), u...)
		for iteration := 1; iteration < iterations; iteration++ {
			mac = hmac.New(sha256.New, password)
			_, _ = mac.Write(u)
			u = mac.Sum(nil)
			for index := range result {
				result[index] ^= u[index]
			}
		}
		out = append(out, result...)
	}
	return out[:keyLen]
}

func checkedProduct(left, right int) (int, error) {
	if left <= 0 || right <= 0 {
		return 0, ErrScryptParams
	}
	if left > (1<<62)/right {
		return 0, ErrScryptParams
	}
	return left * right, nil
}
