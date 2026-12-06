// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package releasekey

// Deterministic release-root derivation: scrypt stretch + HKDF-SHA-512 subkeys
// + Ed25519/ML-DSA-87/SLH-DSA key generation. The construction is byte-identical
// to scripts/release-tool.py; only public values are ever returned for display.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

var (
	// ErrMasterInput reports an unusable master seed/passphrase.
	ErrMasterInput = errors.New("releasekey: invalid master input")
	// ErrDerivation reports a failure inside the fixed KDF/последующего keygen.
	ErrDerivation = errors.New("releasekey: derivation failed")
)

// Material is one derived release-root key set. Private fields are only for the
// explicit --out-private path; every JSON/report producer must project the
// public fields instead.
type Material struct {
	Index uint32

	Ed25519Seed    []byte
	Ed25519Private ed25519.PrivateKey
	Ed25519Public  ed25519.PublicKey
	MLDSASeed      []byte
	MLDSAPublic    []byte
	SLHDSAMaterial []byte
	SLHDSAPrivate  slhdsa.PrivateKey
	SLHDSAPublic   []byte
}

// Ed25519KeyID returns the repo-style ed25519 key id (first 8 bytes of the
// SHA-256 public-key digest, hex).
func Ed25519KeyID(public []byte) string {
	digest := sha256.Sum256(public)
	return "ed25519:" + hex.EncodeToString(digest[:8])
}

// PublicSHA256 returns the lowercase hex SHA-256 of one public key encoding.
func PublicSHA256(public []byte) string {
	digest := sha256.Sum256(public)
	return hex.EncodeToString(digest[:])
}

// Derive runs the fixed release-root KDF for one index and derives all three
// release-roles. newline and length validation is performed by the master-input
// helpers; this function only enforces the input byte bound.
func Derive(master []byte, index uint32) (*Material, error) {
	if len(master) < MasterMinBytes || len(master) > MasterMaxBytes {
		return nil, fmt.Errorf("%w: master input is %d bytes", ErrMasterInput, len(master))
	}
	ikm, err := stretch(master)
	if err != nil {
		return nil, err
	}
	defer clear(ikm)
	edSeed, err := subkey(ikm, PurposeEd25519, index, Ed25519SeedLen)
	if err != nil {
		return nil, err
	}
	mlSeed, err := subkey(ikm, PurposeMLDSA87, index, MLDSASeedLen)
	if err != nil {
		return nil, err
	}
	slhMaterial, err := subkey(ikm, PurposeSLHDSA, index, SLHDSALen)
	if err != nil {
		return nil, err
	}
	material := &Material{
		Index:          index,
		Ed25519Seed:    edSeed,
		MLDSASeed:      mlSeed,
		SLHDSAMaterial: slhMaterial,
	}
	material.Ed25519Private = ed25519.NewKeyFromSeed(material.Ed25519Seed)
	material.Ed25519Public = append([]byte(nil), material.Ed25519Private[32:]...)

	mlPrivate, err := pqc.NewPrivateKeyFromSeed(material.MLDSASeed)
	if err != nil {
		material.Clear()
		return nil, fmt.Errorf("%w: ML-DSA-87: %v", ErrDerivation, err)
	}
	mlPublic, err := mlPrivate.PublicKey()
	if err != nil {
		material.Clear()
		return nil, fmt.Errorf("%w: ML-DSA-87 public: %v", ErrDerivation, err)
	}
	material.MLDSAPublic = mlPublic.Encode()

	// FIPS 205 key generation consumes 3n=96 seed bytes from the 128-byte HKDF
	// purpose material and derives the 128-byte SK (SK.seed||SK.prf||PK.seed||
	// PK.root). The remaining 32 bytes are reserved by this version.
	slhPrivate, slhPublic, err := slhdsa.GenerateKey(bytes.NewReader(material.SLHDSAMaterial))
	if err != nil {
		material.Clear()
		return nil, fmt.Errorf("%w: SLH-DSA: %v", ErrDerivation, err)
	}
	material.SLHDSAPrivate = slhPrivate
	material.SLHDSAPublic = slhPublic.MarshalBinary()
	return material, nil
}

// stretch is the fixed scrypt stretch: IKM = scrypt(master, salt, fixed params).
func stretch(master []byte) ([]byte, error) {
	saltHasher := sha512.New()
	_, _ = saltHasher.Write([]byte(Domain))
	_, _ = saltHasher.Write([]byte(ScryptSaltLabel))
	salt := saltHasher.Sum(nil)
	return scryptKey(master, salt, ScryptN, ScryptR, ScryptP, ScryptKeyLen)
}

// subkey derives one purpose/index subkey with HKDF-SHA-512.
func subkey(ikm []byte, purpose string, index uint32, length int) ([]byte, error) {
	info := make([]byte, 0, len(Domain)+len(purpose)+1+4)
	info = append(info, Domain...)
	info = append(info, purpose...)
	info = append(info, 0)
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], index)
	info = append(info, encoded[:]...)
	out, err := hkdf.Key(sha512.New, ikm, []byte(Domain), string(info), length)
	if err != nil {
		return nil, fmt.Errorf("%w: HKDF: %v", ErrDerivation, err)
	}
	clear(info)
	return out, nil
}

// Clear zeroizes the private seed material retained in memory.
func (material *Material) Clear() {
	if material == nil {
		return
	}
	clear(material.Ed25519Seed)
	clear(material.MLDSASeed)
	clear(material.SLHDSAMaterial)
	clear(material.Ed25519Private)
	material.Ed25519Seed, material.MLDSASeed, material.SLHDSAMaterial = nil, nil, nil
	material.Ed25519Private = nil
	material.SLHDSAPrivate = slhdsa.PrivateKey{}
}

// ParseMasterSeedFile loads a high-entropy master seed from an offline file.
// Accepted encodings: raw 32 bytes, 64 hex characters, or base64 (std/raw/url)
// whose decoded value is exactly 32 bytes. The file must be private (0600 shape).
func ParseMasterSeedFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: master seed path must be absolute", ErrMasterInput)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMasterInput, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: master seed must be a regular non-symlink file", ErrMasterInput)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%w: master seed must be mode 0600", ErrMasterInput)
	}
	if info.Size() > int64(MasterMaxBytes) {
		return nil, fmt.Errorf("%w: master seed file is oversized", ErrMasterInput)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMasterInput, err)
	}
	// Raw high-entropy seeds are used verbatim: a seed byte may itself be 0x0a.
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	trimmed := []byte(strings.TrimRight(string(raw), "\r\n"))
	switch {
	case len(trimmed) == 64 && isLowerHex(string(trimmed)):
		decoded, decodeErr := hex.DecodeString(string(trimmed))
		if decodeErr == nil && len(decoded) == 32 {
			return decoded, nil
		}
	case len(trimmed) >= 4:
		for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			decoded, decodeErr := encoding.DecodeString(string(trimmed))
			if decodeErr == nil && len(decoded) == 32 {
				return decoded, nil
			}
		}
	}
	return nil, fmt.Errorf("%w: master seed must be raw 32 bytes, 64 hex chars or base64 of 32 bytes", ErrMasterInput)
}

// ParsePassphrase normalizes stdin/env passphrase bytes: trailing CR/LF is
// stripped, internal spaces are preserved, the byte bound is enforced.
func ParsePassphrase(raw []byte) ([]byte, error) {
	trimmed := []byte(strings.TrimRight(string(raw), "\r\n"))
	if len(trimmed) < MasterMinBytes || len(trimmed) > MasterMaxBytes {
		return nil, fmt.Errorf("%w: passphrase is %d bytes (bound %d..%d)", ErrMasterInput, len(trimmed), MasterMinBytes, MasterMaxBytes)
	}
	return trimmed, nil
}

func isLowerHex(value string) bool {
	for index := 0; index < len(value); index++ {
		character := value[index]
		if (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') {
			continue
		}
		return false
	}
	return true
}
