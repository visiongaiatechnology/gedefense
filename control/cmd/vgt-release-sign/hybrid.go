// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Key generation, hybrid signing and verification for vgt-release-sign.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	registrySchema     = "vgt-gedefense-pqc-root-keys-v1"
	envelopeJSONSchema = "vgt-gedefense-pqc-root-envelope-v1"
	keyIDDomain        = "vgt-gedefense-root-key-v1\n"

	maxArtifactBytes   = 8 << 20
	maxEnvelopeBytes   = 96 << 10
	maxRegistryBytes   = 128 << 10
	maxRegistryKeys    = 16
	maxKeyNameBytes    = 64
	secretFileMode     = 0o600
	publicFileMode     = 0o644
	hybridEnvelopeSize = pqc.MLDSA87SignatureSize + pqc.MaxSLHDSASHAKE256sSignatureSize
)

// registryDocument mirrors the control-plane pinned root key registry
// (control/pqc_rootsign.go). Field names and schema are a wire contract.
type registryDocument struct {
	Schema string        `json:"schema"`
	Keys   []registryKey `json:"keys"`
}

type registryKey struct {
	KeyID                          string `json:"key_id"`
	State                          string `json:"state"`
	MLDSA87PublicKeyBase64         string `json:"ml_dsa_87_public_key_base64"`
	SLHDSASHAKE256sPublicKeyBase64 string `json:"slh_dsa_shake_256s_public_key_base64"`
	LegacyEd25519PublicKeyBase64   string `json:"legacy_ed25519_public_key_base64,omitempty"`
}

// envelopeJSON mirrors the canonical wrapper embedded in root artifacts.
type envelopeJSON struct {
	Schema         string `json:"schema"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

// deriveKeyID is the shared public-key identity (see control/pqc_rootsign.go).
func deriveKeyID(mlPublicKey, slhPublicKey []byte) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(keyIDDomain))
	_, _ = digest.Write(mlPublicKey)
	_, _ = digest.Write(slhPublicKey)
	return hex.EncodeToString(digest.Sum(nil))
}

// strictInputFile reads one bounded input file after rejecting symlinks and
// non-regular entries. Message files may be group/world readable (public data).
func strictInputFile(path string, maxBytes int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("input must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > maxBytes {
		return nil, fmt.Errorf("input size %d is outside the accepted boundary", info.Size())
	}
	return os.ReadFile(path)
}

// strictSecretFile reads one offline key file with 0600-equivalent hygiene.
func strictSecretFile(path string, expectedSize int) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("key path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("key must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("key must not be group/world accessible (mode 0600)")
	}
	if info.Size() != int64(expectedSize) {
		return nil, fmt.Errorf("key has %d bytes, want %d", info.Size(), expectedSize)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != expectedSize {
		return nil, fmt.Errorf("key has %d bytes, want %d", len(raw), expectedSize)
	}
	return raw, nil
}

// writePublicFile writes one public artifact with 0644 and refuses to overwrite
// an existing file unless force is set.
func writePublicFile(path string, raw []byte, force bool) error {
	return writeBoundedFile(path, raw, publicFileMode, force)
}

// writeSecretFile writes one private key with 0600 and refuses to overwrite an
// existing file unless force is set.
func writeSecretFile(path string, raw []byte, force bool) error {
	return writeBoundedFile(path, raw, secretFileMode, force)
}

func writeBoundedFile(path string, raw []byte, mode os.FileMode, force bool) error {
	if !filepath.IsAbs(path) {
		return errors.New("output path must be absolute")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if !force {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("%s already exists (use --force to overwrite)", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	file, err := os.OpenFile(path, flags, mode)
	if err != nil {
		return err
	}
	if err := file.Chmod(mode); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(raw); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// runKeygen implements: keygen --out-dir DIR [--name NAME] [--force].
func runKeygen(args []string) int {
	set := newFlagSet("keygen")
	outDir := set.String("out-dir", "", "absolute directory for the key files")
	name := set.String("name", "gedefense-root", "file name prefix")
	force := set.Bool("force", false, "overwrite existing key files")
	if ok, code := parseFlags(set, args); !ok {
		return code
	}
	if *outDir == "" {
		return failf("keygen: --out-dir is required")
	}
	if !filepath.IsAbs(*outDir) {
		return failf("keygen: --out-dir must be absolute")
	}
	if err := validKeyName(*name); err != nil {
		return failf("keygen: %v", err)
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return failf("keygen: %v", err)
	}

	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		return failf("keygen: ML-DSA-87: %v", err)
	}
	seed, err := mlPrivate.Encode()
	if err != nil {
		return failf("keygen: ML-DSA-87 seed: %v", err)
	}
	slhPrivate, slhPublic, err := slhdsa.GenerateKey(rand.Reader)
	if err != nil {
		return failf("keygen: SLH-DSA: %v", err)
	}
	mlEncoded := mlPublic.Encode()
	slhEncoded := slhPublic.MarshalBinary()
	keyID := deriveKeyID(mlEncoded, slhEncoded)

	files := []struct {
		suffix string
		raw    []byte
		secret bool
	}{
		{".mldsa87.seed", seed, true},
		{".mldsa87.pub", mlEncoded, false},
		{".slhdsa.sk", slhPrivate.MarshalBinary(), true},
		{".slhdsa.pub", slhEncoded, false},
	}
	for _, file := range files {
		path := filepath.Join(*outDir, *name+file.suffix)
		var writeErr error
		if file.secret {
			writeErr = writeSecretFile(path, file.raw, *force)
		} else {
			writeErr = writePublicFile(path, file.raw, *force)
		}
		if writeErr != nil {
			return failf("keygen: %v", writeErr)
		}
	}
	registry := registryDocument{
		Schema: registrySchema,
		Keys: []registryKey{{
			KeyID:                          keyID,
			State:                          "active",
			MLDSA87PublicKeyBase64:         base64.StdEncoding.EncodeToString(mlEncoded),
			SLHDSASHAKE256sPublicKeyBase64: base64.StdEncoding.EncodeToString(slhEncoded),
		}},
	}
	registryRaw, err := json.MarshalIndent(registry, "", "  ")
	if err != nil {
		return failf("keygen: registry: %v", err)
	}
	registryRaw = append(registryRaw, '\n')
	registryPath := filepath.Join(*outDir, *name+".root-keys.json")
	if err := writePublicFile(registryPath, registryRaw, *force); err != nil {
		return failf("keygen: %v", err)
	}
	fmt.Printf("root key pair created: key_id=%s\n", keyID)
	fmt.Printf("public registry: %s\n", registryPath)
	fmt.Println("private keys stay offline; never copy them into a release artifact")
	return 0
}

func validKeyName(name string) error {
	if name == "" || len(name) > maxKeyNameBytes {
		return errors.New("--name must contain 1..64 characters")
	}
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			continue
		}
		return errors.New("--name may only contain letters, digits, '-' and '_'")
	}
	return nil
}

// loadSigningKeys loads the ML-DSA-87 seed and SLH-DSA private key and derives
// the public key ID.
func loadSigningKeys(mlSeedPath, slhKeyPath string) (*pqc.PrivateKey, slhdsa.PrivateKey, string, error) {
	seed, err := strictSecretFile(mlSeedPath, pqc.MLDSA87SeedSize)
	if err != nil {
		return nil, slhdsa.PrivateKey{}, "", fmt.Errorf("ML-DSA-87 seed: %w", err)
	}
	slhRaw, err := strictSecretFile(slhKeyPath, slhdsa.PrivateKeySize)
	if err != nil {
		return nil, slhdsa.PrivateKey{}, "", fmt.Errorf("SLH-DSA key: %w", err)
	}
	mlPrivate, err := pqc.NewPrivateKeyFromSeed(seed)
	if err != nil {
		return nil, slhdsa.PrivateKey{}, "", err
	}
	slhPrivate, err := slhdsa.UnmarshalPrivateKey(slhRaw)
	if err != nil {
		return nil, slhdsa.PrivateKey{}, "", err
	}
	mlPublic, err := mlPrivate.PublicKey()
	if err != nil {
		return nil, slhdsa.PrivateKey{}, "", err
	}
	return mlPrivate, slhPrivate, deriveKeyID(mlPublic.Encode(), slhPrivate.PublicKey().MarshalBinary()), nil
}

// runSign implements:
//
//	sign --domain D --in FILE --out FILE --ml-key FILE --slh-key FILE
//	     [--legacy-ed25519 FILE] [--legacy-domain release-manifest]
//	     [--legacy-signature-out FILE] [--force]
func runSign(args []string) int {
	set := newFlagSet("sign")
	domain := set.String("domain", "", "pinned V2 domain context")
	input := set.String("in", "", "absolute artifact file to sign")
	output := set.String("out", "", "absolute envelope JSON output path")
	mlKey := set.String("ml-key", "", "ML-DSA-87 seed file (0600, 32 bytes)")
	slhKey := set.String("slh-key", "", "SLH-DSA private key file (0600, 128 bytes)")
	legacyKey := set.String("legacy-ed25519", "", "optional Ed25519 private key file (0600, 64 bytes) for the dual-verify window")
	legacyDomain := set.String("legacy-domain", "", "legacy context: empty = raw bytes, release-manifest = V1 release domain")
	legacyOut := set.String("legacy-signature-out", "", "optional path for the base64 legacy signature")
	force := set.Bool("force", false, "overwrite an existing output file")
	if ok, code := parseFlags(set, args); !ok {
		return code
	}
	if *domain == "" || *input == "" || *output == "" || *mlKey == "" || *slhKey == "" {
		return failf("sign: --domain, --in, --out, --ml-key and --slh-key are required")
	}
	if err := pqc.ValidateDomain(*domain); err != nil {
		return failf("sign: %v", err)
	}
	message, err := strictInputFile(*input, maxArtifactBytes)
	if err != nil {
		return failf("sign: %v", err)
	}
	mlPrivate, slhPrivate, keyID, err := loadSigningKeys(*mlKey, *slhKey)
	if err != nil {
		return failf("sign: %v", err)
	}
	envelope, err := signHybridEnvelope(*domain, message, mlPrivate, slhPrivate, keyID)
	if err != nil {
		return failf("sign: %v", err)
	}
	envelopeBytes, err := envelope.MarshalBinary()
	if err != nil {
		return failf("sign: %v", err)
	}
	wrapper, err := json.Marshal(envelopeJSON{
		Schema:         envelopeJSONSchema,
		EnvelopeBase64: base64.StdEncoding.EncodeToString(envelopeBytes),
	})
	if err != nil {
		return failf("sign: %v", err)
	}
	wrapper = append(wrapper, '\n')
	if err := writePublicFile(*output, wrapper, *force); err != nil {
		return failf("sign: %v", err)
	}
	if *legacyKey != "" {
		if *legacyOut == "" {
			return failf("sign: --legacy-signature-out is required with --legacy-ed25519")
		}
		legacyPrivate, err := strictSecretFile(*legacyKey, ed25519.PrivateKeySize)
		if err != nil {
			return failf("sign: legacy Ed25519 key: %v", err)
		}
		_, signature, err := legacySignedBytes(*legacyDomain, message, legacyPrivate)
		if err != nil {
			return failf("sign: legacy signature: %v", err)
		}
		encoded := base64.StdEncoding.EncodeToString(signature) + "\n"
		if err := writePublicFile(*legacyOut, []byte(encoded), *force); err != nil {
			return failf("sign: %v", err)
		}
	}
	fmt.Printf("signed: domain=%s key_id=%s envelope=%s\n", *domain, keyID, *output)
	return 0
}

// signHybridEnvelope is the deterministic dual signing procedure shared by sign.
func signHybridEnvelope(domain string, message []byte, mlPrivate *pqc.PrivateKey, slhPrivate slhdsa.PrivateKey, keyID string) (*pqc.HybridEnvelope, error) {
	mlSignature, err := pqc.SignDeterministic(mlPrivate, domain, message)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87: %w", err)
	}
	canonical, err := pqc.CanonicalHybridMessage(domain, message)
	if err != nil {
		return nil, err
	}
	slhSignature, err := slhdsa.Sign(slhPrivate, canonical)
	if err != nil {
		return nil, fmt.Errorf("SLH-DSA: %w", err)
	}
	rawKeyID, err := hex.DecodeString(keyID)
	if err != nil {
		return nil, fmt.Errorf("key id: %w", err)
	}
	return pqc.NewHybridEnvelope(domain, mlSignature, slhSignature, rawKeyID, rawKeyID)
}
