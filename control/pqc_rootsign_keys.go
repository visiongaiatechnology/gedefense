// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Signing side of the root/offline hybrid dual signature (AP 5 / B2b).
//
// Only offline release tooling loads these keys: the control plane verifies root
// artifacts, and the signing composition is shared by the release-manifest sign
// path and the tests. Keys are FIPS 204 ML-DSA-87 seed (32 bytes) and FIPS 205
// SLH-DSA-SHAKE-256s private key (128 bytes); both are read from strict 0600
// files and are never logged or persisted elsewhere.
//
// Deterministic signatures are used on purpose: release manifests and sidecars
// are reproducible artifacts (SOURCE_DATE_EPOCH), so re-signing identical bytes
// must not create a different file. ML-DSA-87 uses the FIPS 204 deterministic
// procedure and the SLH-DSA implementation signs deterministically by default.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	// Env names of the offline root signing keys used by the release sign path.
	// Both must be set together; setting only one is a configuration error.
	rootMLDSASeedEnv = "GEDEFENSE_PQC_RELEASE_MLDSA87_SEED"
	rootSLHDSAKeyEnv = "GEDEFENSE_PQC_RELEASE_SLH_KEY"
)

// rootHybridSigningKeys is one loaded root key pair: the ML-DSA-87 private seed
// and the SLH-DSA private key, plus the public key ID that a verifier's pinned
// registry uses.
type rootHybridSigningKeys struct {
	ml        *pqc.PrivateKey
	slh       slhdsa.PrivateKey
	keyID     string
	mlPublic  *pqc.PublicKey
	slhPublic []byte
}

// newRootHybridSigningKeys binds a loaded key pair to its derived public key ID.
func newRootHybridSigningKeys(ml *pqc.PrivateKey, slh slhdsa.PrivateKey) (*rootHybridSigningKeys, error) {
	if ml == nil {
		return nil, errors.New("root PQC signing: ML-DSA-87 key is missing")
	}
	mlPublic, err := ml.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: ML-DSA-87 public key: %w", err)
	}
	slhPublic := slh.PublicKey().MarshalBinary()
	if len(slhPublic) != slhdsa.PublicKeySize {
		return nil, errors.New("root PQC signing: SLH-DSA public key has an invalid length")
	}
	return &rootHybridSigningKeys{
		ml: ml, slh: slh,
		keyID:     rootKeyID(mlPublic.Encode(), slhPublic),
		mlPublic:  mlPublic,
		slhPublic: slhPublic,
	}, nil
}

// rootSigningKeysFromEnv loads the optional offline signing keys for the release
// sign path. configured=false means the operator did not request a hybrid
// signature; a half-configured pair is an error, never a silent legacy downgrade.
func rootSigningKeysFromEnv() (keys *rootHybridSigningKeys, configured bool, err error) {
	mlSeedPath := strings.TrimSpace(os.Getenv(rootMLDSASeedEnv))
	slhKeyPath := strings.TrimSpace(os.Getenv(rootSLHDSAKeyEnv))
	if mlSeedPath == "" && slhKeyPath == "" {
		return nil, false, nil
	}
	if mlSeedPath == "" || slhKeyPath == "" {
		return nil, false, fmt.Errorf("root PQC signing: both %s and %s are required", rootMLDSASeedEnv, rootSLHDSAKeyEnv)
	}
	keys, err = loadRootHybridSigningKeys(mlSeedPath, slhKeyPath)
	if err != nil {
		return nil, false, err
	}
	return keys, true, nil
}

// loadRootHybridSigningKeys reads the offline root key pair. Both files must be
// regular non-symlink files with no group/world permissions (0600/0400) and the
// exact FIPS sizes; a wrong mode or length is refused before any use.
func loadRootHybridSigningKeys(mlSeedPath, slhKeyPath string) (*rootHybridSigningKeys, error) {
	seed, err := readStrictRootKeyFile(mlSeedPath, pqc.MLDSA87SeedSize, "ML-DSA-87 seed")
	if err != nil {
		return nil, err
	}
	defer clear(seed) // FIND-023: no temporary seed survives until GC
	slhRaw, err := readStrictRootKeyFile(slhKeyPath, slhdsa.PrivateKeySize, "SLH-DSA private key")
	if err != nil {
		return nil, err
	}
	defer clear(slhRaw)
	ml, err := pqc.NewPrivateKeyFromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: %w", err)
	}
	slh, err := slhdsa.UnmarshalPrivateKey(slhRaw)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: %w", err)
	}
	return newRootHybridSigningKeys(ml, slh)
}

// readStrictRootKeyFile reads one offline private-key file with 0600-equivalent
// hygiene and an exact expected length.
func readStrictRootKeyFile(path string, expectedSize int, label string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("root PQC signing: %s path must be absolute", label)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: %s: %w", label, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("root PQC signing: %s must be a regular non-symlink file", label)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("root PQC signing: %s must not be group/world accessible", label)
	}
	if info.Size() != int64(expectedSize) {
		return nil, fmt.Errorf("root PQC signing: %s has %d bytes, want %d", label, info.Size(), expectedSize)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: %s: %w", label, err)
	}
	if len(raw) != expectedSize {
		return nil, fmt.Errorf("root PQC signing: %s has %d bytes, want %d", label, len(raw), expectedSize)
	}
	return raw, nil
}

// rootSignHybridEnvelope creates the dual signature over message for domain.
// The ML-DSA-87 part uses the FIPS 204 deterministic procedure; the SLH-DSA part
// signs pqc.CanonicalHybridMessage(domain, message) exactly as the verifier
// expects. Both key IDs are the same derived root key ID.
func rootSignHybridEnvelope(domain string, message []byte, keys *rootHybridSigningKeys) (*pqc.HybridEnvelope, error) {
	if keys == nil {
		return nil, errors.New("root PQC signing: no signing keys")
	}
	if err := pqc.ValidateDomain(domain); err != nil {
		return nil, err
	}
	mlSignature, err := pqc.SignDeterministic(keys.ml, domain, message)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: ML-DSA-87: %w", err)
	}
	canonical, err := pqc.CanonicalHybridMessage(domain, message)
	if err != nil {
		return nil, err
	}
	slhSignature, err := slhdsa.Sign(keys.slh, canonical)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: SLH-DSA: %w", err)
	}
	// The envelope carries the raw key-ID digest; the registry prints it as hex.
	keyID, err := hex.DecodeString(keys.keyID)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: key id: %w", err)
	}
	envelope, err := pqc.NewHybridEnvelope(domain, mlSignature, slhSignature, keyID, keyID)
	if err != nil {
		return nil, fmt.Errorf("root PQC signing: %w", err)
	}
	return envelope, nil
}

// rootEnvelopeJSONBytes wraps a hybrid envelope into the canonical JSON form
// embedded in root artifacts.
func rootEnvelopeJSONBytes(envelope *pqc.HybridEnvelope) ([]byte, error) {
	if envelope == nil {
		return nil, errors.New("root PQC signing: nil envelope")
	}
	encoded, err := envelope.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return json.Marshal(rootEnvelopeJSON{
		Schema:         rootEnvelopeJSONSchema,
		EnvelopeBase64: base64.StdEncoding.EncodeToString(encoded),
	})
}

// rootSignEnvelopeJSON signs message and returns the canonical JSON wrapper.
func rootSignEnvelopeJSON(domain string, message []byte, keys *rootHybridSigningKeys) ([]byte, error) {
	envelope, err := rootSignHybridEnvelope(domain, message, keys)
	if err != nil {
		return nil, err
	}
	return rootEnvelopeJSONBytes(envelope)
}
