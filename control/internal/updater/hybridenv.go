package updater

// V6.4.0 FIND-001 fix: production wiring of the post-quantum hybrid root of
// trust for A/B offline bundles.
//
// The updater core always supported an optional hybrid envelope, but the
// production worker and the control-plane pre-verification never configured the
// required keys/verifier, so 6.4.0 accepted Ed25519-only bundles even after the
// dual-verify window had been closed. This file loads the pinned root-key
// registry strictly (same environment variable and document schema as
// control/pqc_rootsign.go), builds the hybrid verification config and enforces:
//
//   - registry present  => RequireHybrid=true, hybrid keys + production verifier;
//   - no registry + legacy window open   => legacy-only bundle allowed;
//   - no registry + legacy window closed => fail closed (registry required);
//   - envelope present but unverifiable  => hard error, never a legacy fallback.
//
// The registry is public metadata; no private key or token is ever read here.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	// HybridRootKeysEnv names the pinned PQC root public-key registry file.
	HybridRootKeysEnv = "GEDEFENSE_PQC_ROOT_KEYS"
	// DefaultHybridRootKeysPath is the shipped pinned PQC root-key registry
	// installed on target hosts by the OneClick installer / packages.
	DefaultHybridRootKeysPath = "/etc/vgt/gedefense/pqc-root-keys.json"
	// LegacyVerifyEnv is the dual-verify window switch. Default: enabled.
	LegacyVerifyEnv = "GEDEFENSE_PQC_LEGACY_VERIFY"

	hybridRegistrySchema   = "vgt-gedefense-pqc-root-keys-v1"
	hybridKeyIDDomain      = "vgt-gedefense-root-key-v1\n"
	hybridMaxRegistryBytes = 128 << 10
	hybridMaxRegistryKeys  = 16
)

// ErrHybridRegistryRequired reports a configuration where the legacy window is
// closed but no pinned hybrid root-key registry is available. It is a hard
// configuration error, never a reason to fall back to Ed25519.
var ErrHybridRegistryRequired = errors.New("updater: hybrid root-key registry required after the legacy Ed25519 window was closed")

// HybridRootKey is one validated, pinned hybrid verification key pair. The
// registry may also carry retired keys; those are kept for explicit rejection
// metadata but never used for new verification.
type HybridRootKey struct {
	KeyID string
	State string
	ML    *pqc.PublicKey
	SLH   []byte
}

// Usable reports whether a hybrid envelope may be verified with this key.
func (key HybridRootKey) Usable() bool { return key.State != "retired" }

type hybridRegistryDocument struct {
	Schema string              `json:"schema"`
	Keys   []hybridRegistryKey `json:"keys"`
}

type hybridRegistryKey struct {
	KeyID                          string `json:"key_id"`
	State                          string `json:"state"`
	MLDSA87PublicKeyBase64         string `json:"ml_dsa_87_public_key_base64"`
	SLHDSASHAKE256sPublicKeyBase64 string `json:"slh_dsa_shake_256s_public_key_base64"`
	LegacyEd25519PublicKeyBase64   string `json:"legacy_ed25519_public_key_base64,omitempty"`
}

// LegacyVerifyEnabled reports whether legacy Ed25519 artifacts are still
// accepted. In V7.0.0 the default is closed (fail-closed); only explicit
// opt-in values ("1", "true", "on", "yes", "enabled") re-open it.
func LegacyVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(LegacyVerifyEnv))) {
	case "1", "true", "on", "yes", "enabled":
		return true
	default:
		return false
	}
}

// LoadHybridRootKeysFromEnv loads the pinned registry named by
// GEDEFENSE_PQC_ROOT_KEYS, falling back to DefaultHybridRootKeysPath when the
// variable is unset and the shipped registry exists on disk. An explicit empty
// variable keeps registryPresent=false for legacy-window unit tests; a
// configured or present invalid registry is always an error (fail closed).
func LoadHybridRootKeysFromEnv() (keys []HybridRootKey, present bool, err error) {
	path, set := os.LookupEnv(HybridRootKeysEnv)
	if set {
		trimmed := strings.TrimSpace(path)
		if trimmed == "" {
			return nil, false, nil
		}
		keys, err = LoadHybridRootKeysFile(trimmed)
		if err != nil {
			return nil, true, err
		}
		return keys, true, nil
	}
	if _, statErr := os.Lstat(DefaultHybridRootKeysPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, true, fmt.Errorf("hybrid root-key registry: %w", statErr)
	}
	keys, err = LoadHybridRootKeysFile(DefaultHybridRootKeysPath)
	if err != nil {
		return nil, true, err
	}
	return keys, true, nil
}

// LoadHybridRootKeysFile loads one registry file with the strict file hygiene of
// the control-plane root verifier: absolute path, regular non-symlink file,
// bounded size, not group/world writable, strict JSON without trailing data.
func LoadHybridRootKeysFile(path string) ([]HybridRootKey, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("hybrid root-key registry path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("hybrid root-key registry: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("hybrid root-key registry must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > hybridMaxRegistryBytes {
		return nil, errors.New("hybrid root-key registry size outside the accepted boundary")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("hybrid root-key registry must not be group/world writable")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("hybrid root-key registry: %w", err)
	}
	return ParseHybridRootKeys(raw)
}

// ParseHybridRootKeys strictly decodes and validates a pinned registry document.
func ParseHybridRootKeys(raw []byte) ([]HybridRootKey, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document hybridRegistryDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("hybrid root-key registry JSON rejected: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("hybrid root-key registry contains trailing data")
	}
	if document.Schema != hybridRegistrySchema {
		return nil, errors.New("hybrid root-key registry schema mismatch")
	}
	if len(document.Keys) == 0 || len(document.Keys) > hybridMaxRegistryKeys {
		return nil, errors.New("hybrid root-key registry key count outside bounds")
	}
	keys := make([]HybridRootKey, 0, len(document.Keys))
	seen := make(map[string]struct{}, len(document.Keys))
	usable := 0
	for index, entry := range document.Keys {
		key, err := parseHybridRegistryKey(entry)
		if err != nil {
			return nil, fmt.Errorf("hybrid root-key registry key %d: %w", index, err)
		}
		if _, duplicate := seen[key.KeyID]; duplicate {
			return nil, errors.New("hybrid root-key registry contains a duplicate key id")
		}
		seen[key.KeyID] = struct{}{}
		if key.Usable() {
			usable++
		}
		keys = append(keys, key)
	}
	if usable == 0 {
		return nil, errors.New("hybrid root-key registry has no active or overlap key")
	}
	return keys, nil
}

func parseHybridRegistryKey(entry hybridRegistryKey) (HybridRootKey, error) {
	state := strings.ToLower(strings.TrimSpace(entry.State))
	switch state {
	case "active", "overlap", "retired":
	default:
		return HybridRootKey{}, errors.New("key state is not active/overlap/retired")
	}
	mlEncoded, err := canonicalStdBase64(entry.MLDSA87PublicKeyBase64)
	if err != nil {
		return HybridRootKey{}, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	if len(mlEncoded) != pqc.MLDSA87PublicKeySize {
		return HybridRootKey{}, fmt.Errorf("ML-DSA-87 public key is %d bytes, want %d", len(mlEncoded), pqc.MLDSA87PublicKeySize)
	}
	mlKey, err := pqc.DecodePublicKey(mlEncoded)
	if err != nil {
		return HybridRootKey{}, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	slhEncoded, err := canonicalStdBase64(entry.SLHDSASHAKE256sPublicKeyBase64)
	if err != nil {
		return HybridRootKey{}, fmt.Errorf("SLH-DSA public key: %w", err)
	}
	if len(slhEncoded) != slhdsa.PublicKeySize {
		return HybridRootKey{}, fmt.Errorf("SLH-DSA public key is %d bytes, want %d", len(slhEncoded), slhdsa.PublicKeySize)
	}
	if strings.TrimSpace(entry.LegacyEd25519PublicKeyBase64) != "" {
		legacy, err := canonicalStdBase64(entry.LegacyEd25519PublicKeyBase64)
		if err != nil || len(legacy) != 32 {
			return HybridRootKey{}, errors.New("legacy Ed25519 public key is invalid")
		}
	}
	keyID := hybridKeyID(mlEncoded, slhEncoded)
	if entry.KeyID != keyID {
		return HybridRootKey{}, errors.New("key id does not match the public keys")
	}
	return HybridRootKey{
		KeyID: keyID,
		State: state,
		ML:    mlKey,
		SLH:   append([]byte(nil), slhEncoded...),
	}, nil
}

// hybridKeyID derives the shared root-key identity from both canonical public
// key encodings. It is public metadata, never a secret.
func hybridKeyID(mlEncoded, slhEncoded []byte) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(hybridKeyIDDomain))
	_, _ = digest.Write(mlEncoded)
	_, _ = digest.Write(slhEncoded)
	return hex.EncodeToString(digest.Sum(nil))
}

func canonicalStdBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("value is not canonical base64")
	}
	return decoded, nil
}

// ConfigFromEnvironment applies the production hybrid policy to a base config.
//
// It is used by the privileged worker and by the control-plane pre-verification,
// so both paths accept and reject exactly the same bundles. An invalid registry
// or a closed window without a registry is a hard error; a bundle without an
// envelope then never reaches an Ed25519 fallback.
func ConfigFromEnvironment(base Config) (Config, error) {
	keys, registryPresent, err := LoadHybridRootKeysFromEnv()
	if err != nil {
		return Config{}, fmt.Errorf("%w: %v", ErrHybridInvalid, err)
	}
	legacyEnabled := LegacyVerifyEnabled()
	switch {
	case registryPresent:
		base.HybridKeys = keys
		if base.HybridVerifier == nil {
			base.HybridVerifier = NewProductionHybridVerifier()
		}
		base.RequireHybrid = true
		return base, nil
	case legacyEnabled:
		// Legacy-only compatibility during the dual-verify window. A bundle that
		// DOES carry an envelope is still verified or rejected in full.
		base.RequireHybrid = false
		return base, nil
	default:
		return Config{}, ErrHybridRegistryRequired
	}
}
