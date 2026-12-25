// STATUS: GOLD
//
// Package policy is the Wave-2B Layer-2b policy core: signed policy snapshots
// (envelope, ML-DSA-87 / legacy Ed25519 dual-verify dispatch, generation floor,
// last-known-good recovery), release manifests, response engine, durable
// security transactions, permits and explainability helpers.
//
// Dependency rule (enforced by control/arch_boundaries_test.go): Layer 2b may
// import Layer 1 (contracts, config, secguard, pqc, releasekey) and Layer 2a
// (coreipc, evidence, testmode, updater) only. It must not import
// internal/settings (2b peer), internal/state (2c), Layer 3 or package main.
package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// DocumentVersion is the only accepted envelope version of a signed policy
// snapshot.
const DocumentVersion = 1

// MaxGeneration bounds policy generation numbers to reject forged astronomical
// values and prevent uint64 wraparound in Persist/floor updates.
const MaxGeneration uint64 = 1_000_000_000

const (
	PinnedPubKeyEnv              = "GEDEFENSE_POLICY_PINNED_PUBKEY"
	PinnedPubKeyFileEnv          = "GEDEFENSE_POLICY_PINNED_PUBKEY_FILE"
	PQCPinnedPubKeyFileEnv       = "GEDEFENSE_POLICY_PQC_PINNED_PUBKEY_FILE"
	PQCPinnedPubKeySHA256Env     = "GEDEFENSE_POLICY_PQC_PINNED_PUBKEY_SHA256"
	RequireRootPinEnv            = "GEDEFENSE_POLICY_REQUIRE_ROOT_PIN"
	defaultEtcPolicyPubKeyPin    = "/etc/vgt/gedefense/policy.ed25519.pub"
	defaultEtcPolicyPQCPubKeyPin = "/etc/vgt/gedefense/policy.ed25519.pub.mldsa87"
	productionPolicyStatePrefix  = "/var/lib/vgt/gedefense"
)

// BootstrapPolicyGenerationFloor is the non-zero floor every node starts with.
// A generation-0 document is the in-memory "no state yet" value and is never
// accepted from disk; the first persisted document starts at generation 1.
const BootstrapPolicyGenerationFloor uint64 = 1

const policyFloorSchema = 1

// policyFloorDocument is the separate, authenticated anti-rollback anchor. It has
// to live outside the signed policy document: a replayed document carries its own
// (old) generation and could not prove that a newer one existed.
type policyFloorDocument struct {
	Schema            int       `json:"schema"`
	MinimumGeneration uint64    `json:"minimum_generation"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// PolicyEnvelope is the signed policy intent. Blocks uses the Layer-1 neutral
// contracts.PolicyBlock; the root composition aliases its historical BlockEntry
// to the same struct.
type PolicyEnvelope struct {
	Version     int                     `json:"version"`
	Generation  uint64                  `json:"generation"`
	NodeName    string                  `json:"node_name"`
	Enforcement string                  `json:"enforcement"`
	XDRMode     string                  `json:"xdr_mode"`
	UpdatedAt   time.Time               `json:"updated_at"`
	Blocks      []contracts.PolicyBlock `json:"blocks"`
}

// PolicyDocument is one persisted policy snapshot.
//
// V1 (legacy) documents carry only envelope + Ed25519 signature. V6.4.0 AP 5
// adds the V2 fields; they are omitempty so a V1 document re-encodes byte-for-byte
// unchanged and old binaries keep rejecting V2 documents instead of ignoring the
// algorithm (the parser is strict and refuses unknown fields).
type PolicyDocument struct {
	Envelope  PolicyEnvelope `json:"envelope"`
	Signature string         `json:"signature"`

	// Schema is the signature schema: 0/1 = legacy Ed25519, 2 = ML-DSA-87.
	Schema int `json:"schema,omitempty"`
	// Algorithm is the V2 wire algorithm token ("ml-dsa-87"); required when
	// Schema is 2 and rejected for any other value.
	Algorithm string `json:"algorithm,omitempty"`
	// KeyID pins the signing key so a rotation cannot be silently replayed.
	KeyID string `json:"key_id,omitempty"`
	// CreatedAt records when the V2 signature was produced.
	CreatedAt *time.Time `json:"created_at,omitempty"`
}

// PolicyStatus is the operator-facing verification projection of a store.
type PolicyStatus struct {
	Verified   bool       `json:"verified"`
	Generation uint64     `json:"generation"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	Signer     string     `json:"signer,omitempty"`
	Error      string     `json:"error,omitempty"`
	// MinimumGeneration is the active anti-rollback floor. It is raised
	// automatically on every persist and is exposed so an operator can see which
	// generations are pinned.
	MinimumGeneration uint64 `json:"minimum_generation"`
}

// IsProductionPolicyPath reports whether path lives below the production
// /var/lib/vgt/gedefense policy state directory.
func IsProductionPolicyPath(path string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	return cleaned == productionPolicyStatePrefix || strings.HasPrefix(cleaned, productionPolicyStatePrefix+string(filepath.Separator))
}

// IsRootPolicyPinPath reports whether path is the root-owned /etc/vgt/gedefense
// pin location.
func IsRootPolicyPinPath(path string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	return cleaned == "/etc/vgt/gedefense" || strings.HasPrefix(cleaned, "/etc/vgt/gedefense/")
}

// ReadPinnedPublicKeyFile strictly reads one externally pinned public key.
func ReadPinnedPublicKeyFile(path string, expectedLen int, requireRoot bool) ([]byte, error) {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if !filepath.IsAbs(cleaned) {
		return nil, errors.New("pinned public key path must be absolute")
	}
	dirInfo, err := os.Lstat(filepath.Dir(cleaned))
	if err != nil {
		return nil, err
	}
	if !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("pinned public key directory must be a non-symlink directory not writable by group or others")
	}
	if dirStat, ok := dirInfo.Sys().(*syscall.Stat_t); ok && requireRoot && dirStat.Uid != 0 {
		return nil, errors.New("pinned public key directory must be owned by root")
	}
	info, err := os.Lstat(cleaned)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return nil, errors.New("pinned public key must be a regular non-symlink file not writable by group or others")
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		if requireRoot && stat.Uid != 0 {
			return nil, errors.New("pinned public key must be owned by root")
		}
		if stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("pinned public key must be owned by root or the service user")
		}
	}
	if info.Size() <= 0 || info.Size() > int64(expectedLen+16) {
		return nil, errors.New("pinned public key file has unexpected size")
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, err
	}
	for len(raw) > expectedLen && (raw[len(raw)-1] == '\n' || raw[len(raw)-1] == '\r') {
		raw = raw[:len(raw)-1]
	}
	if len(raw) != expectedLen {
		return nil, fmt.Errorf("pinned public key has invalid length %d, want %d", len(raw), expectedLen)
	}
	return raw, nil
}

// ResolvePinnedPolicyEd25519PublicKey resolves the external Ed25519 trust anchor
// for the legacy policy key (env hex, env file, root file or production default).
func ResolvePinnedPolicyEd25519PublicKey(cfg config.PolicyConfig) (ed25519.PublicKey, bool, error) {
	if rawHex := strings.TrimSpace(os.Getenv(PinnedPubKeyEnv)); rawHex != "" {
		decoded, err := hex.DecodeString(rawHex)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return nil, true, errors.New("invalid GEDEFENSE_POLICY_PINNED_PUBKEY")
		}
		return ed25519.PublicKey(decoded), true, nil
	}
	requireRoot := strings.TrimSpace(os.Getenv(RequireRootPinEnv)) == "1"
	if pinFile := strings.TrimSpace(os.Getenv(PinnedPubKeyFileEnv)); pinFile != "" {
		pinned, err := ReadPinnedPublicKeyFile(pinFile, ed25519.PublicKeySize, requireRoot || IsRootPolicyPinPath(pinFile))
		if err != nil {
			return nil, true, fmt.Errorf("policy Ed25519 pin: %w", err)
		}
		return ed25519.PublicKey(pinned), true, nil
	}
	if IsRootPolicyPinPath(cfg.PublicKeyFile) {
		if _, err := os.Lstat(cfg.PublicKeyFile); err == nil {
			pinned, pinErr := ReadPinnedPublicKeyFile(cfg.PublicKeyFile, ed25519.PublicKeySize, true)
			if pinErr != nil {
				return nil, true, fmt.Errorf("policy Ed25519 root public key: %w", pinErr)
			}
			return ed25519.PublicKey(pinned), true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, true, err
		}
	}
	if IsProductionPolicyPath(cfg.SigningKeyFile) || IsProductionPolicyPath(cfg.PublicKeyFile) {
		if _, err := os.Lstat(defaultEtcPolicyPubKeyPin); err == nil {
			pinned, pinErr := ReadPinnedPublicKeyFile(defaultEtcPolicyPubKeyPin, ed25519.PublicKeySize, true)
			if pinErr != nil {
				return nil, true, fmt.Errorf("policy Ed25519 root pin: %w", pinErr)
			}
			return ed25519.PublicKey(pinned), true, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, true, err
		}
	}
	return nil, false, nil
}

// loadOrCreatePolicyKey loads the legacy Ed25519 policy key pair or creates it on
// first start, verifying external pins and the public anchor.
func loadOrCreatePolicyKey(cfg config.PolicyConfig, storage *secguard.StorageCipher) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	privatePath := cfg.SigningKeyFile
	publicPath := cfg.PublicKeyFile
	pinnedPub, hasPin, pinErr := ResolvePinnedPolicyEd25519PublicKey(cfg)
	if pinErr != nil {
		return nil, nil, pinErr
	}
	privRaw, err := secguard.ReadBoundedPrivateFile(privatePath, 16<<10)
	if err == nil {
		if storage != nil {
			// Strict read: refuse unencrypted plaintext private keys when a storage
			// master key is configured (FIND-015).
			privRaw, _, err = storage.Decrypt(privatePath, "policy-signing-key", privRaw, nil)
			if err != nil {
				return nil, nil, fmt.Errorf("policy private key decrypt: %w", err)
			}
		}
		if len(privRaw) != ed25519.PrivateKeySize {
			return nil, nil, errors.New("policy private key has invalid length")
		}
		priv := ed25519.PrivateKey(append([]byte(nil), privRaw...))
		clear(privRaw)
		pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
		if hasPin && !pub.Equal(pinnedPub) {
			return nil, nil, errors.New("policy Ed25519 public key does not match pinned external anchor")
		}
		if err := verifyOrWritePublicKey(publicPath, pub); err != nil {
			return nil, nil, err
		}
		return pub, priv, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	if hasPin {
		return nil, nil, errors.New("policy signing key is missing while an external public key pin is configured")
	}
	if _, pubErr := os.Lstat(publicPath); pubErr == nil {
		return nil, nil, errors.New("policy signing key is missing while a public key anchor already exists")
	} else if !errors.Is(pubErr, os.ErrNotExist) {
		return nil, nil, pubErr
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	privateData := []byte(priv)
	if storage != nil {
		privateData, err = storage.Encrypt(privatePath, "policy-signing-key", 0, privateData)
		if err != nil {
			return nil, nil, err
		}
		privateData = append(privateData, '\n')
	}
	if err := secguard.AtomicWriteFile(privatePath, privateData, 0o600); err != nil {
		return nil, nil, err
	}
	if err := secguard.AtomicWriteFile(publicPath, pub, 0o644); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

func verifyOrWritePublicKey(path string, expected ed25519.PublicKey) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return secguard.AtomicWriteFile(path, expected, 0o644)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return errors.New("policy public key must be a regular non-symlink file not writable by group or others")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(b) != ed25519.PublicKeySize || !ed25519.PublicKey(b).Equal(expected) {
		return errors.New("policy public key does not match the private key")
	}
	return nil
}

// CanonicalPolicy returns the deterministic signed bytes of a policy envelope:
// blocks are copied and ordered by target, then id.
func CanonicalPolicy(envelope PolicyEnvelope) ([]byte, error) {
	envelope.Blocks = append([]contracts.PolicyBlock(nil), envelope.Blocks...)
	sort.Slice(envelope.Blocks, func(i, j int) bool {
		if envelope.Blocks[i].Target == envelope.Blocks[j].Target {
			return envelope.Blocks[i].ID < envelope.Blocks[j].ID
		}
		return envelope.Blocks[i].Target < envelope.Blocks[j].Target
	})
	return json.Marshal(envelope)
}

// DecodePolicyDocument strictly parses one policy document (unknown fields,
// trailing data and an unsupported envelope version are refused).
func DecodePolicyDocument(data []byte) (PolicyDocument, error) {
	var doc PolicyDocument
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return PolicyDocument{}, fmt.Errorf("policy document: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return PolicyDocument{}, errors.New("policy document contains trailing data")
	}
	if doc.Envelope.Version != DocumentVersion {
		return PolicyDocument{}, errors.New("unsupported policy document version")
	}
	return doc, nil
}
