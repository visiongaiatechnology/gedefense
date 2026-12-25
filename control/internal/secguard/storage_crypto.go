package secguard

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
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
)

// EncryptedStorageSchema is the schema this build writes: v2, KMAC256 KDF. The
// legacy v1 schema is read-only (see kdf_storage.go and openEnvelope).
const EncryptedStorageSchema = EncryptedStorageSchemaV2

type EncryptedStorageEnvelope struct {
	Schema string `json:"schema"`
	Cipher string `json:"cipher"`
	// KDF names the key-derivation function of the envelope (empty for v1).
	KDF        string `json:"kdf,omitempty"`
	Purpose    string `json:"purpose"`
	Sequence   uint64 `json:"sequence,omitempty"`
	AADHash    string `json:"aad_sha256"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

type StorageCipher struct {
	rootKey  []byte
	nodeName string
}

func NewStorageCipher(keyPath, nodeName string) (*StorageCipher, error) {
	if keyPath == "" {
		return nil, nil
	}
	if !filepath.IsAbs(keyPath) {
		return nil, errors.New("storage key path must be absolute")
	}
	info, err := os.Lstat(keyPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("storage key must be a regular non-symlink file")
	}
	mode := info.Mode().Perm()
	if mode&0o007 != 0 || mode&0o020 != 0 || mode&0o010 != 0 {
		return nil, errors.New("storage key must not be world-accessible or group-writable/executable")
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32 {
		return nil, errors.New("storage key must contain exactly 32 random bytes")
	}
	if strings.TrimSpace(nodeName) == "" {
		nodeName = "unnamed-node"
	}
	// FIND-023: the file image is copied into the cipher; drop the temporary slice
	// before it can survive until the next GC cycle.
	cipher := &StorageCipher{rootKey: append([]byte(nil), raw...), nodeName: nodeName}
	clear(raw)
	return cipher, nil
}

// NodeName reports the node name bound into every AAD of this cipher. It is
// read-only metadata, never key material, so callers such as the evidence
// rotation manifest can name the node without reaching into unexported fields.
func (c *StorageCipher) NodeName() string {
	if c == nil {
		return ""
	}
	return c.nodeName
}

// StorageAAD binds an envelope to its schema, node, purpose, path and sequence.
// The schema token is the one the document was written with, so a v1 document
// keeps its exact historical AAD while v2 documents are bound to the v2 token.
func StorageAAD(schema, nodeName, purpose, path string, sequence uint64) []byte {
	cleaned := filepath.Clean(path)
	return []byte(fmt.Sprintf("%s\x00node=%s\x00purpose=%s\x00path=%s\x00sequence=%d", schema, nodeName, purpose, cleaned, sequence))
}

func (c *StorageCipher) Encrypt(path, purpose string, sequence uint64, plaintext []byte) ([]byte, error) {
	// New documents are always written with the KMAC256 KDF (v2). The legacy
	// HMAC-SHA-256 derivation exists only for read-only decryption.
	key, err := c.DeriveKeyV2(purpose)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := StorageAAD(EncryptedStorageSchemaV2, c.nodeName, purpose, path, sequence)
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	digest := sha256.Sum256(aad)
	envelope := EncryptedStorageEnvelope{
		Schema: EncryptedStorageSchemaV2, Cipher: "AES-256-GCM", KDF: StorageKDFTokenV2,
		Purpose: purpose, Sequence: sequence,
		AADHash: hex.EncodeToString(digest[:]), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(sealed),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	return encoded, nil
}

// isEncryptedStorageSchema reports whether schema names an envelope this build
// can read: the current v2 schema or the read-only v1 schema.
func isEncryptedStorageSchema(schema string) bool {
	return schema == EncryptedStorageSchemaV2 || schema == EncryptedStorageSchemaV1
}

// ErrStoragePlaintext is returned when a document is not an authenticated envelope although a
// master key is configured. It is never a reason to fall back to plaintext.
var ErrStoragePlaintext = errors.New("plaintext storage document refused while a master key is configured")

// Decrypt opens an authenticated storage envelope.
//
// A configured master key is an absolute requirement, not an option with a fallback: a document
// that is not an envelope of EncryptedStorageSchema is an error. The previous implementation
// returned the raw bytes with legacy=true instead, so any writer with access to the state
// directory could replace an encrypted checkpoint, verification watermark or policy floor with
// plaintext JSON and have it accepted as a legacy document - a silent downgrade of exactly the
// artifacts whose authenticity the encryption was supposed to guarantee.
//
// Plaintext is therefore only accepted by DecryptForMigration, which a caller has to choose
// explicitly, and only for stores whose payload is independently authenticated or whose upgrade
// path is intentional. The legacy return value is kept for source compatibility with the
// migration-capable stores and is always false on this path.
func (c *StorageCipher) Decrypt(path, purpose string, data []byte, expectedSequence *uint64) ([]byte, bool, error) {
	if c == nil {
		return nil, false, errors.New("storage cipher unavailable")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, errors.New("encrypted storage document is empty")
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil || !isEncryptedStorageSchema(probe.Schema) {
		return nil, false, fmt.Errorf("%w: %s", ErrStoragePlaintext, path)
	}
	plaintext, err := c.openEnvelope(path, purpose, trimmed, expectedSequence)
	if err != nil {
		return nil, false, err
	}
	return plaintext, false, nil
}

// isPlaintextMigrationRefusedPurpose reports storage purposes that must never
// accept unencrypted plaintext on runtime migration paths when a StorageCipher
// is configured (FIND-015 / FIND-017).
func isPlaintextMigrationRefusedPurpose(purpose string) bool {
	return purpose == "policy-signing-key" ||
		purpose == "incident-record" ||
		strings.HasSuffix(purpose, "-signing-key")
}

// DecryptForMigration is the explicit legacy/migration reader.
//
// It accepts an unencrypted document (returning legacy=true) so a store written before a storage
// key was configured can be migrated, and it is intentionally NOT a fallback of Decrypt: every
// call site names the migration it performs. Private signing keys and runtime incident records
// are refused fail-closed when a storage cipher is configured.
func (c *StorageCipher) DecryptForMigration(path, purpose string, data []byte, expectedSequence *uint64) ([]byte, bool, error) {
	if c == nil {
		return nil, false, errors.New("storage cipher unavailable")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, false, errors.New("encrypted storage document is empty")
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(trimmed, &probe); err != nil || !isEncryptedStorageSchema(probe.Schema) {
		if isPlaintextMigrationRefusedPurpose(purpose) {
			return nil, false, fmt.Errorf("%w: %s", ErrStoragePlaintext, path)
		}
		// Explicit migration mode: hand the plaintext to the caller, which decides whether it
		// is a valid legacy document and re-encrypts it.
		return append([]byte(nil), data...), true, nil
	}
	plaintext, err := c.openEnvelope(path, purpose, trimmed, expectedSequence)
	if err != nil {
		return nil, false, err
	}
	return plaintext, false, nil
}

// openEnvelope authenticates and decrypts one envelope. Callers must have established that the
// document is an envelope; plaintext never reaches this function.
func (c *StorageCipher) openEnvelope(path, purpose string, trimmed []byte, expectedSequence *uint64) ([]byte, error) {
	envelope, err := DecodeEncryptedStorageEnvelope(trimmed)
	if err != nil {
		return nil, err
	}
	if !isEncryptedStorageSchema(envelope.Schema) || envelope.Cipher != "AES-256-GCM" || envelope.Purpose != purpose {
		return nil, errors.New("encrypted envelope binding mismatch")
	}
	// The KDF token is part of the schema binding: v2 must name KMAC256, v1 must
	// carry no token. A document that mixes them is a downgrade attempt.
	if envelope.Schema == EncryptedStorageSchemaV2 && envelope.KDF != StorageKDFTokenV2 {
		return nil, errors.New("encrypted envelope KDF binding mismatch")
	}
	if envelope.Schema == EncryptedStorageSchemaV1 && envelope.KDF != "" {
		return nil, errors.New("encrypted envelope KDF binding mismatch")
	}
	if expectedSequence != nil && envelope.Sequence != *expectedSequence {
		return nil, errors.New("encrypted record sequence mismatch")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(envelope.Nonce)
	if err != nil {
		return nil, errors.New("encrypted envelope nonce is malformed")
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, errors.New("encrypted envelope ciphertext is malformed")
	}
	aad := StorageAAD(envelope.Schema, c.nodeName, purpose, path, envelope.Sequence)
	digest := sha256.Sum256(aad)
	provided, err := hex.DecodeString(envelope.AADHash)
	if err != nil || !hmac.Equal(provided, digest[:]) {
		return nil, errors.New("encrypted envelope AAD binding mismatch")
	}
	var key []byte
	if envelope.Schema == EncryptedStorageSchemaV1 {
		// Read-only legacy path: refused fail-closed once the MAC window is closed.
		if !MACLegacyVerifyEnabled() {
			return nil, ErrMACLegacyVerifyDisabled
		}
		key, err = c.LegacyPurposeKey(purpose)
	} else {
		key, err = c.DeriveKeyV2(purpose)
	}
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() || len(ciphertext) < gcm.Overhead() {
		return nil, errors.New("encrypted envelope sizes are invalid")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("encrypted storage authentication failed")
	}
	return plaintext, nil
}

func DecodeEncryptedStorageEnvelope(data []byte) (EncryptedStorageEnvelope, error) {
	var envelope EncryptedStorageEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&envelope); err != nil {
		return EncryptedStorageEnvelope{}, fmt.Errorf("encrypted envelope: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return EncryptedStorageEnvelope{}, errors.New("encrypted envelope contains trailing data")
	}
	return envelope, nil
}

func ReadBoundedPrivateFile(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("state file must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("state file must not be group/world accessible")
	}
	if info.Size() < 0 || info.Size() > max {
		return nil, errors.New("state file exceeds configured size bound")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max+1))
}

// Destroy securely zeroizes the master root key in memory (Pattern RS-001 / Zero-Trust Lifetime).
func (c *StorageCipher) Destroy() {
	if c != nil && c.rootKey != nil {
		clear(c.rootKey)
		c.rootKey = nil
		c.nodeName = ""
	}
}
