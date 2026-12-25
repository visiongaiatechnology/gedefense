// STATUS: V6.4.0 AP-5
package secguard

// V6.4.0 AP 5 (B2c): StorageCipher KDF migration tests.
//
// v1 used HMAC-SHA-256 for the per-purpose AES key, v2 uses KMAC256. New
// documents are always v2; v1 documents stay readable while the MAC legacy window
// is open and are refused fail-closed once it is closed. The AAD binding
// (schema/node/purpose/path/sequence) must stay intact for both schemas.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func newStorageCipherFixture(t *testing.T) (*StorageCipher, string) {
	t.Helper()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x5c}, 32), 0o600); err != nil {
		t.Fatalf("write storage key: %v", err)
	}
	cipher, err := NewStorageCipher(keyPath, "kdf-test-node")
	if err != nil {
		t.Fatalf("new storage cipher: %v", err)
	}
	return cipher, dir
}

// sealLegacyV1Envelope builds a v1 envelope exactly the way the previous
// implementation wrote it (HMAC-SHA-256 KDF, v1 schema, no kdf field).
func sealLegacyV1Envelope(t *testing.T, storage *StorageCipher, path, purpose string, sequence uint64, plaintext []byte) []byte {
	t.Helper()
	key, err := storage.LegacyPurposeKey(purpose)
	if err != nil {
		t.Fatalf("legacy purpose key: %v", err)
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("aes: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("gcm: %v", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	aad := StorageAAD(EncryptedStorageSchemaV1, storage.nodeName, purpose, path, sequence)
	sealed := gcm.Seal(nil, nonce, plaintext, aad)
	digest := sha256.Sum256(aad)
	envelope := EncryptedStorageEnvelope{
		Schema: EncryptedStorageSchemaV1, Cipher: "AES-256-GCM", Purpose: purpose, Sequence: sequence,
		AADHash: hex.EncodeToString(digest[:]), Nonce: base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext: base64.RawURLEncoding.EncodeToString(sealed),
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal v1 envelope: %v", err)
	}
	return encoded
}

func TestStorageKDFWritesOnlyV2(t *testing.T) {
	storage, _ := newStorageCipherFixture(t)
	path := "/var/lib/vgt-gedefense/kdf-test.json"
	plaintext := []byte(`{"kdf":"kmac256-test"}`)
	sealed, err := storage.Encrypt(path, "kdf-test-purpose", 7, plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !bytes.Contains(sealed, []byte(EncryptedStorageSchemaV2)) {
		t.Fatalf("envelope does not carry the v2 schema: %s", sealed)
	}
	if !bytes.Contains(sealed, []byte(StorageKDFTokenV2)) {
		t.Fatalf("envelope does not carry the v2 KDF token: %s", sealed)
	}
	if bytes.Contains(sealed, []byte("VGT-GEDEFENSE-AES256GCM-KEY-V1")) {
		t.Fatal("envelope leaks the legacy KDF domain")
	}
	sequence := uint64(7)
	opened, legacy, err := storage.Decrypt(path, "kdf-test-purpose", sealed, &sequence)
	if err != nil || legacy || !bytes.Equal(opened, plaintext) {
		t.Fatalf("v2 roundtrip: plain=%q legacy=%v err=%v", opened, legacy, err)
	}
	// AAD binding: the same envelope at another path/purpose/sequence/node fails.
	for name, open := range map[string]func() ([]byte, bool, error){
		"path":    func() ([]byte, bool, error) { return storage.Decrypt(path+".other", "kdf-test-purpose", sealed, nil) },
		"purpose": func() ([]byte, bool, error) { return storage.Decrypt(path, "other-purpose", sealed, nil) },
		"sequence": func() ([]byte, bool, error) {
			wrong := uint64(8)
			return storage.Decrypt(path, "kdf-test-purpose", sealed, &wrong)
		},
	} {
		if _, _, err := open(); err == nil {
			t.Fatalf("v2 envelope opened with a mismatching %s", name)
		}
	}
}

func TestStorageKDFV1DualReadWindow(t *testing.T) {
	storage, _ := newStorageCipherFixture(t)
	path := "/var/lib/vgt-gedefense/legacy-store.json"
	plaintext := []byte(`{"legacy":true}`)
	sealed := sealLegacyV1Envelope(t, storage, path, "legacy-purpose", 3, plaintext)

	opened, legacy, err := storage.Decrypt(path, "legacy-purpose", sealed, nil)
	if err != nil || legacy || !bytes.Equal(opened, plaintext) {
		t.Fatalf("v1 envelope inside the window: plain=%q legacy=%v err=%v", opened, legacy, err)
	}

	// Closing the MAC window refuses v1 envelopes fail-closed, also through the
	// explicit migration reader (an old envelope is not plaintext).
	t.Setenv(MACLegacyVerifyEnv, "0")
	if _, _, err := storage.Decrypt(path, "legacy-purpose", sealed, nil); err == nil {
		t.Fatal("v1 envelope accepted after the MAC legacy window was closed")
	}
	if _, _, err := storage.DecryptForMigration(path, "legacy-purpose", sealed, nil); err == nil {
		t.Fatal("v1 envelope accepted by DecryptForMigration after the window was closed")
	}

	// New writes still work with the window closed and stay v2.
	sealedV2, err := storage.Encrypt(path, "legacy-purpose", 4, plaintext)
	if err != nil {
		t.Fatalf("v2 encrypt with closed legacy window: %v", err)
	}
	if _, _, err := storage.Decrypt(path, "legacy-purpose", sealedV2, nil); err != nil {
		t.Fatalf("v2 envelope rejected with closed legacy window: %v", err)
	}
}

func TestStorageKDFCrossSchemaRejected(t *testing.T) {
	storage, _ := newStorageCipherFixture(t)
	path := "/var/lib/vgt-gedefense/cross-schema.json"

	// A v1 ciphertext relabelled as v2 must not authenticate (different KDF and
	// different AAD token).
	legacy := sealLegacyV1Envelope(t, storage, path, "cross-purpose", 0, []byte("secret"))
	var envelope EncryptedStorageEnvelope
	if err := json.Unmarshal(legacy, &envelope); err != nil {
		t.Fatalf("decode v1 envelope: %v", err)
	}
	relabelled := envelope
	relabelled.Schema = EncryptedStorageSchemaV2
	relabelled.KDF = StorageKDFTokenV2
	encoded, err := json.Marshal(relabelled)
	if err != nil {
		t.Fatalf("marshal relabelled envelope: %v", err)
	}
	if _, _, err := storage.Decrypt(path, "cross-purpose", encoded, nil); err == nil {
		t.Fatal("relabelled v1 ciphertext authenticated as v2")
	}

	// A v2 envelope with a foreign KDF token is refused before any crypto.
	v2Envelope, err := storage.Encrypt(path, "cross-purpose", 0, []byte("secret"))
	if err != nil {
		t.Fatalf("encrypt v2: %v", err)
	}
	var parsed EncryptedStorageEnvelope
	if err := json.Unmarshal(v2Envelope, &parsed); err != nil {
		t.Fatalf("decode v2 envelope: %v", err)
	}
	parsed.KDF = "hmac-sha256"
	encoded, err = json.Marshal(parsed)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}
	if _, _, err := storage.Decrypt(path, "cross-purpose", encoded, nil); err == nil {
		t.Fatal("v2 envelope with a mismatching KDF token was accepted")
	}

	// A v1 envelope that claims a KDF token is refused as a binding mismatch.
	if _, _, err := storage.Decrypt(path, "cross-purpose", sealWithKDF(t, envelope, StorageKDFTokenV2), nil); err == nil {
		t.Fatal("v1 envelope with a v2 KDF token was accepted")
	}

	// Unknown schemas are refused and are not treated as plaintext.
	unknown := append([]byte(nil), legacy...)
	unknown = bytes.Replace(unknown, []byte(EncryptedStorageSchemaV1), []byte("vgt-gedefense-aes256gcm-v9"), 1)
	if _, _, err := storage.Decrypt(path, "cross-purpose", unknown, nil); err == nil {
		t.Fatal("unknown storage schema was accepted")
	}
}

func sealWithKDF(t *testing.T, envelope EncryptedStorageEnvelope, kdf string) []byte {
	t.Helper()
	envelope.KDF = kdf
	encoded, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return encoded
}

func TestStorageDecryptForMigrationStillAcceptsPlaintext(t *testing.T) {
	storage, _ := newStorageCipherFixture(t)
	plain := []byte(`{"legacy":"plaintext"}`)
	opened, legacy, err := storage.DecryptForMigration("/var/lib/vgt-gedefense/plain.json", "plain-purpose", plain, nil)
	if err != nil || !legacy || !bytes.Equal(opened, plain) {
		t.Fatalf("plaintext migration read: legacy=%v err=%v", legacy, err)
	}
	if _, _, err := storage.Decrypt("/var/lib/vgt-gedefense/plain.json", "plain-purpose", plain, nil); err == nil {
		t.Fatal("strict Decrypt accepted plaintext")
	}
}
