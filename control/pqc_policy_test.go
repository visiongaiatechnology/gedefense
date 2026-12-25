// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2a) tests for the runtime ML-DSA-87 facade and the policy
// snapshot migration:
//   - key material is created/loaded through the StorageCipher envelope, never in
//     the clear when a storage cipher is configured, and the public anchor is
//     pinned to the private key;
//   - new policy snapshots are strict V2 (ML-DSA-87 + domain + key ID), V1
//     documents keep verifying during the dual-verify window and are rejected
//     once GEDEFENSE_PQC_LEGACY_VERIFY is closed;
//   - tampered, cross-domain, mixed-algorithm and unknown-schema documents are
//     refused fail-closed.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// pqcTestStorageKey writes a valid 32-byte storage key (0600) and returns a
// StorageCipher for it.
func pqcTestStorageCipher(t *testing.T) (*StorageCipher, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "storage.key")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0x42}, 32), 0o600); err != nil {
		t.Fatalf("write storage key: %v", err)
	}
	cipher, err := NewStorageCipher(path, "pqc-test-node")
	if err != nil {
		t.Fatalf("new storage cipher: %v", err)
	}
	return cipher, path
}

func pqcTestPolicyConfig(t *testing.T) PolicyConfig {
	t.Helper()
	dir := t.TempDir()
	storagePath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(storagePath, bytes.Repeat([]byte{0x24}, 32), 0o600); err != nil {
		t.Fatalf("write storage key: %v", err)
	}
	return PolicyConfig{
		StateFile:      filepath.Join(dir, "policy.json"),
		SigningKeyFile: filepath.Join(dir, "policy.key"),
		PublicKeyFile:  filepath.Join(dir, "policy.pub"),
		StorageKeyFile: storagePath,
		RequireSigned:  true,
	}
}

func TestPQCLegacyVerifyFlag(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "0": false, "false": false, "off": false, "no": false, "disabled": false, "garbage": false,
		"1": true, "true": true, "on": true, "yes": true, "enabled": true, " ON ": true,
	} {
		t.Setenv(pqcLegacyVerifyEnv, value)
		if got := pqcLegacyVerifyEnabled(); got != want {
			t.Fatalf("%s=%q enabled=%v, want %v", pqcLegacyVerifyEnv, value, got, want)
		}
	}
}

func TestPQCRuntimeSignerLifecycle(t *testing.T) {
	cipher, _ := pqcTestStorageCipher(t)
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "runtime.mldsa87")
	publicPath := filepath.Join(dir, "runtime.mldsa87.pub")

	signer, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainPolicySnapshot)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}
	if signer.KeyID() == "" || len(signer.PublicKeyBytes()) != pqc.MLDSA87PublicKeySize {
		t.Fatalf("signer identity incomplete: keyID=%q pub=%d", signer.KeyID(), len(signer.PublicKeyBytes()))
	}
	payload := []byte(`{"policy":"canonical"}`)
	signature, createdAt, err := signer.sign(payload)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if len(signature) != pqc.MLDSA87SignatureSize || createdAt.IsZero() {
		t.Fatalf("signature envelope incomplete: len=%d created=%v", len(signature), createdAt)
	}
	if err := signer.verify(payload, signature); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if err := signer.verify([]byte("tampered"), signature); err == nil {
		t.Fatal("tampered payload verified")
	}
	tampered := append([]byte(nil), signature...)
	tampered[0] ^= 0x01
	if err := signer.verify(payload, tampered); err == nil {
		t.Fatal("tampered signature verified")
	}

	// Private material must not appear in the persisted files in the clear.
	seed, err := signer.private.Encode()
	if err != nil {
		t.Fatalf("encode seed: %v", err)
	}
	privateRaw, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private key file: %v", err)
	}
	if bytes.Contains(privateRaw, seed) {
		t.Fatal("ML-DSA-87 seed is stored in the clear although a storage cipher is configured")
	}
	clear(seed)
	if info, statErr := os.Stat(privatePath); statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("private key file mode is not 0600: %v %v", info, statErr)
	}
	if info, statErr := os.Stat(publicPath); statErr != nil || info.Mode().Perm() != 0o644 {
		t.Fatalf("public key file mode is not 0644: %v %v", info, statErr)
	}

	// Reloading from disk must yield the same identity and accept the old
	// signature: the public anchor is derived from the seed.
	reloaded, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainPolicySnapshot)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	if reloaded.KeyID() != signer.KeyID() || !bytes.Equal(reloaded.PublicKeyBytes(), signer.PublicKeyBytes()) {
		t.Fatal("reloaded signer identity changed")
	}
	if err := reloaded.verify(payload, signature); err != nil {
		t.Fatalf("reloaded signer rejected the earlier signature: %v", err)
	}

	// Domain separation: the same key material bound to another domain must not
	// verify the policy signature.
	foreignDomain, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainForensics)
	if err != nil {
		t.Fatalf("create foreign-domain signer: %v", err)
	}
	if err := foreignDomain.verify(payload, signature); err == nil {
		t.Fatal("signature verified under a different FIPS 204 context")
	}
}

func TestPQCRuntimeSignerFailsClosed(t *testing.T) {
	cipher, _ := pqcTestStorageCipher(t)
	dir := t.TempDir()
	privatePath := filepath.Join(dir, "runtime.mldsa87")
	publicPath := filepath.Join(dir, "runtime.mldsa87.pub")
	signer, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainPolicySnapshot)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}

	// A swapped public key anchor is refused instead of silently re-created.
	otherPrivatePath := filepath.Join(dir, "other.mldsa87")
	otherPublicPath := filepath.Join(dir, "other.mldsa87.pub")
	if _, err := newRuntimePQCSigner(cipher, otherPrivatePath, otherPublicPath, "runtime-test-key", pqc.DomainPolicySnapshot); err != nil {
		t.Fatalf("create second signer: %v", err)
	}
	otherPublic, err := os.ReadFile(otherPublicPath)
	if err != nil {
		t.Fatalf("read second public key: %v", err)
	}
	if err := os.WriteFile(publicPath, otherPublic, 0o644); err != nil {
		t.Fatalf("overwrite public key: %v", err)
	}
	if _, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainPolicySnapshot); err == nil {
		t.Fatal("signer accepted a public key anchor that does not match the private key")
	}

	// Corrupting the encrypted seed is an error, never a new key.
	if err := os.WriteFile(publicPath, signer.PublicKeyBytes(), 0o644); err != nil {
		t.Fatalf("restore public key: %v", err)
	}
	corrupt, err := os.ReadFile(privatePath)
	if err != nil {
		t.Fatalf("read private key: %v", err)
	}
	if len(corrupt) > 8 {
		corrupt[len(corrupt)/2] ^= 0xff
	}
	if err := os.WriteFile(privatePath, corrupt, 0o600); err != nil {
		t.Fatalf("corrupt private key: %v", err)
	}
	if _, err := newRuntimePQCSigner(cipher, privatePath, publicPath, "runtime-test-key", pqc.DomainPolicySnapshot); err == nil {
		t.Fatal("signer accepted a corrupted encrypted seed")
	}
}

// TestPolicyV2WriteAndReload proves that new snapshots are strict V2 documents
// and that a restarted store verifies them without the legacy path.
func TestPolicyV2WriteAndReload(t *testing.T) {
	cfg := pqcTestPolicyConfig(t)
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := store.Persist("node-a", "observe", "observe", nil); err != nil {
		t.Fatalf("persist: %v", err)
	}

	raw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	doc, _, err := store.decodeDocumentFrom(cfg.StateFile, "policy-state", raw)
	if err != nil {
		t.Fatalf("decode persisted policy: %v", err)
	}
	if doc.Schema != pqcSchemaV2 || doc.Algorithm != pqcAlgorithmMLDSA87 ||
		doc.KeyID != store.pqcSigner.KeyID() || doc.CreatedAt == nil || doc.CreatedAt.IsZero() {
		t.Fatalf("persisted document is not a strict V2 envelope: %+v", doc)
	}
	signature, err := decodeRuntimePQCSignature(doc.Signature)
	if err != nil || len(signature) != pqc.MLDSA87SignatureSize {
		t.Fatalf("persisted V2 signature is malformed: %v (%d bytes)", err, len(signature))
	}
	if strings.Contains(doc.Signature, " ") {
		t.Fatal("signature is not base64url encoded")
	}

	reloaded, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	envelope, err := reloaded.Load()
	if err != nil {
		t.Fatalf("load V2 policy: %v", err)
	}
	if envelope.Generation != 1 || envelope.NodeName != "node-a" {
		t.Fatalf("loaded envelope = %+v", envelope)
	}
	if signer := reloaded.Status().Signer; !strings.HasPrefix(signer, "ml-dsa-87:") {
		t.Fatalf("status signer is %q, want the V2 label", signer)
	}
}

// legacyPolicyDocument builds a signed V1 document for the given envelope with
// the store's legacy Ed25519 key.
func legacyPolicyDocument(t *testing.T, store *PolicyStore, envelope PolicyEnvelope) PolicyDocument {
	t.Helper()
	payload, err := canonicalPolicy(envelope)
	if err != nil {
		t.Fatalf("canonical policy: %v", err)
	}
	return PolicyDocument{
		Envelope:  envelope,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(store.privateKey, payload)),
	}
}

// TestPolicyLegacyV1DualVerify covers the migration window: V1 documents are
// accepted while legacy verification is enabled, rejected when it is closed, and
// new writes never fall back to V1.
func TestPolicyLegacyV1DualVerify(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	cfg := pqcTestPolicyConfig(t)
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	envelope := PolicyEnvelope{
		Version: policyDocumentVersion, Generation: 1, NodeName: "legacy-node",
		Enforcement: "observe", XDRMode: "observe", UpdatedAt: time.Now().UTC(),
	}
	if err := store.writeDocument(legacyPolicyDocument(t, store, envelope)); err != nil {
		t.Fatalf("write V1 document: %v", err)
	}

	legacyReader, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create legacy reader: %v", err)
	}
	loaded, err := legacyReader.Load()
	if err != nil {
		t.Fatalf("V1 document rejected inside the dual-verify window: %v", err)
	}
	if loaded.NodeName != "legacy-node" || loaded.Generation != 1 {
		t.Fatalf("V1 envelope = %+v", loaded)
	}
	if signer := legacyReader.Status().Signer; !strings.HasPrefix(signer, "ed25519:") {
		t.Fatalf("V1 status signer is %q, want the legacy label", signer)
	}

	// Closing the window must refuse the V1 document fail-closed.
	t.Setenv(pqcLegacyVerifyEnv, "0")
	closedReader, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create closed-window reader: %v", err)
	}
	if _, err := closedReader.Load(); err == nil {
		t.Fatal("V1 document was accepted after the legacy verification window was closed")
	}
	if closedReader.Status().Verified {
		t.Fatal("status claims a verified policy for a refused V1 document")
	}

	// A V2 document keeps verifying with the window closed.
	t.Setenv(pqcLegacyVerifyEnv, "1")
	if err := legacyReader.Persist("legacy-node", "observe", "observe", nil); err != nil {
		t.Fatalf("persist V2: %v", err)
	}
	t.Setenv(pqcLegacyVerifyEnv, "0")
	v2Reader, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create V2 reader: %v", err)
	}
	if _, err := v2Reader.Load(); err != nil {
		t.Fatalf("V2 document was rejected with the legacy window closed: %v", err)
	}
}

// TestPolicyDowngradeIsRejected checks the fail-closed matrix for mixed or
// downgraded signature envelopes.
func TestPolicyDowngradeIsRejected(t *testing.T) {
	cfg := pqcTestPolicyConfig(t)
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	if err := store.Persist("node-a", "observe", "observe", nil); err != nil {
		t.Fatalf("persist: %v", err)
	}
	raw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatalf("read state: %v", err)
	}
	doc, _, err := store.decodeDocumentFrom(cfg.StateFile, "policy-state", raw)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}

	cases := map[string]func(*PolicyDocument){
		"unknown schema":        func(d *PolicyDocument) { d.Schema = 3 },
		"mixed algorithm":       func(d *PolicyDocument) { d.Algorithm = "ed25519" },
		"missing algorithm":     func(d *PolicyDocument) { d.Algorithm = "" },
		"foreign key id":        func(d *PolicyDocument) { d.KeyID = strings.Repeat("ab", pqcKeyIDBytes) },
		"missing creation time": func(d *PolicyDocument) { d.CreatedAt = nil },
		"truncated signature":   func(d *PolicyDocument) { d.Signature = d.Signature[:len(d.Signature)-8] },
		"V2 signature as legacy": func(d *PolicyDocument) {
			d.Schema = pqcSchemaV2
			d.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
		},
		"tampered envelope":          func(d *PolicyDocument) { d.Envelope.NodeName = "attacker" },
		"schema 1 with PQ signature": func(d *PolicyDocument) { d.Schema = 1 },
	}
	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			candidate := doc
			mutate(&candidate)
			encoded, err := store.encodeDocumentFor(cfg.StateFile, "policy-state", candidate)
			if err != nil {
				t.Fatalf("encode candidate: %v", err)
			}
			if err := atomicWriteFile(cfg.StateFile, encoded, 0o600); err != nil {
				t.Fatalf("write candidate: %v", err)
			}
			reader, err := NewPolicyStore(cfg)
			if err != nil {
				t.Fatalf("create reader: %v", err)
			}
			if _, err := reader.Load(); err == nil {
				t.Fatalf("%s candidate was accepted", name)
			}
			if reader.Status().Verified {
				t.Fatalf("%s candidate left the store in a verified state", name)
			}
		})
	}
}

// TestPolicyCrossDomainSignatureIsRejected proves that a valid ML-DSA-87
// signature produced for another artifact class (different FIPS 204 context)
// cannot be replayed as a policy signature.
func TestPolicyCrossDomainSignatureIsRejected(t *testing.T) {
	cfg := pqcTestPolicyConfig(t)
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	envelope := PolicyEnvelope{
		Version: policyDocumentVersion, Generation: 1, NodeName: "node-a",
		Enforcement: "observe", XDRMode: "observe", UpdatedAt: time.Now().UTC(),
	}
	payload, err := canonicalPolicy(envelope)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	foreignSignature, err := pqc.Sign(store.pqcSigner.private, pqc.DomainForensics, payload)
	if err != nil {
		t.Fatalf("cross-domain sign: %v", err)
	}
	createdAt := time.Now().UTC()
	doc := PolicyDocument{
		Envelope: envelope, Signature: base64.RawURLEncoding.EncodeToString(foreignSignature),
		Schema: pqcSchemaV2, Algorithm: pqcAlgorithmMLDSA87, KeyID: store.pqcSigner.KeyID(), CreatedAt: &createdAt,
	}
	if err := store.writeDocument(doc); err != nil {
		t.Fatalf("write cross-domain document: %v", err)
	}
	reader, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create reader: %v", err)
	}
	if _, err := reader.Load(); err == nil {
		t.Fatal("cross-domain signature was accepted as a policy signature")
	}

	// Sanity: the very same payload signed with the policy domain is accepted.
	policySignature, err := pqc.Sign(store.pqcSigner.private, pqc.DomainPolicySnapshot, payload)
	if err != nil {
		t.Fatalf("policy-domain sign: %v", err)
	}
	doc.Signature = base64.RawURLEncoding.EncodeToString(policySignature)
	if err := store.writeDocument(doc); err != nil {
		t.Fatalf("write policy-domain document: %v", err)
	}
	if _, err := reader.Load(); err != nil {
		t.Fatalf("policy-domain signature was rejected: %v", err)
	}
}

// TestPolicyKeyStorePathsAreEncrypted pins that the persisted key material is
// encrypted and that the V2 public anchor is a separate readable file.
func TestPolicyKeyStorePathsAreEncrypted(t *testing.T) {
	cfg := pqcTestPolicyConfig(t)
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create store: %v", err)
	}
	seed, err := store.pqcSigner.private.Encode()
	if err != nil {
		t.Fatalf("encode seed: %v", err)
	}
	defer clear(seed)
	privateRaw, err := os.ReadFile(cfg.SigningKeyFile + ".mldsa87")
	if err != nil {
		t.Fatalf("read PQC seed file: %v", err)
	}
	if bytes.Contains(privateRaw, seed) {
		t.Fatal("PQC seed is stored in the clear")
	}
	if !strings.Contains(string(privateRaw), "vgt-gedefense-aes256gcm") {
		t.Fatalf("PQC seed file is not a storage envelope: %s", hex.EncodeToString(privateRaw[:min(32, len(privateRaw))]))
	}
	publicRaw, err := os.ReadFile(cfg.PublicKeyFile + ".mldsa87")
	if err != nil {
		t.Fatalf("read PQC public key: %v", err)
	}
	if len(publicRaw) != pqc.MLDSA87PublicKeySize || !bytes.Equal(publicRaw, store.pqcSigner.PublicKeyBytes()) {
		t.Fatalf("PQC public key anchor = %d bytes, want %d", len(publicRaw), pqc.MLDSA87PublicKeySize)
	}
}

func TestPolicyRejectsPlaintextPrivateKeyMigrationAndEnforcesPinsAndGenerationCeiling(t *testing.T) {
	// 1. DecryptForMigration refuses plaintext private signing keys when storage != nil.
	cipher, storageKeyPath := pqcTestStorageCipher(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := cipher.DecryptForMigration("/var/lib/vgt/gedefense/policy.ed25519", "policy-signing-key", priv, nil); !errors.Is(err, errStoragePlaintext) {
		t.Fatalf("DecryptForMigration accepted plaintext policy signing key: err=%v", err)
	}

	// 2. NewPolicyStore refuses plaintext 64-byte Ed25519 private key when StorageKeyFile is configured.
	dir := t.TempDir()
	privPath := filepath.Join(dir, "policy.ed25519")
	pubPath := filepath.Join(dir, "policy.ed25519.pub")
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := PolicyConfig{
		StateFile:      filepath.Join(dir, "policy.json"),
		SigningKeyFile: privPath,
		PublicKeyFile:  pubPath,
		StorageKeyFile: storageKeyPath,
		RequireSigned:  true,
	}
	if _, err := NewPolicyStore(cfg); err == nil {
		t.Fatal("NewPolicyStore accepted plaintext Ed25519 private key when StorageKeyFile is configured")
	}
	// File must NOT have been silently re-encrypted.
	afterRaw, readErr := os.ReadFile(privPath)
	if readErr != nil || !bytes.Equal(afterRaw, priv) {
		t.Fatalf("plaintext private key file was modified on rejected load: err=%v", readErr)
	}

	// 3. loadPermitBrokerSigningKey refuses plaintext key when cipher != nil.
	if got := loadPermitBrokerSigningKey(privPath, cipher); got != nil {
		t.Fatal("loadPermitBrokerSigningKey accepted plaintext Ed25519 key when StorageCipher is configured")
	}

	// 4. External public-key pinning (Ed25519 + ML-DSA-87) accepts matching pins and rejects mismatched pins.
	cfg2 := pqcTestPolicyConfig(t)
	store2, err := NewPolicyStore(cfg2)
	if err != nil {
		t.Fatalf("create store2: %v", err)
	}
	pqcDigest := sha256.Sum256(store2.pqcSigner.PublicKeyBytes())
	edPinFile := filepath.Join(t.TempDir(), "pinned.ed25519.pub")
	pqcPinFile := filepath.Join(t.TempDir(), "pinned.mldsa87.pub")
	if err := os.WriteFile(edPinFile, store2.TrustedPublicKey(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pqcPinFile, store2.pqcSigner.PublicKeyBytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv(policyPinnedPubKeyFileEnv, edPinFile)
	t.Setenv(policyPQCPinnedPubKeyFileEnv, pqcPinFile)
	t.Setenv(policyPQCPinnedPubKeySHA256Env, hex.EncodeToString(pqcDigest[:]))
	if _, err := NewPolicyStore(cfg2); err != nil {
		t.Fatalf("matching external pins rejected: %v", err)
	}

	// Mismatched Ed25519 pin must fail closed.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := os.WriteFile(edPinFile, otherPub, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPolicyStore(cfg2); err == nil {
		t.Fatal("mismatched external Ed25519 public-key pin was accepted")
	}
	if err := os.WriteFile(edPinFile, store2.TrustedPublicKey(), 0o644); err != nil {
		t.Fatal(err)
	}

	// Mismatched PQC SHA-256 pin must fail closed.
	t.Setenv(policyPQCPinnedPubKeySHA256Env, strings.Repeat("0", 64))
	if _, err := NewPolicyStore(cfg2); err == nil {
		t.Fatal("mismatched external PQC public-key pin was accepted")
	}
	t.Setenv(policyPQCPinnedPubKeySHA256Env, "")
	t.Setenv(policyPinnedPubKeyFileEnv, "")
	t.Setenv(policyPQCPinnedPubKeyFileEnv, "")

	// 5. Missing SigningKeyFile while PublicKeyFile already exists must fail closed.
	if err := os.Remove(cfg2.SigningKeyFile); err != nil {
		t.Fatal(err)
	}
	if _, err := NewPolicyStore(cfg2); err == nil {
		t.Fatal("NewPolicyStore regenerated signing key despite pre-existing public key anchor")
	}

	// 6. Upper generation sanity check rejects astronomical forged generations.
	cfg3 := pqcTestPolicyConfig(t)
	store3, err := NewPolicyStore(cfg3)
	if err != nil {
		t.Fatal(err)
	}
	if err := store3.Persist("node-a", "observe", "observe", nil); err != nil {
		t.Fatal(err)
	}
	extremeEnvelope := PolicyEnvelope{
		Version: policyDocumentVersion, Generation: maxPolicyGeneration + 1,
		NodeName: "node-a", Enforcement: "observe", XDRMode: "observe", UpdatedAt: time.Now().UTC(),
	}
	payload, err := canonicalPolicy(extremeEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := store3.signPolicyDocument(extremeEnvelope, payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := store3.writeDocument(doc); err != nil {
		t.Fatal(err)
	}
	if _, err := store3.Load(); err == nil {
		t.Fatal("policy Load accepted generation above sanity ceiling")
	}
}
