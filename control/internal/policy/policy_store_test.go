// STATUS: GOLD
package policy

// Wave 2B package tests for the extracted signed policy store. The document
// crypto seam is a deterministic test Ed25519 signer (the production V2
// ML-DSA-87 scheme is covered by the root pqc_policy_test.go through the real
// runtime signer); these tests pin Persist/Load, anti-rollback, last-known-good
// recovery, trust projection and the fail-closed signature requirement.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

type testDocumentCrypto struct {
	pub          ed25519.PublicKey
	priv         ed25519.PrivateKey
	rejectVerify bool
}

var testDocumentDomain = []byte("TEST-POLICY-DOCUMENT-V1\n")

func (c *testDocumentCrypto) Init(_ config.PolicyConfig, _ *secguard.StorageCipher, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) error {
	c.pub = append(ed25519.PublicKey(nil), publicKey...)
	c.priv = append(ed25519.PrivateKey(nil), privateKey...)
	return nil
}

func (c *testDocumentCrypto) SignerLabel() string {
	if len(c.pub) != ed25519.PublicKeySize {
		return ""
	}
	return "test-ed25519:" + hex.EncodeToString(c.pub[:8])
}

func (c *testDocumentCrypto) SignDocument(envelope PolicyEnvelope, payload []byte) (PolicyDocument, error) {
	now := time.Now().UTC()
	signature := ed25519.Sign(c.priv, append(append([]byte(nil), testDocumentDomain...), payload...))
	return PolicyDocument{
		Envelope:  envelope,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
		Schema:    1,
		Algorithm: "test-ed25519",
		KeyID:     "test-key",
		CreatedAt: &now,
	}, nil
}

func (c *testDocumentCrypto) VerifyDocument(doc PolicyDocument, payload []byte) (string, error) {
	if c.rejectVerify {
		return "", errors.New("injected signature rejection")
	}
	signature, err := base64.RawURLEncoding.DecodeString(doc.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return "", errors.New("malformed test signature")
	}
	if !ed25519.Verify(c.pub, append(append([]byte(nil), testDocumentDomain...), payload...), signature) {
		return "", errors.New("test signature mismatch")
	}
	return c.SignerLabel(), nil
}

func (c *testDocumentCrypto) DocumentSignerLabel(_ PolicyDocument) string { return c.SignerLabel() }

func newTestPolicyStore(t *testing.T, requireSigned bool) (*Store, *testDocumentCrypto, config.PolicyConfig) {
	t.Helper()
	dir := t.TempDir()
	storagePath := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(storagePath, make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.PolicyConfig{
		StateFile:      filepath.Join(dir, "policy.json"),
		SigningKeyFile: filepath.Join(dir, "policy.key"),
		PublicKeyFile:  filepath.Join(dir, "policy.pub"),
		StorageKeyFile: storagePath,
		RequireSigned:  requireSigned,
	}
	crypto := &testDocumentCrypto{}
	store, err := NewStore(cfg, "test-node", crypto)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	return store, crypto, cfg
}

func TestPolicyStorePersistLoadAndActiveBlockFilter(t *testing.T) {
	store, _, cfg := newTestPolicyStore(t, true)
	now := time.Now().UTC()
	blocks := []contracts.PolicyBlock{
		{ID: "keep", Target: "203.0.113.10", Reason: "active", Source: "test", CreatedAt: now, ExpiresAt: now.Add(time.Hour), Enforced: true},
		{ID: "drop", Target: "203.0.113.11", Reason: "expired", Source: "test", CreatedAt: now, ExpiresAt: now.Add(-time.Hour)},
	}
	if err := store.Persist("node-a", "enforce", "observe", blocks); err != nil {
		t.Fatalf("persist: %v", err)
	}
	if got := store.Status(); !got.Verified || got.Generation != 1 || got.MinimumGeneration != 1 || got.Signer == "" || got.UpdatedAt == nil {
		t.Fatalf("unexpected status after persist: %+v", got)
	}
	if _, err := os.Stat(cfg.StateFile); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	// The raw file must be encrypted, not plaintext JSON.
	raw, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || !containsAny(string(raw), []string{"ciphertext", "vgt-gedefense-aes256"}) {
		t.Fatalf("policy state is not an authenticated storage envelope: %q", raw[:min(64, len(raw))])
	}
	if containsAny(string(raw), []string{"enforcement", "203.0.113.10"}) {
		t.Fatal("policy state contains plaintext intent; the storage envelope is missing")
	}
	reloaded, err := NewStore(cfg, "test-node", &testDocumentCrypto{})
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	envelope, err := reloaded.Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if envelope.NodeName != "node-a" || envelope.Enforcement != "enforce" || envelope.XDRMode != "observe" || envelope.Generation != 1 {
		t.Fatalf("unexpected envelope: %+v", envelope)
	}
	if len(envelope.Blocks) != 1 || envelope.Blocks[0].ID != "keep" {
		t.Fatalf("expired blocks were not filtered on persist: %+v", envelope.Blocks)
	}
	if reloaded.LastLoadRecovered() {
		t.Fatal("clean load reported last-known-good recovery")
	}
}

func TestPolicyStoreRejectsRollbackAndTamper(t *testing.T) {
	store, _, cfg := newTestPolicyStore(t, true)
	if err := store.Persist("node", "observe", "observe", nil); err != nil {
		t.Fatal(err)
	}
	gen1, err := os.ReadFile(cfg.StateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Persist("node", "observe", "observe", nil); err != nil {
		t.Fatal(err)
	}
	if gen := store.Status().Generation; gen != 2 {
		t.Fatalf("generation after second persist = %d, want 2", gen)
	}
	// Replay the signed generation-1 document: signature valid, floor pins 2.
	if err := os.WriteFile(cfg.StateFile, gen1, 0o600); err != nil {
		t.Fatal(err)
	}
	replayed, err := NewStore(cfg, "test-node", &testDocumentCrypto{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := replayed.Load(); err == nil {
		t.Fatal("replayed generation below the persisted floor was accepted")
	}
	if st := replayed.Status(); st.Verified || st.Error == "" || st.MinimumGeneration < 2 {
		t.Fatalf("rollback status not fail-closed: %+v", st)
	}
	// Corrupt current document + remove recovery copy: decode failure is tamper
	// evidence, not a fresh install.
	if err := os.WriteFile(cfg.StateFile, []byte("not-a-policy"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(cfg.StateFile + ".lastgood")
	tampered, err := NewStore(cfg, "test-node", &testDocumentCrypto{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tampered.Load(); err == nil {
		t.Fatal("corrupt policy state was accepted")
	}
	if st := tampered.Status(); st.Verified {
		t.Fatalf("corrupt policy state is reported verified: %+v", st)
	}
}

func TestPolicyStoreRecoversLastKnownGood(t *testing.T) {
	store, _, cfg := newTestPolicyStore(t, true)
	if err := store.Persist("node", "observe", "observe", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Persist("node", "enforce", "enforce", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(cfg.StateFile); err != nil {
		t.Fatal(err)
	}
	recovered, err := NewStore(cfg, "test-node", &testDocumentCrypto{})
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := recovered.Load()
	if err != nil {
		t.Fatalf("recovery load failed: %v", err)
	}
	if !recovered.LastLoadRecovered() {
		t.Fatal("load did not report last-known-good recovery")
	}
	if envelope.Generation != 2 || envelope.Enforcement != "enforce" {
		t.Fatalf("recovered wrong document: %+v", envelope)
	}
	// The missing current file was healed from last-known-good.
	if _, err := os.Stat(cfg.StateFile); err != nil {
		t.Fatalf("current state was not healed: %v", err)
	}
}

func TestPolicyStoreTrustProjectionAndSignatureRequirement(t *testing.T) {
	store, crypto, cfg := newTestPolicyStore(t, true)
	if err := store.ApplyTrust(contracts.PolicyTrustView{RequireSigned: false, MinimumGeneration: 4, MaxStateBytes: 128 << 10}); err != nil {
		t.Fatal(err)
	}
	if store.RequireSigned() {
		t.Fatal("RequireSigned did not observe the applied trust revision")
	}
	if got := store.MaxStateBytes(); got != 128<<10 {
		t.Fatalf("MaxStateBytes = %d, want %d", got, 128<<10)
	}
	if got := store.Trust(); got.MinimumGeneration != 4 || got.RequireSigned || got.MaxStateBytes != 128<<10 {
		t.Fatalf("unexpected trust projection: %+v", got)
	}
	// Trust floor raises the next persisted generation.
	if err := store.Persist("node", "observe", "observe", nil); err != nil {
		t.Fatal(err)
	}
	if got := store.Status().Generation; got != 5 {
		t.Fatalf("generation after trust floor = %d, want 5", got)
	}
	// A lowered floor never reduces the monotonic minimum.
	if err := store.ApplyTrust(contracts.PolicyTrustView{RequireSigned: true, MinimumGeneration: 1, MaxStateBytes: 64 << 20}); err != nil {
		t.Fatal(err)
	}
	if got := store.Trust().MinimumGeneration; got != 5 {
		t.Fatalf("trust floor was lowered to %d, want 5", got)
	}
	// With RequireSigned=false a signature rejection is reported unverified but
	// does not fail the load; the kernel state is retained fail-closed.
	store.ApplyTrust(contracts.PolicyTrustView{RequireSigned: false, MinimumGeneration: 5, MaxStateBytes: 64 << 20})
	crypto.rejectVerify = true
	reader, err := NewStore(cfg, "test-node", &testDocumentCrypto{rejectVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.ApplyTrust(contracts.PolicyTrustView{RequireSigned: false, MinimumGeneration: 5, MaxStateBytes: 64 << 20}); err != nil {
		t.Fatal(err)
	}
	envelope, err := reader.Load()
	if err != nil {
		t.Fatalf("unsigned-tolerant load returned an error: %v", err)
	}
	if envelope.Generation != 0 || envelope.Enforcement != "" {
		t.Fatalf("unverified document leaked intent: %+v", envelope)
	}
	if st := reader.Status(); st.Verified || st.Error == "" {
		t.Fatalf("verification failure is not visible: %+v", st)
	}
}

func TestPolicyStoreRejectsRelativePaths(t *testing.T) {
	crypto := &testDocumentCrypto{}
	if _, err := NewStore(config.PolicyConfig{StateFile: "relative.json", SigningKeyFile: "k", PublicKeyFile: "p"}, "node", crypto); err == nil {
		t.Fatal("relative policy state path was accepted")
	}
}

func containsAny(haystack string, needles []string) bool {
	for _, needle := range needles {
		if strings.Contains(haystack, needle) {
			return true
		}
	}
	return false
}
