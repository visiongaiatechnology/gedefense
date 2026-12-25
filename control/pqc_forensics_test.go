// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2b) tests for the forensics-export migration to ML-DSA-87:
// V2 roundtrip/schema, legacy V1 read-only dual verify, closed legacy window,
// downgrade/mixed-algorithm/tamper rejection, offline file verification and
// cross-store key pinning.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

func newForensicsTestStore(t *testing.T) (*PolicyStore, PolicyConfig) {
	t.Helper()
	dir := t.TempDir()
	cfg := PolicyConfig{
		StateFile:      filepath.Join(dir, "policy.json"),
		SigningKeyFile: filepath.Join(dir, "policy.key"),
		PublicKeyFile:  filepath.Join(dir, "policy.pub"),
		RequireSigned:  true,
	}
	store, err := NewPolicyStore(cfg)
	if err != nil {
		t.Fatalf("create policy store: %v", err)
	}
	return store, cfg
}

func forensicsTestSnapshot(t *testing.T) Snapshot {
	t.Helper()
	return NewState("forensics-pqc-test", defaultConfig()).Snapshot()
}

func readForensicsAnchor(t *testing.T, cfg PolicyConfig) []byte {
	t.Helper()
	anchor, err := os.ReadFile(cfg.PublicKeyFile + ".forensics.mldsa87")
	if err != nil {
		t.Fatalf("read ML-DSA-87 anchor: %v", err)
	}
	if len(anchor) != pqc.MLDSA87PublicKeySize {
		t.Fatalf("anchor is %d bytes, want %d", len(anchor), pqc.MLDSA87PublicKeySize)
	}
	return anchor
}

func marshalForensics(t *testing.T, document SignedForensicsDocument) []byte {
	t.Helper()
	encoded, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal forensics document: %v", err)
	}
	return encoded
}

func TestForensicsV2SchemaAndRoundTrip(t *testing.T) {
	store, cfg := newForensicsTestStore(t)
	document, err := store.SignForensics(forensicsTestSnapshot(t))
	if err != nil {
		t.Fatalf("sign forensics: %v", err)
	}
	if document.Schema != forensicsSchemaV2 || document.Algorithm != pqcAlgorithmMLDSA87 {
		t.Fatalf("document is not a V2 envelope: schema=%d algorithm=%q", document.Schema, document.Algorithm)
	}
	if document.KeyID == "" || document.CreatedAt == nil || document.PublicKey != "" {
		t.Fatalf("V2 metadata incomplete: key_id=%q created=%v legacy_pub=%q", document.KeyID, document.CreatedAt, document.PublicKey)
	}
	signature, err := base64.RawURLEncoding.DecodeString(document.Signature)
	if err != nil || len(signature) != pqc.MLDSA87SignatureSize {
		t.Fatalf("V2 signature = %d bytes (%v)", len(signature), err)
	}
	embedded, err := base64.RawURLEncoding.DecodeString(document.PQCPublicKey)
	if err != nil || len(embedded) != pqc.MLDSA87PublicKeySize {
		t.Fatalf("embedded PQC key = %d bytes (%v)", len(embedded), err)
	}
	anchor := readForensicsAnchor(t, cfg)
	verified, err := VerifyForensicsBytes(marshalForensics(t, document), anchor)
	if err != nil {
		t.Fatalf("V2 export rejected: %v", err)
	}
	if verified.Envelope.NodeName != document.Envelope.NodeName {
		t.Fatal("verified document changed")
	}

	// A V2 document can never be verified with the 32-byte Ed25519 key.
	legacyAnchor, err := os.ReadFile(cfg.PublicKeyFile)
	if err != nil {
		t.Fatalf("read legacy anchor: %v", err)
	}
	if _, err := VerifyForensicsBytes(marshalForensics(t, document), legacyAnchor); err == nil {
		t.Fatal("V2 export was accepted with the legacy Ed25519 key")
	}

	// Tampering with the signed envelope is rejected.
	tampered := document
	tampered.Envelope.NodeName = "attacker"
	if _, err := VerifyForensicsBytes(marshalForensics(t, tampered), anchor); err == nil {
		t.Fatal("tampered V2 export was accepted")
	}

	// A different store's anchor must not verify this export.
	otherStore, otherCfg := newForensicsTestStore(t)
	if _, err := otherStore.SignForensics(forensicsTestSnapshot(t)); err != nil {
		t.Fatalf("second store export: %v", err)
	}
	otherAnchor := readForensicsAnchor(t, otherCfg)
	if bytes.Equal(otherAnchor, anchor) {
		t.Fatal("fixtures share a key")
	}
	if _, err := VerifyForensicsBytes(marshalForensics(t, document), otherAnchor); err == nil {
		t.Fatal("V2 export verified against an unrelated anchor")
	}
}

// legacyForensicsDocument builds a V1 export signed with the store's legacy
// Ed25519 key.
func legacyForensicsDocument(t *testing.T, store *PolicyStore, snapshot Snapshot) SignedForensicsDocument {
	t.Helper()
	envelope := ForensicsEnvelope{
		Version: forensicsDocumentVersion, ExportedAt: time.Now().UTC(), SoftwareVersion: snapshot.Version,
		NodeName: snapshot.NodeName, NodeMode: snapshot.NodeMode, Enforcement: snapshot.Enforcement,
		Policy: snapshot.Policy, XDR: snapshot.XDR, Incidents: snapshot.Incidents, Events: snapshot.Events, Blocks: snapshot.Blocks,
	}
	payload, err := forensicsPayload(envelope)
	if err != nil {
		t.Fatalf("forensics payload: %v", err)
	}
	return SignedForensicsDocument{
		Envelope:  envelope,
		Signer:    fmtSignerFingerprint(store.publicKey),
		PublicKey: base64.RawURLEncoding.EncodeToString(store.publicKey),
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(store.privateKey, payload)),
	}
}

func fmtSignerFingerprint(publicKey ed25519.PublicKey) string {
	return "ed25519:" + hexPrefix(publicKey)
}

func hexPrefix(publicKey ed25519.PublicKey) string {
	const digits = "0123456789abcdef"
	if len(publicKey) < 8 {
		return ""
	}
	var out [16]byte
	for i := 0; i < 8; i++ {
		out[2*i] = digits[publicKey[i]>>4]
		out[2*i+1] = digits[publicKey[i]&0x0f]
	}
	return string(out[:])
}

func TestForensicsLegacyV1DualVerify(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	store, cfg := newForensicsTestStore(t)
	legacy := legacyForensicsDocument(t, store, forensicsTestSnapshot(t))
	legacyAnchor, err := os.ReadFile(cfg.PublicKeyFile)
	if err != nil {
		t.Fatalf("read legacy anchor: %v", err)
	}

	if _, err := VerifyForensicsBytes(marshalForensics(t, legacy), legacyAnchor); err != nil {
		t.Fatalf("V1 export rejected inside the dual-verify window: %v", err)
	}
	tampered := legacy
	tampered.Envelope.NodeName = "attacker"
	if _, err := VerifyForensicsBytes(marshalForensics(t, tampered), legacyAnchor); err == nil {
		t.Fatal("tampered V1 export was accepted")
	}

	// Closing the window rejects the V1 export fail-closed.
	t.Setenv(pqcLegacyVerifyEnv, "0")
	if _, err := VerifyForensicsBytes(marshalForensics(t, legacy), legacyAnchor); err == nil {
		t.Fatal("V1 export was accepted after the legacy window was closed")
	}

	// V2 exports stay valid with the window closed.
	document, err := store.SignForensics(forensicsTestSnapshot(t))
	if err != nil {
		t.Fatalf("sign V2 export: %v", err)
	}
	if _, err := VerifyForensicsBytes(marshalForensics(t, document), readForensicsAnchor(t, cfg)); err != nil {
		t.Fatalf("V2 export rejected with the legacy window closed: %v", err)
	}
}

func TestForensicsDowngradeRejected(t *testing.T) {
	store, cfg := newForensicsTestStore(t)
	document, err := store.SignForensics(forensicsTestSnapshot(t))
	if err != nil {
		t.Fatalf("sign forensics: %v", err)
	}
	anchor := readForensicsAnchor(t, cfg)

	cases := map[string]func(*SignedForensicsDocument){
		"unknown schema":      func(d *SignedForensicsDocument) { d.Schema = 3 },
		"mixed algorithm":     func(d *SignedForensicsDocument) { d.Algorithm = "ed25519" },
		"missing algorithm":   func(d *SignedForensicsDocument) { d.Algorithm = "" },
		"foreign key id":      func(d *SignedForensicsDocument) { d.KeyID = "0000000000000000" },
		"missing timestamp":   func(d *SignedForensicsDocument) { d.CreatedAt = nil },
		"truncated signature": func(d *SignedForensicsDocument) { d.Signature = d.Signature[:len(d.Signature)-8] },
		"missing pqc anchor":  func(d *SignedForensicsDocument) { d.PQCPublicKey = "" },
		"foreign pqc anchor": func(d *SignedForensicsDocument) {
			d.PQCPublicKey = base64.RawURLEncoding.EncodeToString(make([]byte, pqc.MLDSA87PublicKeySize))
		},
	}
	for name, mutate := range cases {
		mutate := mutate
		t.Run(name, func(t *testing.T) {
			candidate := document
			mutate(&candidate)
			if _, err := VerifyForensicsBytes(marshalForensics(t, candidate), anchor); err == nil {
				t.Fatalf("%s candidate was accepted", name)
			}
		})
	}
}

func TestForensicsFileVerification(t *testing.T) {
	store, cfg := newForensicsTestStore(t)
	document, err := store.SignForensics(forensicsTestSnapshot(t))
	if err != nil {
		t.Fatalf("sign forensics: %v", err)
	}
	dir := t.TempDir()
	documentPath := filepath.Join(dir, "forensics.json")
	anchorPath := filepath.Join(dir, "forensics.pub")
	if err := os.WriteFile(documentPath, marshalForensics(t, document), 0o600); err != nil {
		t.Fatalf("write document: %v", err)
	}
	if err := os.WriteFile(anchorPath, readForensicsAnchor(t, cfg), 0o644); err != nil {
		t.Fatalf("write anchor: %v", err)
	}
	if _, err := VerifyForensicsFile(documentPath, anchorPath); err != nil {
		t.Fatalf("file verification failed: %v", err)
	}
	// A legacy 32-byte anchor must be refused for a V2 document, with a clear
	// error instead of a silent downgrade.
	legacyAnchor, err := os.ReadFile(cfg.PublicKeyFile)
	if err != nil {
		t.Fatalf("read legacy anchor: %v", err)
	}
	if err := os.WriteFile(anchorPath, legacyAnchor, 0o644); err != nil {
		t.Fatalf("write legacy anchor: %v", err)
	}
	if _, err := VerifyForensicsFile(documentPath, anchorPath); err == nil {
		t.Fatal("V2 document verified with a legacy anchor file")
	}
}
