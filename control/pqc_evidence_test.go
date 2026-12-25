// STATUS: V6.4.0 AP-5
package main

// V6.4.0 AP 5 (B2b) tests for the evidence-ledger ML-DSA-87 migration:
//   - new records are V2/ML-DSA-87 signed and a restarted ledger verifies them;
//   - V1/Ed25519 records stay verifiable read-only during the dual-verify window
//     and are rejected fail-closed once GEDEFENSE_PQC_LEGACY_VERIFY is closed;
//   - a mixed V1/V2 chain verifies without rewriting the historical lines;
//   - a V2 record never verifies as Ed25519 and vice versa; cross-domain and
//     corrupted key material fail closed.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

type evidencePQCFixture struct {
	dir        string
	storageKey string
	path       string
	keyPath    string
}

func newEvidencePQCFixture(t *testing.T) evidencePQCFixture {
	t.Helper()
	dir := t.TempDir()
	storageKey := filepath.Join(dir, "storage.key")
	if err := os.WriteFile(storageKey, bytes.Repeat([]byte{0x31}, 32), 0o600); err != nil {
		t.Fatalf("write storage key: %v", err)
	}
	return evidencePQCFixture{
		dir: dir, storageKey: storageKey,
		path: filepath.Join(dir, "evidence.jsonl"), keyPath: filepath.Join(dir, "evidence.ed25519"),
	}
}

// cipher opens the node storage cipher of the fixture (same key and node name
// the ledger uses), so the test can sign and inspect raw lines through the real
// root key facade.
func (f evidencePQCFixture) cipher(t *testing.T) *StorageCipher {
	t.Helper()
	cipher, err := NewStorageCipher(f.storageKey, "pqc-evidence-test")
	if err != nil {
		t.Fatalf("open storage cipher: %v", err)
	}
	return cipher
}

// pqcSigner loads the real runtime ML-DSA-87 signer for the fixture key path.
func (f evidencePQCFixture) pqcSigner(t *testing.T) *runtimePQCSigner {
	t.Helper()
	signer, err := newEvidencePQCSigner(f.keyPath, f.cipher(t))
	if err != nil {
		t.Fatalf("open evidence PQC signer: %v", err)
	}
	return signer
}

// legacyKey loads the real runtime Ed25519 key for crafting V1 records.
func (f evidencePQCFixture) legacyKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, privateKey, err := loadOrCreateEvidenceKey(f.keyPath, f.cipher(t))
	if err != nil {
		t.Fatalf("open evidence legacy key: %v", err)
	}
	return privateKey
}

func (f evidencePQCFixture) open(t *testing.T, maxBytes int64) *EvidenceLedger {
	t.Helper()
	ledger, err := NewEvidenceLedger(f.path, f.keyPath, f.storageKey, "pqc-evidence-test", maxBytes)
	if err != nil {
		t.Fatalf("open evidence ledger: %v", err)
	}
	return ledger
}

// craftEvidenceRecord builds a correctly hashed and signed record of the given
// schema version for the fixture ledger.
func craftEvidenceRecord(t *testing.T, fixture evidencePQCFixture, version int, sequence uint64, previous, message string) EvidenceRecord {
	t.Helper()
	record := EvidenceRecord{
		Version: version, Sequence: sequence, ID: fmt.Sprintf("pqc-evidence-%d", sequence),
		Time:     time.Date(2026, 12, 3, 12, 0, int(sequence), 0, time.UTC),
		Severity: "info", Kind: "test.pqc_evidence", Source: "test",
		Message: message, PrevHash: previous,
	}
	canonical, err := evidenceCanonical(record)
	if err != nil {
		t.Fatalf("canonical record: %v", err)
	}
	digest := evidenceHash(canonical)
	record.Hash = hex.EncodeToString(digest)
	switch version {
	case evidenceRecordVersion:
		if !pqcLegacyVerifyEnabled() {
			t.Fatalf("crafting a V1 record with the legacy window closed")
		}
		record.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(fixture.legacyKey(t), digest))
	case evidenceRecordVersionV2:
		signature, _, err := fixture.pqcSigner(t).sign(digest)
		if err != nil {
			t.Fatalf("sign V2 record: %v", err)
		}
		record.Signature = base64.RawURLEncoding.EncodeToString(signature)
	default:
		t.Fatalf("unsupported test record version %d", version)
	}
	return record
}

// appendEvidenceLineRaw writes one record line in the same encrypted format the
// append path uses, without touching the in-memory head.
func appendEvidenceLineRaw(t *testing.T, fixture evidencePQCFixture, record EvidenceRecord) {
	t.Helper()
	line, err := json.Marshal(record)
	if err != nil {
		t.Fatalf("marshal record: %v", err)
	}
	cipher := fixture.cipher(t)
	if cipher != nil {
		line, err = cipher.Encrypt(fixture.path, "evidence-record", record.Sequence, line)
		if err != nil {
			t.Fatalf("encrypt record: %v", err)
		}
	}
	file, err := os.OpenFile(fixture.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open ledger: %v", err)
	}
	if _, err := file.Write(append(line, '\n')); err != nil {
		file.Close()
		t.Fatalf("append record: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close ledger: %v", err)
	}
}

func sealEvidenceFixture(t *testing.T, fixture evidencePQCFixture, sequence uint64, headHash string) {
	t.Helper()
	if err := writeEvidenceCheckpoint(fixture.path+".head", sequence, headHash, 0, fixture.cipher(t)); err != nil {
		t.Fatalf("write checkpoint: %v", err)
	}
}

// readRawEvidenceRecords decrypts the ledger and returns the records in order.
func readRawEvidenceRecords(t *testing.T, fixture evidencePQCFixture) []EvidenceRecord {
	t.Helper()
	raw, err := os.ReadFile(fixture.path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	cipher := fixture.cipher(t)
	var records []EvidenceRecord
	for index, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		sequence := uint64(index + 1)
		if cipher != nil {
			line, _, err = cipher.Decrypt(fixture.path, "evidence-record", line, &sequence)
			if err != nil {
				t.Fatalf("decrypt line %d: %v", sequence, err)
			}
		}
		record, err := decodeEvidenceRecord(line)
		if err != nil {
			t.Fatalf("decode line %d: %v", sequence, err)
		}
		records = append(records, record)
	}
	return records
}

func TestEvidenceV2RecordAndReload(t *testing.T) {
	fixture := newEvidencePQCFixture(t)
	ledger := fixture.open(t, 64<<20)
	for i := 1; i <= 2; i++ {
		record, err := ledger.Append(EvidenceRecord{
			Severity: "high", Kind: "test.pqc_evidence", Source: "test",
			Message: fmt.Sprintf("V2 record %d", i),
		})
		if err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
		if record.Version != evidenceRecordVersionV2 {
			t.Fatalf("append produced record version %d, want %d", record.Version, evidenceRecordVersionV2)
		}
	}
	records := readRawEvidenceRecords(t, fixture)
	if len(records) != 2 || records[0].Version != evidenceRecordVersionV2 || records[1].Version != evidenceRecordVersionV2 {
		t.Fatalf("on-disk records are not V2: %+v", records)
	}
	for _, record := range records {
		signature, err := base64.RawURLEncoding.DecodeString(record.Signature)
		if err != nil || len(signature) != pqc.MLDSA87SignatureSize {
			t.Fatalf("V2 signature is %d bytes (%v), want %d", len(signature), err, pqc.MLDSA87SignatureSize)
		}
	}

	reloaded := fixture.open(t, 64<<20)
	if err := reloaded.Verify(); err != nil {
		t.Fatalf("reloaded ledger does not verify: %v", err)
	}
	if status := reloaded.Status(); !status.Healthy || status.Records != 2 {
		t.Fatalf("reloaded status = %+v", status)
	}
	if _, err := reloaded.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "third"}); err != nil {
		t.Fatalf("append after reload: %v", err)
	}
	third := fixture.open(t, 64<<20)
	if err := third.Verify(); err != nil {
		t.Fatalf("third ledger generation does not verify: %v", err)
	}
}

func TestEvidenceLegacyV1ReadOnlyDualVerify(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	fixture := newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)
	record := craftEvidenceRecord(t, fixture, evidenceRecordVersion, 1, "", "legacy V1 record")
	appendEvidenceLineRaw(t, fixture, record)
	sealEvidenceFixture(t, fixture, record.Sequence, record.Hash)
	before, err := os.ReadFile(fixture.path)
	if err != nil {
		t.Fatalf("read ledger before reload: %v", err)
	}

	// Window open (default): the V1 record verifies read-only.
	reloaded := fixture.open(t, 64<<20)
	if err := reloaded.Verify(); err != nil {
		t.Fatalf("V1 record rejected inside the dual-verify window: %v", err)
	}
	after, err := os.ReadFile(fixture.path)
	if err != nil {
		t.Fatalf("read ledger after reload: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("opening/verifying the ledger rewrote the historical V1 record")
	}

	// Window closed: the V1 record is rejected fail-closed and no Ed25519 record is written.
	t.Setenv(pqcLegacyVerifyEnv, "0")
	closed := fixture.open(t, 64<<20)
	if closed.Healthy() == nil {
		t.Fatal("V1 ledger opened with the legacy window closed")
	}
	if err := closed.Verify(); err == nil {
		t.Fatal("Verify accepted a V1 ledger with the legacy window closed")
	}
	if _, err := closed.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "must fail"}); err == nil {
		t.Fatal("quarantined ledger accepted a new record")
	}
}

func TestEvidenceMixedV1V2Chain(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	fixture := newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)
	first := craftEvidenceRecord(t, fixture, evidenceRecordVersion, 1, "", "legacy segment")
	appendEvidenceLineRaw(t, fixture, first)
	second := craftEvidenceRecord(t, fixture, evidenceRecordVersionV2, 2, first.Hash, "PQC segment")
	appendEvidenceLineRaw(t, fixture, second)
	sealEvidenceFixture(t, fixture, second.Sequence, second.Hash)
	before, err := os.ReadFile(fixture.path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}

	reloaded := fixture.open(t, 64<<20)
	if err := reloaded.Verify(); err != nil {
		t.Fatalf("mixed V1/V2 chain does not verify: %v", err)
	}
	after, err := os.ReadFile(fixture.path)
	if err != nil {
		t.Fatalf("read ledger: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("verification rewrote the mixed chain")
	}

	// The next append continues the chain with V2 only.
	third, err := reloaded.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "V2 continuation"})
	if err != nil {
		t.Fatalf("append V2 continuation: %v", err)
	}
	if third.Version != evidenceRecordVersionV2 || third.PrevHash != second.Hash {
		t.Fatalf("continuation record = %+v", third)
	}

	// With V2 records only in the tail, a closed legacy window must accept the chain.
	t.Setenv(pqcLegacyVerifyEnv, "0")
	if err := fixture.open(t, 64<<20).Verify(); err == nil {
		t.Fatal("chain with a historical V1 record verified after the window was closed")
	}
}

func TestEvidenceV2OnlyChainAfterWindowClosed(t *testing.T) {
	fixture := newEvidencePQCFixture(t)
	ledger := fixture.open(t, 64<<20)
	if _, err := ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "only V2"}); err != nil {
		t.Fatalf("append: %v", err)
	}
	t.Setenv(pqcLegacyVerifyEnv, "0")
	reloaded := fixture.open(t, 64<<20)
	if err := reloaded.Verify(); err != nil {
		t.Fatalf("V2-only chain rejected after the window closed: %v", err)
	}
	if _, err := reloaded.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "still appendable"}); err != nil {
		t.Fatalf("V2 append after window closed: %v", err)
	}
}

func TestEvidenceDowngradeAndTamperRejected(t *testing.T) {
	t.Setenv(pqcLegacyVerifyEnv, "1")
	fixture := newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)

	// A "V2" record with a short Ed25519-style signature (mixed algorithm).
	v2Record := craftEvidenceRecord(t, fixture, evidenceRecordVersionV2, 1, "", "V2 record")
	mixed := v2Record
	mixed.Signature = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	appendEvidenceLineRaw(t, fixture, mixed)
	if err := fixture.open(t, 64<<20).Verify(); err == nil {
		t.Fatal("V2 record with an Ed25519-sized signature was accepted")
	}

	// Reset the fixture: a V1 record carrying an ML-DSA-87 signature.
	fixture = newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)
	v1Record := craftEvidenceRecord(t, fixture, evidenceRecordVersion, 1, "", "V1 record")
	v1WithPQC := v1Record
	v1WithPQC.Signature = v2Record.Signature
	appendEvidenceLineRaw(t, fixture, v1WithPQC)
	if err := fixture.open(t, 64<<20).Verify(); err == nil {
		t.Fatal("V1 record with an ML-DSA-87 signature was accepted")
	}

	// A valid V2 signature over the same digest but another FIPS-204 domain.
	fixture = newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)
	crossRecord := craftEvidenceRecord(t, fixture, evidenceRecordVersionV2, 1, "", "cross-domain")
	canonical, err := evidenceCanonical(crossRecord)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	digest := evidenceHash(canonical)
	signer := fixture.pqcSigner(t)
	foreign, err := pqc.Sign(signer.private, pqc.DomainForensics, digest)
	if err != nil {
		t.Fatalf("cross-domain sign: %v", err)
	}
	crossRecord.Signature = base64.RawURLEncoding.EncodeToString(foreign)
	appendEvidenceLineRaw(t, fixture, crossRecord)
	if err := fixture.open(t, 64<<20).Verify(); err == nil {
		t.Fatal("cross-domain V2 signature was accepted as an evidence record signature")
	}

	// A tampered payload is rejected by the content hash.
	fixture = newEvidencePQCFixture(t)
	fixture.open(t, 64<<20)
	tampered := craftEvidenceRecord(t, fixture, evidenceRecordVersionV2, 1, "", "original")
	tampered.Message = "tampered"
	appendEvidenceLineRaw(t, fixture, tampered)
	if err := fixture.open(t, 64<<20).Verify(); err == nil {
		t.Fatal("tampered V2 record was accepted")
	}
}

func TestEvidencePQCKeysFailClosed(t *testing.T) {
	fixture := newEvidencePQCFixture(t)
	ledger := fixture.open(t, 64<<20)
	if _, err := ledger.Append(EvidenceRecord{Severity: "info", Kind: "test.pqc_evidence", Source: "test", Message: "seed"}); err != nil {
		t.Fatalf("append: %v", err)
	}

	signer := fixture.pqcSigner(t)
	seed, err := signer.private.Encode()
	if err != nil {
		t.Fatalf("encode PQC seed: %v", err)
	}
	defer clear(seed)
	seedFile := fixture.keyPath + ".mldsa87"
	raw, err := os.ReadFile(seedFile)
	if err != nil {
		t.Fatalf("read PQC seed file: %v", err)
	}
	if bytes.Contains(raw, seed) {
		t.Fatal("evidence PQC seed is stored in the clear")
	}
	anchor, err := os.ReadFile(fixture.keyPath + ".pub.mldsa87")
	if err != nil {
		t.Fatalf("read PQC anchor: %v", err)
	}
	if len(anchor) != pqc.MLDSA87PublicKeySize {
		t.Fatalf("PQC anchor is %d bytes, want %d", len(anchor), pqc.MLDSA87PublicKeySize)
	}
	legacyAnchor, err := os.ReadFile(fixture.keyPath + ".pub")
	if err != nil || len(legacyAnchor) != ed25519.PublicKeySize {
		t.Fatalf("legacy anchor = %d bytes (%v)", len(legacyAnchor), err)
	}

	// Corrupting the encrypted PQC seed must fail closed at construction, never
	// silently mint a new key over an existing V2 chain.
	corrupt := append([]byte(nil), raw...)
	if len(corrupt) > 16 {
		corrupt[len(corrupt)/2] ^= 0xff
	}
	if err := os.WriteFile(seedFile, corrupt, 0o600); err != nil {
		t.Fatalf("corrupt seed file: %v", err)
	}
	if _, err := NewEvidenceLedger(fixture.path, fixture.keyPath, fixture.storageKey, "pqc-evidence-test", 64<<20); err == nil {
		t.Fatal("ledger opened with a corrupted PQC seed")
	}
}
