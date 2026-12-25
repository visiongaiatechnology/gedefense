package evidence

// Audit VGT-AUDIT-20261206-6410 FIND-013/014 regression tests: a batch crash tail
// with N>1 records recovers to the sealed checkpoint, and gzip archive
// verification is symlink-safe and expansion-bounded.

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendBatchCrashTailWithMultipleRecordsRecovers(t *testing.T) {
	t.Parallel()
	ledger, _ := evidenceFixture(t)
	for index := 0; index < 2; index++ {
		if _, err := ledger.Append(EvidenceRecord{Severity: "info", Kind: "audit40-sealed", Source: "test", Message: "sealed"}); err != nil {
			t.Fatalf("append sealed: %v", err)
		}
	}
	checkpointBefore, err := os.ReadFile(ledger.headPath)
	if err != nil {
		t.Fatalf("read checkpoint: %v", err)
	}
	records := make([]EvidenceRecord, 0, 4)
	for index := 0; index < 4; index++ {
		records = append(records, EvidenceRecord{Severity: "info", Kind: "audit40-unsealed", Source: "test", Message: "unsealed"})
	}
	if _, err := ledger.AppendBatch(records); err != nil {
		t.Fatalf("batch append: %v", err)
	}
	// Simulate a crash after the single batched write but before the checkpoint
	// refresh: restore the previous authenticated checkpoint.
	if err := os.WriteFile(ledger.headPath, checkpointBefore, 0o600); err != nil {
		t.Fatalf("restore checkpoint: %v", err)
	}
	reloaded, err := NewEvidenceLedger(ledger.path, ledger.keyPath, filepath.Join(filepath.Dir(ledger.path), "storage.key"), "test-node", ledger.maxBytes)
	if err != nil {
		t.Fatalf("reload after multi-record crash tail: %v", err)
	}
	if records := reloaded.Status().Records; records != 2 {
		raw, _ := os.ReadFile(ledger.path)
		t.Logf("integrityErr=%v status=%+v filesize=%d checkpoint=%q", reloaded.integrityErr, reloaded.Status(), len(raw), checkpointBefore)
		t.Fatalf("recovered ledger holds %d records, want the 2 sealed ones", records)
	}
	if err := reloaded.Verify(); err != nil {
		t.Fatalf("recovered ledger does not verify: %v", err)
	}
}

func TestArchivedRecoveryFileRejectsSymlinkAndGzipBomb(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	if err := os.MkdirAll(archive, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "outside.gz")
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	payload := bytes.Repeat([]byte("A"), 1<<20)
	if _, err := writer.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(archive, "evidence.jsonl.gz")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	meta := incidentRecoveryFile{Name: "evidence.jsonl.gz", Present: true, Compression: "gzip",
		Size: int64(compressed.Len()), CompressedSize: int64(compressed.Len()), PlainSize: int64(len(payload))}
	if _, _, err := verifyArchivedRecoveryFile(archive, meta); err == nil {
		t.Fatal("symlinked archive passed verification")
	}

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(link, compressed.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// The manifest claims a tiny plaintext but the gzip stream expands to 1 MiB:
	// the bounded reader must stop and fail closed instead of hashing the bomb.
	bombMeta := incidentRecoveryFile{Name: "evidence.jsonl.gz", Present: true, Compression: "gzip",
		Size: int64(compressed.Len()), CompressedSize: int64(compressed.Len()), PlainSize: 64}
	if _, _, err := verifyArchivedRecoveryFile(archive, bombMeta); err == nil {
		t.Fatal("gzip expansion bomb passed the bounded plaintext check")
	}
}
