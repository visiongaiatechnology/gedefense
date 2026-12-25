// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package evidence

// V6.4.1 AP E2/E3 tests: batch commit, deterministic gzip archive verification and
// administrable retention.

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEvidenceAppendBatchUsesOneChainAndVerifies(t *testing.T) {
	t.Parallel()
	ledger, _ := evidenceFixture(t)
	records := make([]EvidenceRecord, 0, 24)
	for index := 0; index < 24; index++ {
		records = append(records, EvidenceRecord{Severity: "info", Kind: "ap-e-batch", Source: "test", Message: "batch record"})
	}
	appended, err := ledger.AppendBatch(records)
	if err != nil {
		t.Fatalf("batch append: %v", err)
	}
	if len(appended) != len(records) {
		t.Fatalf("appended %d of %d", len(appended), len(records))
	}
	for index := 1; index < len(appended); index++ {
		if appended[index].Sequence != appended[index-1].Sequence+1 || appended[index].PrevHash != appended[index-1].Hash {
			t.Fatalf("batch chain is not sequential at %d", index)
		}
	}
	if err := ledger.Verify(); err != nil {
		t.Fatalf("batch chain does not verify: %v", err)
	}
	if ledger.Status().Records != uint64(len(records)) {
		t.Fatalf("status records=%d", ledger.Status().Records)
	}
}

func TestEvidenceRotationSealsGzipArchiveWithBothDigests(t *testing.T) {
	t.Parallel()
	ledger, path := evidenceFixture(t)
	appendEvidenceRecords(t, ledger, 5)
	result, err := ledger.Rotate(t.Context(), "AP E2 gzip test")
	if err != nil {
		t.Fatalf("rotation: %v", err)
	}
	archiveDir := archiveDirFor(t, path, result.ArchiveID)
	gzPath := filepath.Join(archiveDir, "evidence.jsonl.gz")
	raw, err := os.ReadFile(gzPath)
	if err != nil {
		t.Fatalf("gzip archive missing: %v", err)
	}
	reader, err := gzip.NewReader(newByteReader(raw))
	if err != nil {
		t.Fatalf("archive is not valid gzip: %v", err)
	}
	plain, err := io.ReadAll(reader)
	if err != nil || len(plain) == 0 {
		t.Fatalf("gzip archive plaintext: %v (%d bytes)", err, len(plain))
	}
	manifestBytes, err := os.ReadFile(filepath.Join(archiveDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest evidenceRotationManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Ledger.Compression != "gzip" || manifest.Ledger.SHA256 == "" || manifest.Ledger.PlainSHA256 == "" || manifest.Ledger.PlainSize == 0 {
		t.Fatalf("manifest lacks gzip/plain digests: %+v", manifest.Ledger)
	}
	if _, digest, err := verifyArchivedRecoveryFile(archiveDir, manifest.Ledger); err != nil || digest != manifest.Ledger.PlainSHA256 {
		t.Fatalf("gzip archive did not verify: %v", err)
	}
}

func TestArchiveRetentionPolicyDefaultsAndFloors(t *testing.T) {
	t.Parallel()
	defaults := defaultArchiveRetentionPolicy()
	if defaults.MaxAgeDays != 30 || defaults.MaxBytes != 2<<30 || defaults.MaxCount != 24 {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	floored := normalizeArchiveRetentionPolicy(archiveRetentionPolicy{MaxAgeDays: 0, MaxBytes: 1, MaxCount: 0})
	if floored.MaxAgeDays != 30 || floored.MaxBytes != minArchiveMaxBytes || floored.MaxCount != 24 {
		t.Fatalf("unsafe values were not floored: %+v", floored)
	}
}

func TestArchiveRetentionCountAgeAndMarkerProtection(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	ids := []string{"20260101T000000Z-aaaaaaaa", "20260102T000000Z-bbbbbbbb", "20260103T000000Z-cccccccc"}
	for _, id := range ids {
		dir := filepath.Join(root, "evidence-"+id)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "evidence.jsonl.gz"), make([]byte, 1024), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := time.Now().Add(-40 * 24 * time.Hour)
	if err := os.Chtimes(filepath.Join(root, "evidence-"+ids[0]), old, old); err != nil {
		t.Fatal(err)
	}
	policy := normalizeArchiveRetentionPolicy(archiveRetentionPolicy{MaxAgeDays: 30, MaxBytes: 2 << 30, MaxCount: 2})
	removed, err := pruneArchivesByRetention(root, "evidence-", policy, "")
	if err != nil || removed != 1 {
		t.Fatalf("age prune removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(root, "evidence-"+ids[0])); !os.IsNotExist(err) {
		t.Fatal("expired archive survived")
	}
	// The marker-protected archive is kept even when the count says otherwise;
	// older unprotected complete archives may still be removed around it.
	policy.MaxCount = 1
	removed, err = pruneArchivesByRetention(root, "evidence-", policy, ids[1])
	if err != nil || removed != 1 {
		t.Fatalf("protected prune removed=%d err=%v", removed, err)
	}
	if _, err := os.Stat(filepath.Join(root, "evidence-"+ids[1])); err != nil {
		t.Fatalf("marker-protected archive was removed: %v", err)
	}
	// Legacy leftovers (no manifest) are removed only after the age boundary.
	legacy := filepath.Join(root, "beta5-old")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(legacy, old, old); err != nil {
		t.Fatal(err)
	}
	if got := pruneLegacyArchiveLeftovers(root, policy, ""); got != 1 {
		t.Fatalf("legacy cleanup removed %d, want 1", got)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatal("legacy leftover survived")
	}
	// Symlink leftovers are never followed or removed.
	if err := os.Symlink(root, filepath.Join(root, "beta5-symlink")); err == nil {
		_ = os.Chtimes(filepath.Join(root, "beta5-symlink"), old, old)
		_ = pruneLegacyArchiveLeftovers(root, policy, "")
		if _, err := os.Lstat(filepath.Join(root, "beta5-symlink")); err != nil {
			t.Fatal("legacy symlink was removed")
		}
	}
}

func TestArchiveRetentionByteCapCombinesArchiveAndRecovery(t *testing.T) {
	t.Parallel()
	stateRoot := t.TempDir()
	archiveRoot := filepath.Join(stateRoot, "archive")
	recoveryRoot := filepath.Join(stateRoot, "xdr-recovery")
	mkArchive := func(root, name string, bytes int64) string {
		dir := filepath.Join(root, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("manifest %s: %v", dir, err)
		}
		payload := filepath.Join(dir, "segment.jsonl.gz")
		if err := os.WriteFile(payload, nil, 0o600); err != nil {
			t.Fatalf("payload %s: %v", payload, err)
		}
		if err := os.Truncate(payload, bytes); err != nil {
			t.Fatalf("truncate %s: %v", payload, err)
		}
		return dir
	}
	const archiveBytes = int64(100 << 20)
	first := mkArchive(archiveRoot, "evidence-20260101T000000Z-aaaaaaaa", archiveBytes)
	second := mkArchive(archiveRoot, "evidence-20260102T000000Z-bbbbbbbb", archiveBytes)
	// The sibling recovery root consumes 200 MiB of the shared 256 MiB ceiling.
	mkArchive(recoveryRoot, "20260101T000000Z-cccccccc", 200<<20)

	policy := normalizeArchiveRetentionPolicy(archiveRetentionPolicy{MaxAgeDays: 30, MaxBytes: minArchiveMaxBytes, MaxCount: 24})
	removed, err := pruneArchivesByRetention(archiveRoot, "evidence-", policy, "")
	if err != nil {
		t.Fatalf("shared-cap prune: %v", err)
	}
	if removed != 2 {
		t.Fatalf("shared byte cap removed %d archive(s), want 2 (own=%d sibling=%d cap=%d)", removed, 2*archiveBytes, 200<<20, policy.MaxBytes)
	}
	for _, dir := range []string{first, second} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("archive %s survived the shared byte cap: %v", filepath.Base(dir), err)
		}
	}
	if _, err := os.Stat(filepath.Join(recoveryRoot, "20260101T000000Z-cccccccc")); err != nil {
		t.Fatalf("sibling recovery archive was removed by the archive prune: %v", err)
	}
}

type byteReader struct {
	raw []byte
	off int
}

func newByteReader(raw []byte) *byteReader { return &byteReader{raw: raw} }

func (r *byteReader) Read(p []byte) (int, error) {
	if r.off >= len(r.raw) {
		return 0, io.EOF
	}
	n := copy(p, r.raw[r.off:])
	r.off += n
	return n, nil
}
