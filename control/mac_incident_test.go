// STATUS: DIAMANT VGT SUPREME
package main

// AP5f3 incident-log MAC V2 tests: V2 roundtrip, V1 dual-verify inside the
// GEDEFENSE_MAC_LEGACY_VERIFY window, fail-closed after the window closes,
// mixed V1->V2 chains, tamper/reorder/truncation/head mismatches and the
// concurrent verify/append race surface.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func incidentTestPaths(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	return filepath.Join(dir, "incidents.jsonl"), filepath.Join(dir, "xdr.key")
}

func testIncident(sequence int) XDRIncident {
	return XDRIncident{
		ID:       fmt.Sprintf("incident-v2-%d", sequence),
		Time:     time.Date(2026, 12, 3, 10, 0, sequence, 0, time.UTC),
		Severity: "high",
		RuleIDs:  []string{"AP5F3-INC"},
	}
}

// writeLegacyIncidentChain writes a plaintext V1 (HMAC-SHA-256) chain and its
// plaintext head checkpoint.
func writeLegacyIncidentChain(t *testing.T, logPath string, key []byte, recordCount int) string {
	t.Helper()
	file, err := os.OpenFile(logPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create legacy log: %v", err)
	}
	previous := ""
	for index := 0; index < recordCount; index++ {
		incident := testIncident(index)
		payload, marshalErr := json.Marshal(incident)
		if marshalErr != nil {
			t.Fatalf("marshal incident: %v", marshalErr)
		}
		hash := hex.EncodeToString(incidentRecordMAC(key, previous, payload))
		record := incidentRecord{Version: incidentRecordVersion, Incident: incident, PrevHash: previous, Hash: hash}
		line, marshalErr := json.Marshal(record)
		if marshalErr != nil {
			t.Fatalf("marshal record: %v", marshalErr)
		}
		if _, err := fmt.Fprintf(file, "%s\n", line); err != nil {
			t.Fatalf("write legacy record: %v", err)
		}
		previous = hash
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close legacy log: %v", err)
	}
	if err := writeHeadCheckpoint(logPath+".head", previous); err != nil {
		t.Fatalf("write legacy head: %v", err)
	}
	return previous
}

func readIncidentKey(t *testing.T, keyPath string) []byte {
	t.Helper()
	key, err := os.ReadFile(keyPath)
	if err != nil || len(key) != 32 {
		t.Fatalf("read incident key: len=%d err=%v", len(key), err)
	}
	return key
}

func readIncidentRecords(t *testing.T, logPath string) []incidentRecord {
	t.Helper()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read incident log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	records := make([]incidentRecord, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var record incidentRecord
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode incident line: %v", err)
		}
		records = append(records, record)
	}
	return records
}

func TestIncidentLogV2RoundTrip(t *testing.T) {
	logPath, keyPath := incidentTestPaths(t)
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	for index := 0; index < 3; index++ {
		if _, err := logger.Append(testIncident(index)); err != nil {
			t.Fatalf("append %d: %v", index, err)
		}
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("verify: %v", err)
	}
	records := readIncidentRecords(t, logPath)
	if len(records) != 3 {
		t.Fatalf("records=%d", len(records))
	}
	for _, record := range records {
		if record.MACVersion != incidentMACVersionV2 {
			t.Fatalf("record mac_version=%d, want V2", record.MACVersion)
		}
		if len(record.Hash) != 128 {
			t.Fatalf("V2 hash length=%d, want 128", len(record.Hash))
		}
	}
	recent, err := logger.ReadRecent(2)
	if err != nil || len(recent) != 2 || recent[1].ID != "incident-v2-2" {
		t.Fatalf("read recent: %+v err=%v", recent, err)
	}
	// Reopen: the persisted chain must verify with the same key.
	reopened, err := NewIncidentLogger(logPath, keyPath)
	if err != nil || reopened.Healthy() != nil {
		t.Fatalf("reopen: err=%v healthy=%v", err, reopened.Healthy())
	}
}

func TestIncidentLogV1DualVerifyAndMixedChain(t *testing.T) {
	t.Setenv(macLegacyVerifyEnv, "1")
	logPath, keyPath := incidentTestPaths(t)
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	_ = logger // key material is created by the constructor; the chain is reopened below
	key := readIncidentKey(t, keyPath)
	legacyHead := writeLegacyIncidentChain(t, logPath, key, 2)

	// The V1 history verifies inside the window and keeps its exact bytes.
	legacyOnly, err := NewIncidentLogger(logPath, keyPath)
	if err != nil || legacyOnly.Healthy() != nil {
		t.Fatalf("legacy log rejected inside window: err=%v healthy=%v", err, legacyOnly.Healthy())
	}
	legacyRecords := readIncidentRecords(t, logPath)
	for _, record := range legacyRecords {
		if record.MACVersion != 0 || len(record.Hash) != 64 {
			t.Fatalf("legacy record was rewritten: %+v", record)
		}
	}

	// Appending continues the same chain with a strict V2 record: mixed chain.
	// Reopen after the legacy fixture was written so the trusted tail is the V1
	// head rather than the initial empty log.
	continuing, err := NewIncidentLogger(logPath, keyPath)
	if err != nil || continuing.Healthy() != nil {
		t.Fatalf("reopen legacy chain: err=%v healthy=%v", err, continuing.Healthy())
	}
	if _, err := continuing.Append(testIncident(99)); err != nil {
		t.Fatalf("append after legacy chain: %v", err)
	}
	records := readIncidentRecords(t, logPath)
	if len(records) != 3 {
		t.Fatalf("mixed chain length=%d", len(records))
	}
	if records[2].MACVersion != incidentMACVersionV2 || records[2].PrevHash != legacyHead || len(records[2].Hash) != 128 {
		t.Fatalf("mixed chain V2 tail: %+v", records[2])
	}
	if last, err := verifyIncidentLog(logPath, key); err != nil || last != records[2].Hash {
		t.Fatalf("mixed chain verify: last=%q err=%v", last, err)
	}
	if err := continuing.Verify(); err != nil {
		t.Fatalf("mixed chain logger verify: %v", err)
	}
}

func TestIncidentLogV1WindowClosedFailsClosed(t *testing.T) {
	logPath, keyPath := incidentTestPaths(t)
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	writeLegacyIncidentChain(t, logPath, readIncidentKey(t, keyPath), 2)
	t.Setenv(macLegacyVerifyEnv, "0")
	closed, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	if closed.Healthy() == nil {
		t.Fatal("V1 history was accepted after the legacy window closed")
	}
	if !errors.Is(closed.Healthy(), ErrMACLegacyVerifyDisabled) {
		t.Fatalf("window-closed error is not the typed refusal: %v", closed.Healthy())
	}
	if _, err := closed.Append(testIncident(1)); err == nil {
		t.Fatal("quarantined legacy logger accepted an append")
	}
	_ = logger
	_ = keyPath
}

func TestIncidentLogTamperReorderTruncateHead(t *testing.T) {
	cases := map[string]func(t *testing.T, logPath, headPath string, key []byte){
		"payload-tamper": func(t *testing.T, logPath, headPath string, key []byte) {
			records := readIncidentRecords(t, logPath)
			records[1].Incident.Severity = "low"
			rewriteIncidentRecords(t, logPath, records)
		},
		"hash-tamper": func(t *testing.T, logPath, headPath string, key []byte) {
			records := readIncidentRecords(t, logPath)
			records[1].Hash = strings.Repeat("0", 128)
			rewriteIncidentRecords(t, logPath, records)
		},
		"reorder": func(t *testing.T, logPath, headPath string, key []byte) {
			records := readIncidentRecords(t, logPath)
			records[0], records[1] = records[1], records[0]
			rewriteIncidentRecords(t, logPath, records)
		},
		"truncate": func(t *testing.T, logPath, headPath string, key []byte) {
			records := readIncidentRecords(t, logPath)
			rewriteIncidentRecords(t, logPath, records[:len(records)-1])
		},
		"head-mismatch": func(t *testing.T, logPath, headPath string, key []byte) {
			if err := writeHeadCheckpoint(headPath, strings.Repeat("a", 128)); err != nil {
				t.Fatalf("write wrong head: %v", err)
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			logPath, keyPath := incidentTestPaths(t)
			logger, err := NewIncidentLogger(logPath, keyPath)
			if err != nil {
				t.Fatalf("new logger: %v", err)
			}
			for index := 0; index < 3; index++ {
				if _, err := logger.Append(testIncident(index)); err != nil {
					t.Fatalf("append: %v", err)
				}
			}
			mutate(t, logPath, logPath+".head", readIncidentKey(t, keyPath))
			damaged, err := NewIncidentLogger(logPath, keyPath)
			if err != nil {
				t.Fatalf("new logger: %v", err)
			}
			if damaged.Healthy() == nil {
				t.Fatalf("%s: tampered chain was accepted", name)
			}
		})
	}
}

func rewriteIncidentRecords(t *testing.T, logPath string, records []incidentRecord) {
	t.Helper()
	var builder strings.Builder
	for _, record := range records {
		line, err := json.Marshal(record)
		if err != nil {
			t.Fatalf("marshal record: %v", err)
		}
		builder.Write(line)
		builder.WriteByte('\n')
	}
	if err := os.WriteFile(logPath, []byte(builder.String()), 0o600); err != nil {
		t.Fatalf("rewrite log: %v", err)
	}
}

func TestIncidentLogConcurrentVerifyAppend(t *testing.T) {
	logPath, keyPath := incidentTestPaths(t)
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	const appends = 24
	var wait sync.WaitGroup
	appendErrors := make(chan error, appends)
	for index := 0; index < appends; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			if _, err := logger.Append(testIncident(index)); err != nil {
				appendErrors <- err
			}
		}(index)
	}
	for index := 0; index < 8; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := logger.Verify(); err != nil {
				appendErrors <- err
			}
		}()
	}
	wait.Wait()
	close(appendErrors)
	for err := range appendErrors {
		t.Fatalf("concurrent operation failed: %v", err)
	}
	records := readIncidentRecords(t, logPath)
	if len(records) != appends {
		t.Fatalf("records=%d want=%d", len(records), appends)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("final verify: %v", err)
	}
}

func TestIncidentLogReadRecentVerifiesChainAndRefusesPlaintextMigration(t *testing.T) {
	t.Parallel()
	// 1. ReadRecent must verify MAC + PrevHash chain on disk and reject tampering.
	logPath, keyPath := incidentTestPaths(t)
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := logger.Append(testIncident(i)); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	records := readIncidentRecords(t, logPath)
	// Tamper payload without changing line size (keep byte length identical so size check passes
	// and HMAC verification itself catches the tampering).
	records[1].Incident.Severity = "info" // "high" -> "info" (4 bytes -> 4 bytes)
	rewriteIncidentRecords(t, logPath, records)
	if _, err := logger.ReadRecent(3); err == nil {
		t.Fatal("ReadRecent returned incidents despite tampered HMAC/payload on disk")
	}

	// 2. Runtime path with StorageCipher configured must refuse plaintext incident records
	// instead of silently migrating them.
	dir := t.TempDir()
	plainLogPath := filepath.Join(dir, "incidents.jsonl")
	plainKeyPath := filepath.Join(dir, "xdr.key")
	plainLogger, err := NewIncidentLogger(plainLogPath, plainKeyPath)
	if err != nil {
		t.Fatalf("plain logger: %v", err)
	}
	if _, err := plainLogger.Append(testIncident(10)); err != nil {
		t.Fatalf("plain append: %v", err)
	}
	storageKeyPath := testSecret(t, dir, "storage.key")
	encryptedLogger, err := NewIncidentLoggerWithStorage(plainLogPath, plainKeyPath, storageKeyPath, "incident-node")
	if err != nil {
		t.Fatalf("encrypted logger init: %v", err)
	}
	if encryptedLogger.Healthy() == nil {
		t.Fatal("runtime IncidentLogger accepted/migrated plaintext incident log when StorageCipher was configured")
	}
	if _, err := encryptedLogger.ReadRecent(10); err == nil {
		t.Fatal("ReadRecent served plaintext records when StorageCipher was configured")
	}
}
