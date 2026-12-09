// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIncidentRecoveryArchivesCorruptChainBeforeReinitialization(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 6; n++ {
		if _, err := logger.Append(XDRIncident{
			ID: randomID(), Time: time.Unix(int64(n+1), 0).UTC(), Severity: "warning", Score: 50,
			RuleIDs: []string{"TEST.RULE"}, Categories: []string{"test"}, Summary: "test",
			Decision: "alert", Action: "none", Outcome: "observed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	keyBefore, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	corrupt, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(corrupt), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected six incident records, got %d", len(lines))
	}
	lines[5] = strings.Replace(lines[5], `"score":50`, `"score":51`, 1)
	corrupt = []byte(strings.Join(lines, "\n") + "\n")
	if err := os.WriteFile(logPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}

	quarantined, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}
	status := quarantined.IntegrityStatus()
	if status.Healthy || !status.Quarantined || !status.Recoverable {
		t.Fatalf("unexpected corrupt-ledger status: %+v", status)
	}
	if status.ReasonCode != "AUTHENTICATION_FAILED" || status.FailureRecord != 6 || status.VerifiedRecords != 5 {
		t.Fatalf("unexpected integrity diagnostics: %+v", status)
	}

	reasonDigest := sha256.Sum256([]byte("operator approved recovery"))
	result, err := quarantined.Recover(context.Background(), hex.EncodeToString(reasonDigest[:]))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Integrity.Healthy || result.ArchiveID == "" || len(result.ManifestSHA256) != sha256.Size*2 {
		t.Fatalf("unexpected recovery result: %+v", result)
	}
	archiveDir := filepath.Join(dir, "xdr-recovery", result.ArchiveID)
	archivedLog := readGzipTestFile(t, filepath.Join(archiveDir, "incident-log.bin.gz"))
	if string(archivedLog) != string(corrupt) {
		t.Fatal("corrupt incident chain was not archived byte-for-byte")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(archiveDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest incidentRecoveryManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Failure.FailureRecord != 6 || manifest.IncidentLog.SHA256 == "" || manifest.ArchiveID != result.ArchiveID {
		t.Fatalf("unexpected recovery manifest: %+v", manifest)
	}
	fresh, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(fresh) != 0 {
		t.Fatalf("fresh incident chain is not empty: %q", fresh)
	}
	if err := quarantined.Verify(); err != nil {
		t.Fatalf("fresh incident chain failed verification: %v", err)
	}
	keyAfter, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(keyBefore) != string(keyAfter) {
		t.Fatal("incident authentication key changed during recovery")
	}
	if _, err := quarantined.Append(XDRIncident{
		ID: "post-recovery", Time: time.Now().UTC(), Severity: "info", RuleIDs: []string{"TEST"},
		Categories: []string{"test"}, Summary: "post recovery", Decision: "alert", Action: "none", Outcome: "observed",
	}); err != nil {
		t.Fatalf("recovered incident logger rejected a new record: %v", err)
	}
}

func TestXDRRecoveryAPIRequiresExactConfirmationAndRecovers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(XDRIncident{ID: "one", Severity: "warning", Score: 50, RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "test", Decision: "alert", Action: "none", Outcome: "observed"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"score":50`, `"score":51`, 1))
	if err := os.WriteFile(logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}

	cfg := defaultConfig()
	state := NewState("test-node", cfg)
	state.SetModes("observe", "observe")
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{cfg: cfg, state: state, logger: quarantined, degradeCauses: map[string]string{}, recoveryGate: make(chan struct{}, 1)}
	engine.recoveryGate <- struct{}{}
	engine.markDegradedCause("incident_log", "incident log integrity failure: "+quarantined.Healthy().Error())
	server := NewAPIServer(cfg, state, nil, nil, nil, engine, nil, nil, "0123456789abcdef0123456789abcdef")

	request := func(id, confirmation string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{
			"action": "archive_and_reinitialize", "confirmation": confirmation,
			"reason": "forensics exported and operator approved recovery",
		})
		if err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/xdr/recovery", bytes.NewReader(body))
		req.Host = "127.0.0.1"
		req.Header.Set("Authorization", "Bearer 0123456789abcdef0123456789abcdef")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VGT-Request-ID", id)
		server.http.Handler.ServeHTTP(recorder, req)
		return recorder
	}

	if recorder := request("recovery_1111111111111111", "WRONG"); recorder.Code != http.StatusBadRequest {
		t.Fatalf("wrong recovery confirmation returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if recorder := request("recovery_2222222222222222", xdrRecoveryConfirmation); recorder.Code != http.StatusOK {
		t.Fatalf("valid recovery returned %d: %s", recorder.Code, recorder.Body.String())
	}
	if engine.IncidentIntegrityReport().XDRDegraded {
		t.Fatalf("XDR remained degraded after successful API recovery: %+v", engine.IncidentIntegrityReport())
	}
}

func TestIncidentRecoveryRefusesHealthyLedger(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logger, err := NewIncidentLogger(filepath.Join(dir, "incidents.jsonl"), filepath.Join(dir, "xdr.key"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = logger.Recover(context.Background(), strings.Repeat("a", 64))
	if !errors.Is(err, errIncidentRecoveryNotRequired) {
		t.Fatalf("healthy ledger recovery returned %v", err)
	}
}

func TestIncidentRecoveryReasonValidation(t *testing.T) {
	t.Parallel()
	valid := []string{"Operator approved recovery", "Incident chain geprüft"}
	for _, value := range valid {
		if !validRecoveryReason(value) {
			t.Fatalf("valid recovery reason rejected: %q", value)
		}
	}
	invalid := []string{"short", "contains\nnewline", strings.Repeat("x", 241)}
	for _, value := range invalid {
		if validRecoveryReason(value) {
			t.Fatalf("invalid recovery reason accepted: %q", value)
		}
	}
}

// TestIncidentLogRotationKeepsTheChainAlive covers the retention rule for the forensic incident
// log: at the budget the sealed segment is archived and a fresh chain continues.
//
// Without this, filling the log stopped the recording, degraded XDR, and blocked every
// promotion while pausing the automatic response - the retention limit of a log disabling part
// of the protection until an operator intervened, which is what happened twice on the
// production host in one day.
func TestIncidentLogRotationKeepsTheChainAlive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLogger(logPath, keyPath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 200; i++ {
		if _, err := logger.Append(XDRIncident{
			ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 50,
			RuleIDs: []string{"TEST"}, Categories: []string{"test"},
			Summary: strings.Repeat("forensic record ", 4), Decision: "alert", Action: "none", Outcome: "observed",
		}); err != nil {
			break
		}
	}
	if err := logger.Healthy(); err == nil {
		t.Fatal("the fixture did not fill the configured budget")
	}
	if size, budget := logger.StoredBytes(); size == 0 || budget != 4096 {
		t.Fatalf("size=%d budget=%d", size, budget)
	}

	result, err := logger.Rotate(context.Background(), "unit test rotation at the budget")
	if err != nil {
		t.Fatalf("rotation failed: %v", err)
	}
	if result.ArchiveID == "" || !result.Integrity.Healthy {
		t.Fatalf("rotation result: %+v", result)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("the fresh chain does not verify: %v", err)
	}
	if _, err := logger.Append(XDRIncident{
		ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 10,
		RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "after rotation",
		Decision: "alert", Action: "none", Outcome: "observed",
	}); err != nil {
		t.Fatalf("the fresh chain refused a record: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "xdr-recovery", result.ArchiveID, "incident-log.bin.gz")); err != nil {
		t.Fatalf("the sealed segment was not archived: %v", err)
	}
}

// TestIncidentLogRotationWorksOnAHealthyLedgerAtTheBudget is the state the automatic rotation
// actually runs in, and the state the other rotation test never produced.
//
// The retention rule fires at ninety percent of the budget - while the ledger is still healthy and
// still recording. The implementation delegated to the recovery path, whose first guard refuses an
// intact ledger ("incident ledger recovery is not required"), so the rotation failed exactly when it
// was supposed to protect the recording: the log filled to its hard limit, stopped accepting
// records, degraded XDR and paused the automatic response. Filling the log until it fails (as the
// test above does) produces the recoverable state instead, where the same call succeeds - which is
// why this defect survived the suite and reached production.
func TestIncidentLogRotationWorksOnAHealthyLedgerAtTheBudget(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	const budget = int64(64 << 10)
	logger, err := NewIncidentLogger(logPath, keyPath, budget)
	if err != nil {
		t.Fatal(err)
	}
	fillIncidentLogToPercent(t, logger, budget, evidenceRotationThresholdPercent)

	if err := logger.Healthy(); err != nil {
		t.Fatalf("the fixture left the ledger damaged instead of healthy: %v", err)
	}
	size, _ := logger.StoredBytes()
	if size*100 < budget*evidenceRotationThresholdPercent {
		t.Fatalf("the fixture did not reach the retention threshold: %d of %d", size, budget)
	}
	if size >= budget {
		t.Fatalf("the fixture crossed the hard budget instead of stopping at the threshold: %d", size)
	}

	result, err := logger.Rotate(context.Background(), "incident-log retention budget reached; sealing the segment before recording stops")
	if err != nil {
		t.Fatalf("rotation of a healthy ledger at the retention threshold failed: %v", err)
	}
	if result.ArchiveID == "" || !result.Integrity.Healthy {
		t.Fatalf("rotation result: %+v", result)
	}
	if err := logger.Healthy(); err != nil {
		t.Fatalf("the fresh chain is not healthy: %v", err)
	}
	if size, _ := logger.StoredBytes(); size != 0 {
		t.Fatalf("the fresh chain did not start empty: %d", size)
	}
	if _, err := os.Stat(filepath.Join(dir, "xdr-recovery", result.ArchiveID, "incident-log.bin.gz")); err != nil {
		t.Fatalf("the sealed segment was not archived: %v", err)
	}
	if _, err := logger.Append(XDRIncident{
		ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 10,
		RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "after the rotation",
		Decision: "alert", Action: "none", Outcome: "observed",
	}); err != nil {
		t.Fatalf("the fresh chain refused a record: %v", err)
	}
}

// TestIncidentLogRotationRefusesAnEmptyLedger keeps the sealing honest: a rotation with nothing to
// seal must not create an empty archive that looks like forensic evidence.
func TestIncidentLogRotationRefusesAnEmptyLedger(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logger, err := NewIncidentLogger(filepath.Join(dir, "incidents.jsonl"), filepath.Join(dir, "xdr.key"), 4096)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Rotate(context.Background(), "nothing to seal"); err == nil {
		t.Fatal("an empty ledger was rotated into an empty archive")
	}
}

// fillIncidentLogToPercent appends records until the ledger reaches the given share of its budget,
// stopping before it crosses the hard limit - the window the automatic rotation runs in.
func fillIncidentLogToPercent(t *testing.T, logger *IncidentLogger, budget, percent int64) {
	t.Helper()
	for i := 0; i < 100000; i++ {
		size, _ := logger.StoredBytes()
		if size*100 >= budget*percent {
			return
		}
		if _, err := logger.Append(XDRIncident{
			ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 50,
			RuleIDs: []string{"TEST"}, Categories: []string{"test"},
			Summary: strings.Repeat("forensic record ", 64), Decision: "alert", Action: "none", Outcome: "observed",
		}); err != nil {
			t.Fatalf("append %d failed before the retention threshold: %v", i, err)
		}
	}
	t.Fatal("the ledger never reached the retention threshold")
}

// TestIncidentLedgerRecoveryWorksWhileEnforcementIsRetained is the deadlock the fail-closed
// change would otherwise have created.
//
// Recovery used to require observe enforcement, which was harmless while an automatic fall-back
// emptied the kernel policy: the operator was already unarmed. Under fail-closed retention the
// platform keeps enforcing while it is degraded, so the same precondition meant the incident
// ledger could only be recovered by first giving up the protection that the recovery exists to
// preserve - and a degraded XDR state could never be cleared, which keeps automatic response
// paused indefinitely. Auditability is served by the sealed archive and the evidence records,
// not by the enforcement mode.
func TestIncidentLedgerRecoveryWorksWhileEnforcementIsRetained(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(XDRIncident{ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 50, RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "test", Decision: "alert", Action: "none", Outcome: "observed"}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(logPath, []byte(strings.Replace(string(raw), `"score":50`, `"score":51`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}
	if quarantined.Healthy() == nil {
		t.Fatal("the fixture did not quarantine the damaged incident chain")
	}

	cfg := defaultConfig()
	state := NewState("test-node", cfg)
	// The retained state: the kernel keeps enforcing while the platform is degraded.
	state.SetModes("enforce", "observe")
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{
		cfg: cfg, state: state, logger: quarantined,
		degradeCauses: map[string]string{}, recoveryGate: make(chan struct{}, 1),
	}
	engine.recoveryGate <- struct{}{}
	engine.markDegradedCause("incident_log", "incident log integrity failure: "+quarantined.Healthy().Error())

	if _, err := engine.RecoverIncidentLedger(context.Background(), "recover the forensic chain without giving up enforcement"); err != nil {
		t.Fatalf("recovery was refused while enforcement was retained: %v", err)
	}
	if enforcement, _ := state.Modes(); enforcement != "enforce" {
		t.Fatalf("the recovery changed the enforcement to %s", enforcement)
	}
}

func TestXDREngineRecoveryClearsOnlyIncidentLedgerDegradation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		if _, err := logger.Append(XDRIncident{ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 50, RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "test", Decision: "alert", Action: "none", Outcome: "observed"}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"score":50`, `"score":51`, 1))
	if err := os.WriteFile(logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined, err := NewIncidentLoggerWithStorage(logPath, keyPath, "", "test-node")
	if err != nil {
		t.Fatal(err)
	}

	cfg := defaultConfig()
	state := NewState("test-node", cfg)
	state.SetModes("observe", "observe")
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{
		cfg: cfg, state: state, logger: quarantined,
		degradeCauses: map[string]string{}, recoveryGate: make(chan struct{}, 1),
	}
	engine.recoveryGate <- struct{}{}
	engine.markDegradedCause("incident_log", "incident log integrity failure: "+quarantined.Healthy().Error())

	result, err := engine.RecoverIncidentLedger(context.Background(), "forensic export created before recovery")
	if err != nil {
		t.Fatal(err)
	}
	if !result.Integrity.Healthy {
		t.Fatalf("recovery result not healthy: %+v", result)
	}
	if degraded, reason := engine.degradedState(); degraded {
		t.Fatalf("incident-only degradation remained after verified recovery: %s", reason)
	}
	if state.Snapshot().XDR.Degraded {
		t.Fatalf("state remained degraded after verified recovery: %+v", state.Snapshot().XDR)
	}
	kinds := map[string]bool{}
	for _, record := range ledger.Recent(20) {
		kinds[record.Kind] = true
	}
	for _, kind := range []string{"xdr.recovery_started", "xdr.corrupt_chain_archived", "xdr.new_chain_verified", "xdr.recovery_completed"} {
		if !kinds[kind] {
			t.Fatalf("mandatory recovery evidence %q missing: %+v", kind, kinds)
		}
	}
}

func TestXDREngineRecoveryRefusesAdditionalDegradedCause(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	logger, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := logger.Append(XDRIncident{ID: "one", Severity: "warning", RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "test", Decision: "alert", Action: "none", Outcome: "observed"}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	b = []byte(strings.Replace(string(b), `"summary":"test"`, `"summary":"tampered"`, 1))
	if err := os.WriteFile(logPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined, err := NewIncidentLogger(logPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg := defaultConfig()
	state := NewState("test-node", cfg)
	state.SetModes("observe", "observe")
	ledger, _ := evidenceFixture(t)
	if err := state.AttachEvidenceLedger(ledger); err != nil {
		t.Fatal(err)
	}
	engine := &XDREngine{cfg: cfg, state: state, logger: quarantined, degradeCauses: map[string]string{}, recoveryGate: make(chan struct{}, 1)}
	engine.recoveryGate <- struct{}{}
	engine.markDegradedCause("incident_log", "incident log integrity failure")
	engine.markDegradedCause("runtime", "process sensor unavailable")

	if _, err := engine.RecoverIncidentLedger(context.Background(), "forensics captured before recovery"); err == nil {
		t.Fatal("recovery was allowed while an independent degraded cause remained")
	}
	if !state.Snapshot().XDR.Degraded {
		t.Fatal("XDR unexpectedly left degraded state")
	}
}

func TestEncryptedIncidentRecoveryCreatesVerifiableFreshHead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	storageKeyPath := testSecret(t, dir, "storage.key")
	logger, err := NewIncidentLoggerWithStorage(logPath, keyPath, storageKeyPath, "node-encrypted")
	if err != nil {
		t.Fatal(err)
	}
	for n := 0; n < 2; n++ {
		if _, err := logger.Append(XDRIncident{
			ID: randomID(), Time: time.Now().UTC(), Severity: "warning", Score: 50,
			RuleIDs: []string{"TEST"}, Categories: []string{"test"}, Summary: "encrypted",
			Decision: "alert", Action: "none", Outcome: "observed",
		}); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
	if len(lines) != 2 || len(lines[1]) < 16 {
		t.Fatalf("unexpected encrypted incident log layout")
	}
	// Change one non-structural byte in the encrypted envelope. The exact failure
	// classification is intentionally irrelevant; recovery must preserve it and
	// create a fresh encrypted head using the existing storage key.
	idx := len(lines[1]) / 2
	if lines[1][idx] == 'a' {
		lines[1][idx] = 'b'
	} else {
		lines[1][idx] = 'a'
	}
	corrupt := append(bytes.Join(lines, []byte("\n")), '\n')
	if err := os.WriteFile(logPath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	quarantined, err := NewIncidentLoggerWithStorage(logPath, keyPath, storageKeyPath, "node-encrypted")
	if err != nil {
		t.Fatal(err)
	}
	if quarantined.Healthy() == nil {
		t.Fatal("tampered encrypted incident chain was accepted")
	}
	status := quarantined.IntegrityStatus()
	if !status.Recoverable {
		t.Fatalf("encrypted incident corruption was not classified as recoverable: %+v", status)
	}
	result, err := quarantined.Recover(context.Background(), strings.Repeat("c", 64))
	if err != nil {
		t.Fatal(err)
	}
	if !result.Integrity.Healthy {
		t.Fatalf("encrypted recovery did not return healthy state: %+v", result)
	}
	if err := quarantined.Verify(); err != nil {
		t.Fatalf("fresh encrypted incident chain/head failed verification: %v", err)
	}
	reopened, err := NewIncidentLoggerWithStorage(logPath, keyPath, storageKeyPath, "node-encrypted")
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.Healthy(); err != nil {
		t.Fatalf("reopened encrypted incident chain is unhealthy: %v", err)
	}
}

// TestABudgetExhaustedIncidentLogIsRecoverable covers the terminal state a full forensic log
// used to create.
//
// The log stopped at its budget, was classified as unrecoverable, and the release gate refuses
// promotion while XDR is degraded - so a platform whose incident log filled up could never be
// armed again, and protection stayed off with no path back. A full log is not a corrupt log:
// the chain is intact and complete, and archiving it preserves exactly the evidence the
// operator needs.
func TestABudgetExhaustedIncidentLogIsRecoverable(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "incidents.jsonl")
	keyPath := filepath.Join(dir, "xdr.key")
	// A budget that accepts records and is then exhausted, so there is a sealed segment to
	// archive. A one-byte budget would reject the first record and leave nothing behind,
	// which is a different case and proves nothing about archiving.
	logger, err := NewIncidentLogger(logPath, keyPath, 4096)
	if err != nil {
		t.Fatal(err)
	}
	appended := 0
	for i := 0; i < 200; i++ {
		_, err := logger.Append(XDRIncident{
			ID: "budget", RuleIDs: []string{"TEST"}, Categories: []string{"test"},
			Summary: strings.Repeat("forensic record ", 4), Decision: "alert", Action: "none", Outcome: "observed",
		})
		if err != nil {
			break
		}
		appended++
	}
	if appended < 2 {
		t.Fatalf("the fixture wrote %d records, which is not enough to fill the budget", appended)
	}
	if err := logger.Healthy(); err == nil {
		t.Fatal("a log that stopped at its budget was reported healthy")
	}
	status := logger.IntegrityStatus()
	if status.ReasonCode != "SIZE_BUDGET_EXHAUSTED" {
		t.Fatalf("reason=%s", status.ReasonCode)
	}
	if !status.Recoverable {
		t.Fatalf("a full incident log was classified as unrecoverable: %+v", status)
	}

	result, err := logger.Recover(context.Background(), strings.Repeat("d", 64))
	if err != nil {
		t.Fatalf("recovery of a full incident log failed: %v", err)
	}
	if !result.Integrity.Healthy {
		t.Fatalf("recovery did not return a healthy chain: %+v", result.Integrity)
	}
	if err := logger.Verify(); err != nil {
		t.Fatalf("fresh incident chain failed verification: %v", err)
	}
	// The sealed segment is preserved, because that is the point of recovering instead of
	// truncating.
	archived := filepath.Join(dir, "xdr-recovery", result.ArchiveID, "incident-log.bin.gz")
	info, err := os.Stat(archived)
	if err != nil {
		t.Fatalf("the sealed incident log was not archived: %v", err)
	}
	if info.Size() == 0 {
		t.Fatal("the archived segment is empty")
	}
}

// readGzipTestFile decodes one sealed archive for byte-for-byte test assertions.
func readGzipTestFile(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	plain, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	return plain
}
