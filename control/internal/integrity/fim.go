// STATUS: DIAMANT VGT SUPREME
package integrity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const (
	fimBaselineSchema = "vgt-gedefense-fim-v1"
	fimPurpose        = "fim-baseline"

	// fimReleaseRoot is the only roll-forward path an authorized release
	// rebaseline may accept. It is a constant, not a setting: widening it is a
	// code review, not an administration decision.
	fimReleaseRoot = "/opt/vgt/gedefense/current"

	FIMRebaselineScopeRelease   = "release"
	FIMRebaselineConfirmPhrase  = "REBASELINE RELEASE"
	FIMRebaselineMinReasonBytes = 8
	FIMRebaselineMaxReasonBytes = 240
	FIMRebaselineMaxPaths       = 512
)

// fimRebaselineConfigPaths is the explicit, bounded allowlist of operator
// configuration files that a release rebaseline may refresh together with the
// release artifacts. Configuration changes after an update are the one class a
// pure release-scope walk cannot see; naming them here keeps the scope closed
// instead of blessing "whatever changed under /etc".
var fimRebaselineConfigPaths = []string{
	"/etc/vgt/gedefense/gedefense.toml",
	"/etc/vgt/gedefense/xdr-baseline.json",
	"/etc/systemd/system/gedefense-core.service",
	"/etc/systemd/system/gedefense-capture-helper.service",
	"/etc/systemd/system/gedefense-control.service",
	"/etc/systemd/system/gedefense-access.service",
	"/etc/systemd/system/gedefense-cell-helper.service",
	"/etc/systemd/system/gedefense-bpffs.service",
	"/etc/systemd/system/gedefense-provision.service",
	"/etc/systemd/system/gedefense-updater.service",
	"/etc/systemd/system/gedefense-updater.path",
	"/etc/tmpfiles.d/vgt-gedefense.conf",
}

type FIMRecord struct {
	SHA256 string      `json:"sha256"`
	Size   int64       `json:"size"`
	Mode   os.FileMode `json:"mode"`
}

type FIMBaseline struct {
	Schema     string               `json:"schema"`
	Generation uint64               `json:"generation"`
	CreatedAt  time.Time            `json:"created_at"`
	Roots      []string             `json:"roots"`
	Files      map[string]FIMRecord `json:"files"`
}

// Wave 3 / State-Hub S3b / Wave 4 W4-I1: the FIM status DTOs live in
// internal/state. The engine keeps these local aliases so its scan and
// rebaseline code stays unchanged; the root compatibility facade re-exports
// the same alias chain (FIMStatus = state.FIMStatus), so every root reference
// and the JSON wire format stay byte-identical.
type FIMFinding = state.FIMFinding
type FIMScanSummary = state.FIMScanSummary
type FIMStatus = state.FIMStatus

type FIMEngine struct {
	mu           sync.RWMutex
	roots        []string
	baselinePath string
	storage      *secguard.StorageCipher
	baseline     FIMBaseline
	lastScan     *FIMScanSummary
	integrityErr error
	scanning     bool
	policy       settings.FIMPolicy
	// releaseRoot and releaseConfigPaths bound the authorized release
	// rebaseline scope (FIND W-REBASE). They default to the compiled-in release
	// path and never leave the protected root set; tests set the fields directly
	// to exercise the merge without a deployed release tree.
	releaseRoot        string
	releaseConfigPaths []string
	// walkDir is nil in production; collect then uses filepath.WalkDir. Tests set
	// it to drive deterministic transient/permission walk errors without racing
	// a live directory.
	walkDir fimWalkDirFunc
}

// fimWalkDirFunc mirrors filepath.WalkDir. It exists only as a test seam for
// the traversal error paths; no caller outside fim_l004_test.go sets it.
type fimWalkDirFunc func(root string, fn fs.WalkDirFunc) error

func NewFIMEngine(paths []string, baselinePath string, storage *secguard.StorageCipher) (*FIMEngine, error) {
	if storage == nil {
		return nil, errors.New("FIM requires encrypted storage")
	}
	if !filepath.IsAbs(baselinePath) {
		return nil, errors.New("FIM baseline path must be absolute")
	}
	roots, err := normalizeFIMRoots(paths)
	if err != nil {
		return nil, err
	}
	engine := &FIMEngine{
		roots: roots, baselinePath: baselinePath, storage: storage,
		baseline:           FIMBaseline{Schema: fimBaselineSchema, Roots: roots, Files: make(map[string]FIMRecord)},
		policy:             settings.DefaultIntegrityFabricSettings(settings.Config{}).FIM.Policy(),
		releaseRoot:        fimReleaseRoot,
		releaseConfigPaths: append([]string(nil), fimRebaselineConfigPaths...),
	}
	if err := engine.load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		engine.integrityErr = err
		// The API deliberately reports only QUARANTINED; the journal carries the
		// concrete reason (for example a stored baseline bound to a root set that
		// is dynamic or no longer configured) so an operator can clean the roots
		// and create a fresh baseline.
		log.Printf("FIM baseline integrity error: %v", err)
	}
	return engine, nil
}

func (e *FIMEngine) load() error {
	policy := e.policySnapshot()
	raw, err := secguard.ReadBoundedPrivateFile(e.baselinePath, policy.MaxBaselineBytes)
	if err != nil {
		return err
	}
	// The baseline carries no independent signature over its records - the AEAD binding is its
	// authenticity proof - so an unencrypted document is refused rather than migrated. The only
	// sanctioned way to replace a FIM baseline is the authenticated release rebaseline.
	plaintext, _, err := e.storage.Decrypt(e.baselinePath, fimPurpose, raw, nil)
	if err != nil {
		if errors.Is(err, secguard.ErrStoragePlaintext) {
			return errors.New("FIM baseline authentication failed: unencrypted baselines are rejected; an authenticated release rebaseline is the only migration")
		}
		return fmt.Errorf("FIM baseline authentication failed: %w", err)
	}
	baseline, err := decodeFIMBaseline(plaintext, policy)
	if err != nil {
		return err
	}
	if !equalStrings(baseline.Roots, e.roots) {
		return errors.New("FIM baseline roots differ from configured protected roots")
	}
	e.baseline = baseline
	return nil
}

func decodeFIMBaseline(raw []byte, policy settings.FIMPolicy) (FIMBaseline, error) {
	var baseline FIMBaseline
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&baseline); err != nil {
		return FIMBaseline{}, fmt.Errorf("FIM baseline decode: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return FIMBaseline{}, errors.New("FIM baseline contains trailing data")
	}
	if baseline.Schema != fimBaselineSchema || baseline.Generation == 0 || baseline.CreatedAt.IsZero() {
		return FIMBaseline{}, errors.New("FIM baseline metadata is invalid")
	}
	if len(baseline.Files) == 0 || len(baseline.Files) > policy.MaxFiles {
		return FIMBaseline{}, errors.New("FIM baseline file count is outside bounds")
	}
	roots, err := normalizeFIMRoots(baseline.Roots)
	if err != nil {
		return FIMBaseline{}, fmt.Errorf("FIM baseline roots are invalid: %w", err)
	}
	if !equalStrings(roots, baseline.Roots) {
		return FIMBaseline{}, errors.New("FIM baseline roots are not canonical")
	}
	for path, record := range baseline.Files {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(record.SHA256) != 64 ||
			record.Size < 0 || record.Size > policy.MaxFileBytes {
			return FIMBaseline{}, errors.New("FIM baseline contains an invalid record")
		}
		if _, err := hex.DecodeString(record.SHA256); err != nil {
			return FIMBaseline{}, errors.New("FIM baseline contains an invalid digest")
		}
	}
	return baseline, nil
}

func (e *FIMEngine) CreateBaseline() (FIMStatus, error) {
	policy := e.policySnapshot()
	if !policy.Enabled {
		return FIMStatus{}, errors.New("file integrity monitoring is disabled by policy")
	}
	if err := e.beginScan(); err != nil {
		return e.Status(), err
	}
	defer e.endScan()

	files, err := e.collect()
	if err != nil {
		return e.setFault(err), err
	}
	records := make(map[string]FIMRecord, len(files))
	for _, path := range files {
		record, err := hashFIMFile(path, policy.MaxFileBytes)
		if err != nil {
			fault := fmt.Errorf("FIM refused to trust %s: %w", path, err)
			return e.setFault(fault), fault
		}
		records[path] = record
	}
	if len(records) == 0 {
		err := errors.New("FIM baseline cannot be empty")
		return e.setFault(err), err
	}

	e.mu.RLock()
	generation := e.baseline.Generation + 1
	e.mu.RUnlock()
	baseline := FIMBaseline{
		Schema: fimBaselineSchema, Generation: generation, CreatedAt: time.Now().UTC(),
		Roots: append([]string(nil), e.roots...), Files: records,
	}
	plaintext, err := json.Marshal(baseline)
	if err != nil {
		return e.setFault(err), err
	}
	sealed, err := e.storage.Encrypt(e.baselinePath, fimPurpose, generation, plaintext)
	if err != nil {
		return e.setFault(err), err
	}
	if err := os.MkdirAll(filepath.Dir(e.baselinePath), 0o700); err != nil {
		return e.setFault(err), err
	}
	if err := secguard.AtomicWriteFile(e.baselinePath, sealed, 0o600); err != nil {
		return e.setFault(err), err
	}

	e.mu.Lock()
	e.baseline = baseline
	e.integrityErr = nil
	e.lastScan = nil
	e.mu.Unlock()
	return e.Status(), nil
}

func (e *FIMEngine) Scan() (FIMScanSummary, error) {
	if err := e.beginScan(); err != nil {
		return FIMScanSummary{}, err
	}
	defer e.endScan()
	return e.scanLocked()
}

// scanLocked verifies the protected set against the loaded baseline. The caller
// owns the scan slot (beginScan/endScan) so one walk serves both the periodic
// verification and the authorized release rebaseline, and neither can interleave
// with the other.
func (e *FIMEngine) scanLocked() (FIMScanSummary, error) {
	e.mu.RLock()
	baseline := cloneFIMBaseline(e.baseline)
	loadErr := e.integrityErr
	e.mu.RUnlock()
	if loadErr != nil {
		return FIMScanSummary{}, loadErr
	}
	if baseline.Generation == 0 {
		return FIMScanSummary{}, errors.New("FIM baseline has not been created")
	}
	policy := e.policySnapshot()
	if !policy.Enabled {
		return FIMScanSummary{}, errors.New("file integrity monitoring is disabled by policy")
	}
	files, err := e.collect()
	if err != nil {
		e.setFault(err)
		return FIMScanSummary{}, err
	}

	started := time.Now().UTC()
	summary := FIMScanSummary{StartedAt: started, Findings: make([]FIMFinding, 0)}
	seen := make(map[string]struct{}, len(files))
	for _, path := range files {
		seen[path] = struct{}{}
		summary.Total++
		current, hashErr := hashFIMFile(path, policy.MaxFileBytes)
		if hashErr != nil {
			summary.Errors++
			appendFIMFinding(&summary, FIMFinding{Path: path, Status: "ERROR", Message: "file could not be verified"}, policy.MaxFindings)
			continue
		}
		expected, exists := baseline.Files[path]
		if !exists {
			summary.New++
			appendFIMFinding(&summary, FIMFinding{Path: path, Status: "NEW", Size: current.Size, Mode: current.Mode.String()}, policy.MaxFindings)
			continue
		}
		if current.SHA256 != expected.SHA256 || current.Size != expected.Size || current.Mode != expected.Mode {
			summary.Tampered++
			appendFIMFinding(&summary, FIMFinding{Path: path, Status: "TAMPERED", Size: current.Size, Mode: current.Mode.String()}, policy.MaxFindings)
			continue
		}
		summary.Verified++
	}
	for path := range baseline.Files {
		if _, exists := seen[path]; exists {
			continue
		}
		summary.Total++
		summary.Missing++
		appendFIMFinding(&summary, FIMFinding{Path: path, Status: "MISSING"}, policy.MaxFindings)
	}
	sort.Slice(summary.Findings, func(i, j int) bool {
		return summary.Findings[i].Path < summary.Findings[j].Path
	})
	summary.FinishedAt = time.Now().UTC()

	e.mu.Lock()
	e.lastScan = cloneFIMSummary(&summary)
	e.mu.Unlock()
	return summary, nil
}

func appendFIMFinding(summary *FIMScanSummary, finding FIMFinding, maxFindings int) {
	if len(summary.Findings) < maxFindings {
		summary.Findings = append(summary.Findings, finding)
	}
}

func (e *FIMEngine) beginScan() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.scanning {
		return errors.New("FIM operation already in progress")
	}
	e.scanning = true
	return nil
}

func (e *FIMEngine) endScan() {
	e.mu.Lock()
	e.scanning = false
	e.mu.Unlock()
}

func addFIMCandidate(files map[string]struct{}, path string, info os.FileInfo, totalBytes *int64, policy settings.FIMPolicy) error {
	if info.Size() < 0 || info.Size() > policy.MaxFileBytes {
		return fmt.Errorf("protected file exceeds size boundary: %s", path)
	}
	if _, exists := files[path]; exists {
		return nil
	}
	if len(files) >= policy.MaxFiles || *totalBytes > policy.MaxTotalBytes-info.Size() {
		return errors.New("FIM traversal budget exhausted")
	}
	files[path] = struct{}{}
	*totalBytes += info.Size()
	return nil
}

func hashFIMFile(path string, maxFileBytes int64) (FIMRecord, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return FIMRecord{}, err
	}
	if !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 {
		return FIMRecord{}, errors.New("file is not a regular non-symlink object")
	}
	if before.Size() < 0 || before.Size() > maxFileBytes {
		return FIMRecord{}, errors.New("file exceeds size boundary")
	}
	file, err := os.Open(path)
	if err != nil {
		return FIMRecord{}, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(before, opened) {
		return FIMRecord{}, errors.New("file identity changed before hashing")
	}
	digest := sha256.New()
	written, err := io.Copy(digest, io.LimitReader(file, maxFileBytes+1))
	if err != nil || written != before.Size() {
		return FIMRecord{}, errors.New("file changed while hashing")
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || after.Size() != before.Size() || after.ModTime() != before.ModTime() {
		return FIMRecord{}, errors.New("file identity changed while hashing")
	}
	return FIMRecord{
		SHA256: hex.EncodeToString(digest.Sum(nil)), Size: after.Size(), Mode: after.Mode().Perm(),
	}, nil
}

// TitanBaselineRecord exposes the approved baseline record for a path to the
// Titan trust engine. It returns no record when the FIM baseline failed
// authentication, so a damaged baseline can never authorize a change.
func (e *FIMEngine) TitanBaselineRecord(path string) (FIMRecord, uint64, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.integrityErr != nil {
		return FIMRecord{}, e.baseline.Generation, false
	}
	record, exists := e.baseline.Files[filepath.Clean(path)]
	return record, e.baseline.Generation, exists
}

func cloneFIMBaseline(source FIMBaseline) FIMBaseline {
	clone := source
	clone.Roots = append([]string(nil), source.Roots...)
	clone.Files = make(map[string]FIMRecord, len(source.Files))
	for path, record := range source.Files {
		clone.Files[path] = record
	}
	return clone
}

func cloneFIMSummary(source *FIMScanSummary) *FIMScanSummary {
	if source == nil {
		return nil
	}
	clone := *source
	clone.Findings = append([]FIMFinding(nil), source.Findings...)
	return &clone
}

func (e *FIMEngine) setFault(err error) FIMStatus {
	e.mu.Lock()
	e.integrityErr = err
	e.mu.Unlock()
	return e.Status()
}

func (e *FIMEngine) Status() FIMStatus {
	e.mu.RLock()
	defer e.mu.RUnlock()
	status := FIMStatus{
		Enabled: true, Health: FIMHealthNoBaseline, BaselineCount: len(e.baseline.Files),
		Generation: e.baseline.Generation, Roots: append([]string(nil), e.roots...),
		LastScan: cloneFIMSummary(e.lastScan),
	}
	if e.integrityErr != nil {
		status.Health = FIMHealthQuarantined
		status.Error = "FIM baseline integrity unavailable"
		return status
	}
	if e.baseline.Generation == 0 {
		return status
	}
	status.Health = FIMHealthPending
	if e.lastScan == nil {
		return status
	}
	switch {
	case e.lastScan.Errors > 0:
		status.Health = FIMHealthDegraded
	case e.lastScan.Tampered > 0 || e.lastScan.Missing > 0 || e.lastScan.New > 0:
		status.Health = FIMHealthTampered
	default:
		status.Health = FIMHealthVerified
	}
	return status
}
