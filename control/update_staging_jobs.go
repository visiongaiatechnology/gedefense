// STATUS: DIAMANT VGT SUPREME
package main

// AP 6c: job-file/status/rejection helpers of the offline-update upload staging.
// These helpers never extract or commit a bundle; they only project, quarantine
// and atomically persist the worker-compatible job documents.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const updateBundleHashCooldown = 5 * time.Second

type bundleFileFingerprint struct {
	Dev     uint64
	Ino     uint64
	Size    int64
	MtimeNS int64
}

type updateBundleHashCall struct {
	done chan struct{}
	hash string
	err  error
}

type updateBundleHashEntry struct {
	fp   bundleFileFingerprint
	hash string
	at   time.Time
}

var (
	updateBundleHashMu       sync.Mutex
	updateBundleHashInflight = make(map[string]*updateBundleHashCall)
	updateBundleHashRecent   = make(map[string]updateBundleHashEntry)
	updateArchiveHashCalls   atomic.Int64
)

func bundleFingerprintFromInfo(info os.FileInfo) bundleFileFingerprint {
	fp := bundleFileFingerprint{
		Size:    info.Size(),
		MtimeNS: info.ModTime().UTC().UnixNano(),
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat != nil {
		fp.Dev = uint64(stat.Dev)
		fp.Ino = uint64(stat.Ino)
	}
	return fp
}

// updateJobMeta is the bounded upload metadata sidecar.
type updateJobMeta struct {
	Schema     string `json:"schema"`
	SHA256     string `json:"sha256"`
	Version    string `json:"version"`
	Actor      string `json:"actor"`
	RequestID  string `json:"request_id"`
	UploadedAt string `json:"uploaded_at"`
	Size       int64  `json:"size,omitempty"`
	Dev        uint64 `json:"dev,omitempty"`
	Inode      uint64 `json:"inode,omitempty"`
	MtimeNS    int64  `json:"mtime_ns,omitempty"`
	CachedAt   string `json:"cached_at,omitempty"`
}

// stagedUpdateJob is the operator-visible status projection of one queued job.
type stagedUpdateJob struct {
	JobID      string `json:"job_id"`
	Bundle     string `json:"bundle"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	UploadedAt string `json:"uploaded_at"`
	Status     string `json:"status"`
}

// acceptUpdateArchive moves a fully written and preverified archive into the
// watched queue and writes the worker job atomically. It returns idempotent=true
// when the identical bundle+job already existed. The caller deletes tempPath on
// error; on success the archive has been consumed.
func acceptUpdateArchive(policy updateUploadPolicy, tempPath, rawName, actor, requestID string) (job stagedUpdateJob, idempotent bool, err error) {
	bundleName, err := sanitizeUpdateBundleName(rawName)
	if err != nil {
		return stagedUpdateJob{}, false, err
	}
	if err := ensureUpdateDirs(policy); err != nil {
		return stagedUpdateJob{}, false, err
	}
	jobName := bundleName + updateJobSuffix
	bundlePath := filepath.Join(policy.StagedDir, bundleName)
	jobPath := filepath.Join(policy.StagedDir, jobName)
	metaPath := jobPath + ".meta.json"

	hash, err := hashUpdateArchive(tempPath)
	if err != nil {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: uploaded archive: %v", errUpdateUploadStorage, err)
	}
	version, _, err := preverifyUpdateArchive(policy, tempPath)
	if err != nil {
		return stagedUpdateJob{}, false, err
	}

	updateUploadMu.Lock()
	defer updateUploadMu.Unlock()
	existing := inspectStagedUpdateJob(policy, jobName)
	if existing != nil {
		switch {
		case existing.SHA256 == hash:
			_ = os.Remove(tempPath)
			return *existing, true, nil
		default:
			return stagedUpdateJob{}, false, errUpdateUploadConflict
		}
	}
	if _, statErr := os.Lstat(bundlePath); statErr == nil {
		return stagedUpdateJob{}, false, errUpdateUploadConflict
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: bundle target: %v", errUpdateUploadStorage, statErr)
	}
	if _, statErr := os.Lstat(jobPath); statErr == nil {
		return stagedUpdateJob{}, false, errUpdateUploadConflict
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: job target: %v", errUpdateUploadStorage, statErr)
	}

	if err := syncFile(tempPath); err != nil {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	if err := moveIntoPlace(tempPath, bundlePath); err != nil {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	now := policy.Now().UTC()
	jobDocument := struct {
		Schema      string `json:"schema"`
		Bundle      string `json:"bundle"`
		RequestedAt string `json:"requested_at"`
	}{
		Schema:      updateJobSchema,
		Bundle:      bundleName,
		RequestedAt: now.Format(time.RFC3339),
	}
	if err := writeBoundedFileAtomic(policy.StagedDir, jobPath, jobDocument, 0o600); err != nil {
		_ = os.Remove(bundlePath)
		return stagedUpdateJob{}, false, fmt.Errorf("%w: job file: %v", errUpdateUploadStorage, err)
	}
	size := int64(0)
	var fp bundleFileFingerprint
	if bundleInfo, statErr := os.Lstat(bundlePath); statErr == nil {
		size = bundleInfo.Size()
		fp = bundleFingerprintFromInfo(bundleInfo)
	}
	meta := updateJobMeta{
		Schema:     updateJobMetaSchema,
		SHA256:     hash,
		Version:    version,
		Actor:      boundedUpdateText(actor, 120),
		RequestID:  boundedUpdateText(requestID, 120),
		UploadedAt: now.Format(time.RFC3339),
		Size:       fp.Size,
		Dev:        fp.Dev,
		Inode:      fp.Ino,
		MtimeNS:    fp.MtimeNS,
		CachedAt:   now.Format(time.RFC3339),
	}
	if err := writeBoundedFileAtomic(policy.StagedDir, metaPath, meta, 0o600); err != nil {
		_ = os.Remove(jobPath)
		_ = os.Remove(bundlePath)
		return stagedUpdateJob{}, false, fmt.Errorf("%w: metadata file: %v", errUpdateUploadStorage, err)
	}
	if err := syncUpdateDirectory(policy.StagedDir); err != nil {
		return stagedUpdateJob{}, false, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	return stagedUpdateJob{
		JobID:      jobName,
		Bundle:     bundleName,
		Version:    version,
		SHA256:     hash,
		Size:       size,
		UploadedAt: now.Format(time.RFC3339),
		Status:     "staged",
	}, false, nil
}

// inspectStagedUpdateJob returns the current state of one job file, or nil when
// it does not exist. It never follows symlinks.
func inspectStagedUpdateJob(policy updateUploadPolicy, jobName string) *stagedUpdateJob {
	return inspectStagedUpdateJobWithMode(policy, jobName, false)
}

func inspectStagedUpdateJobWithMode(policy updateUploadPolicy, jobName string, allowSidecarCache bool) *stagedUpdateJob {
	if jobName != filepath.Base(jobName) || !strings.HasSuffix(jobName, updateJobSuffix) {
		return nil
	}
	jobPath := filepath.Join(policy.StagedDir, jobName)
	info, err := os.Lstat(jobPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	document, err := readUpdateJobDocument(jobPath)
	if err != nil {
		return nil
	}
	bundleName, err := sanitizeUpdateBundleName(document.Bundle)
	if err != nil {
		return nil
	}
	bundlePath := filepath.Join(policy.StagedDir, bundleName)
	bundleInfo, err := os.Lstat(bundlePath)
	if err != nil || !bundleInfo.Mode().IsRegular() || bundleInfo.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	fp := bundleFingerprintFromInfo(bundleInfo)
	metaPath := jobPath + ".meta.json"
	meta, metaErr := readUpdateJobMeta(metaPath)
	if allowSidecarCache && metaErr == nil && isUpdateManifestHex(strings.ToLower(meta.SHA256)) &&
		fp.Ino != 0 && meta.Size == fp.Size && meta.Dev == fp.Dev && meta.Inode == fp.Ino && meta.MtimeNS == fp.MtimeNS {
		return &stagedUpdateJob{
			JobID:      jobName,
			Bundle:     bundleName,
			Version:    meta.Version,
			SHA256:     strings.ToLower(meta.SHA256),
			Size:       bundleInfo.Size(),
			UploadedAt: document.RequestedAt,
			Status:     "staged",
		}
	}

	var hash string
	if allowSidecarCache {
		hash, err = hashUpdateArchiveCoalesced(bundlePath, fp, policy.Now())
	} else {
		hash, err = hashUpdateArchive(bundlePath)
	}
	if err != nil {
		return nil
	}
	projection := &stagedUpdateJob{
		JobID:      jobName,
		Bundle:     bundleName,
		SHA256:     hash,
		Size:       bundleInfo.Size(),
		UploadedAt: document.RequestedAt,
		Status:     "staged",
	}
	if metaErr == nil {
		projection.Version = meta.Version
		if meta.SHA256 != "" && meta.SHA256 != hash {
			// A mismatching sidecar is reported, not trusted for the hash.
			projection.Status = "metadata-mismatch"
		} else if allowSidecarCache && meta.SHA256 == hash && fp.Ino != 0 {
			meta.Size = fp.Size
			meta.Dev = fp.Dev
			meta.Inode = fp.Ino
			meta.MtimeNS = fp.MtimeNS
			meta.CachedAt = policy.Now().UTC().Format(time.RFC3339)
			_ = overwriteBoundedFileAtomic(policy.StagedDir, metaPath, meta, 0o600)
		}
	}
	return projection
}

// listStagedUpdateJobs lists queued jobs without following symlinks, using the
// fingerprint-bound metadata sidecar cache (dev, ino, size, mtime) and
// singleflight/cooldown coalescing so status GETs do not re-hash large bundles.
func listStagedUpdateJobs(policy updateUploadPolicy) ([]stagedUpdateJob, error) {
	entries, err := os.ReadDir(policy.StagedDir)
	if errors.Is(err, os.ErrNotExist) {
		return []stagedUpdateJob{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	jobs := make([]stagedUpdateJob, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), updateJobSuffix) {
			continue
		}
		if job := inspectStagedUpdateJobWithMode(policy, entry.Name(), true); job != nil {
			jobs = append(jobs, *job)
		}
	}
	sort.Slice(jobs, func(left, right int) bool { return jobs[left].JobID < jobs[right].JobID })
	return jobs, nil
}

// rejectUpdateJob moves exactly the job, its sidecar and its bundle into the
// rejected directory. It never extracts or commits a bundle.
func rejectUpdateJob(policy updateUploadPolicy, rawJobID string) (stagedUpdateJob, error) {
	jobID := strings.TrimSpace(rawJobID)
	if jobID == "" || len(jobID) > updateUploadNameMaxBytes+len(updateJobSuffix) || jobID != filepath.Base(jobID) ||
		strings.ContainsAny(jobID, "/\\\x00") {
		return stagedUpdateJob{}, errUpdateUploadNotFound
	}
	if !strings.HasSuffix(jobID, updateJobSuffix) {
		jobID += updateJobSuffix
	}
	if err := ensureUpdateDirs(policy); err != nil {
		return stagedUpdateJob{}, err
	}
	updateUploadMu.Lock()
	defer updateUploadMu.Unlock()
	jobPointer := inspectStagedUpdateJob(policy, jobID)
	if jobPointer == nil {
		return stagedUpdateJob{}, errUpdateUploadNotFound
	}
	job := *jobPointer
	jobPath := filepath.Join(policy.StagedDir, job.JobID)
	bundlePath := filepath.Join(policy.StagedDir, job.Bundle)
	metaPath := jobPath + ".meta.json"
	stamp := policy.Now().UTC().Format("20060102T150405")
	reject := func(source, destination string) error {
		if _, err := os.Lstat(source); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return os.Rename(source, destination)
	}
	if err := reject(jobPath, filepath.Join(policy.RejectedDir, job.JobID+"."+stamp+".rejected")); err != nil {
		return stagedUpdateJob{}, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	if err := reject(metaPath, filepath.Join(policy.RejectedDir, job.JobID+".meta."+stamp+".rejected")); err != nil {
		return stagedUpdateJob{}, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	if err := reject(bundlePath, filepath.Join(policy.RejectedDir, job.Bundle+"."+stamp+".rejected")); err != nil {
		return stagedUpdateJob{}, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	if err := syncUpdateDirectory(policy.RejectedDir); err != nil {
		return stagedUpdateJob{}, fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	job.Status = "rejected"
	return job, nil
}

// lastUpdateResult reads the optional worker result file written by a later
// worker revision. Absence is not an error and yields nil.
func lastUpdateResult(policy updateUploadPolicy) map[string]any {
	path := filepath.Join(policy.StateDir, "updates", "last-result.json")
	raw, err := readBoundedRegularFile(path, 16<<10)
	if err != nil {
		return nil
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil
	}
	return decoded
}

func readUpdateJobDocument(path string) (struct {
	Schema      string `json:"schema"`
	Bundle      string `json:"bundle"`
	RequestedAt string `json:"requested_at"`
}, error) {
	var document struct {
		Schema      string `json:"schema"`
		Bundle      string `json:"bundle"`
		RequestedAt string `json:"requested_at"`
	}
	raw, err := readBoundedRegularFile(path, updateJobFileMaxBytes)
	if err != nil {
		return document, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return document, err
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return document, errors.New("job file contains trailing data")
	}
	if document.Schema != updateJobSchema {
		return document, errors.New("unsupported job schema")
	}
	return document, nil
}

func readUpdateJobMeta(path string) (updateJobMeta, error) {
	var meta updateJobMeta
	raw, err := readBoundedRegularFile(path, updateJobFileMaxBytes)
	if err != nil {
		return meta, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&meta); err != nil {
		return meta, err
	}
	if meta.Schema != updateJobMetaSchema {
		return meta, errors.New("unsupported job metadata schema")
	}
	return meta, nil
}

func writeBoundedFileAtomic(directory, destination string, document any, mode os.FileMode) error {
	return writeBoundedFileAtomicWithMode(directory, destination, document, mode, false)
}

func overwriteBoundedFileAtomic(directory, destination string, document any, mode os.FileMode) error {
	return writeBoundedFileAtomicWithMode(directory, destination, document, mode, true)
}

func writeBoundedFileAtomicWithMode(directory, destination string, document any, mode os.FileMode, allowOverwrite bool) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	if len(encoded) == 0 || len(encoded) > updateJobFileMaxBytes {
		return errors.New("document size outside the accepted boundary")
	}
	temp, err := os.CreateTemp(directory, ".job-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	cleanup := func() { _ = os.Remove(tempName) }
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		cleanup()
		return err
	}
	if _, err := temp.Write(encoded); err != nil {
		temp.Close()
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		cleanup()
		return err
	}
	if info, err := os.Lstat(destination); err == nil {
		if !allowOverwrite || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			cleanup()
			return errors.New("destination exists")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		cleanup()
		return err
	}
	if err := os.Rename(tempName, destination); err != nil {
		cleanup()
		return err
	}
	return syncUpdateDirectory(directory)
}

func moveIntoPlace(source, destination string) error {
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("destination exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(source, destination); err == nil {
		return syncUpdateDirectory(filepath.Dir(destination))
	} else if !errors.Is(err, os.ErrInvalid) && !strings.Contains(strings.ToLower(err.Error()), "cross-device") {
		return err
	}
	// Cross-filesystem fallback: copy to an exclusive temp file next to the
	// final path, fsync, then rename. The original temp file is removed only
	// after the copy is durable.
	temp, err := os.CreateTemp(filepath.Dir(destination), ".move-*.tmp")
	if err != nil {
		return err
	}
	tempName := temp.Name()
	// FIND-015: close the placeholder descriptor before the bounded copy reopens
	// the exclusive temp name; the previous code leaked one FD per cross-device move.
	if closeErr := temp.Close(); closeErr != nil {
		_ = os.Remove(tempName)
		return closeErr
	}
	cleanup := func() { _ = os.Remove(tempName) }
	cleanup()
	sourceFile, err := os.Open(source)
	if err != nil {
		return err
	}
	defer sourceFile.Close()
	destinationFile, err := os.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	copied, copyErr := io.Copy(destinationFile, sourceFile)
	if copyErr == nil {
		copyErr = destinationFile.Sync()
	}
	if closeErr := destinationFile.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		_ = os.Remove(tempName)
		return copyErr
	}
	if copied <= 0 {
		_ = os.Remove(tempName)
		return errors.New("empty uploaded archive")
	}
	if err := os.Rename(tempName, destination); err != nil {
		_ = os.Remove(tempName)
		return err
	}
	if err := os.Remove(source); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncUpdateDirectory(filepath.Dir(destination))
}

func hashUpdateArchiveCoalesced(bundlePath string, fp bundleFileFingerprint, now time.Time) (string, error) {
	nowUTC := now.UTC()
	updateBundleHashMu.Lock()
	if recent, ok := updateBundleHashRecent[bundlePath]; ok && recent.fp == fp && nowUTC.Sub(recent.at) >= 0 && nowUTC.Sub(recent.at) < updateBundleHashCooldown {
		updateBundleHashMu.Unlock()
		return recent.hash, nil
	}
	if call, ok := updateBundleHashInflight[bundlePath]; ok {
		updateBundleHashMu.Unlock()
		<-call.done
		return call.hash, call.err
	}
	call := &updateBundleHashCall{done: make(chan struct{})}
	updateBundleHashInflight[bundlePath] = call
	updateBundleHashMu.Unlock()

	hash, err := hashUpdateArchive(bundlePath)

	updateBundleHashMu.Lock()
	delete(updateBundleHashInflight, bundlePath)
	if err == nil {
		if len(updateBundleHashRecent) >= 64 {
			clear(updateBundleHashRecent)
		}
		updateBundleHashRecent[bundlePath] = updateBundleHashEntry{
			fp:   fp,
			hash: hash,
			at:   nowUTC,
		}
	}
	call.hash = hash
	call.err = err
	close(call.done)
	updateBundleHashMu.Unlock()
	return hash, err
}

func hashUpdateArchive(path string) (string, error) {
	updateArchiveHashCalls.Add(1)
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.LimitReader(file, updater.MaxBundleBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func syncFile(path string) error {
	file, err := os.OpenFile(path, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func syncUpdateDirectory(directory string) error {
	file, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer file.Close()
	return file.Sync()
}

func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("path must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > limit {
		return nil, errors.New("file size outside the accepted boundary")
	}
	return os.ReadFile(path)
}

func boundedUpdateText(value string, limit int) string {
	value = strings.TrimSpace(value)
	value = strings.Map(func(character rune) rune {
		if character < 0x20 || character == 0x7f {
			return ' '
		}
		return character
	}, value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

// readOnlySlotVersions reports the production A/B slots; readOnlySlotVersionsAt is
// the installer-layout seam used by tests. Both stay empty on an unreadable or
// unsafe layout so the status API reports source=unavailable instead of guessing;
// the updater's slot symlink/directory hardening remains authoritative.
func readOnlySlotVersions() (current, previous string) {
	return readOnlySlotVersionsAt(updater.DefaultRootDir)
}

func readOnlySlotVersionsAt(root string) (current, previous string) {
	if root == "" || !filepath.IsAbs(root) {
		return "", ""
	}
	instance, err := updater.New(updater.Config{
		RootDir:                root,
		PinnedReleasePublicKey: updater.DefaultConfig().PinnedReleasePublicKey,
	})
	if err != nil {
		return "", ""
	}
	state, err := instance.Current()
	if err != nil {
		return "", ""
	}
	return state.Current, state.Previous
}
