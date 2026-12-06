package updater

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

const (
	// UpdateWindowFileName is the XDR self-guard/FIM update window marker.
	UpdateWindowFileName = "xdr_update_window.json"
	// UpdateWindowSchema pins the marker document format.
	UpdateWindowSchema = "vgt.gedefense.update-window.v1"
	// MaxUpdateWindowFileBytes bounds the marker file.
	MaxUpdateWindowFileBytes = 4096
)

var (
	// ErrUpdateWindow reports a marker read/write failure.
	ErrUpdateWindow = errors.New("updater: update window marker failure")
	// ErrUpdateWindowConflict reports an active window for another release.
	ErrUpdateWindowConflict = errors.New("updater: another release update window is active")
	// ErrForeignUpdateWindow reports a marker that is not managed by this
	// package (it is never deleted or overwritten).
	ErrForeignUpdateWindow = errors.New("updater: foreign update window marker")
)

// UpdateWindowRecord is the structured, non-secret marker content. It exists
// only for the duration of a verified commit so XDR.SELFGUARD/FIM can attribute
// the expected file/unit changes to an authorized update window.
type UpdateWindowRecord struct {
	Schema         string    `json:"schema"`
	Version        string    `json:"version"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	StartedAt      time.Time `json:"started_at"`
}

// UpdateWindow manages the update window marker file in a root-owned runtime
// directory. The marker contains no secrets and is created atomically with mode
// 0600.
type UpdateWindow struct {
	directory string
	now       func() time.Time
}

// NewUpdateWindow validates directory and returns the marker manager. The
// directory must already exist as a real directory (the production tmpfiles
// contract creates /run/vgt-gedefense) and must not be group/world writable.
func NewUpdateWindow(directory string, now func() time.Time) (*UpdateWindow, error) {
	if directory == "" {
		directory = DefaultRunDir
	}
	if !filepath.IsAbs(directory) {
		return nil, fmt.Errorf("%w: marker directory must be absolute", ErrConfig)
	}
	directory = filepath.Clean(directory)
	if directory == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: marker directory must not be the filesystem root", ErrConfig)
	}
	if now == nil {
		now = time.Now
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect marker directory: %v", ErrUpdateWindow, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: marker directory must be a real directory", ErrUpdateWindow)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: marker directory must not be group/world writable", ErrUpdateWindow)
	}
	return &UpdateWindow{directory: directory, now: now}, nil
}

// MarkerPath returns the absolute marker path.
func (window *UpdateWindow) MarkerPath() string {
	return filepath.Join(window.directory, UpdateWindowFileName)
}

// Begin creates the update window marker atomically. Repeating Begin with the
// same version and manifest hash is idempotent. A marker for another release (or
// a foreign file) is never overwritten.
func (window *UpdateWindow) Begin(version Version, manifestSHA256 string) (UpdateWindowRecord, error) {
	if err := validateSHA256Hex(manifestSHA256); err != nil {
		return UpdateWindowRecord{}, fmt.Errorf("%w: manifest hash: %v", ErrUpdateWindow, err)
	}
	markerPath := window.MarkerPath()
	if existing, present, err := window.readRecord(markerPath); err != nil {
		return UpdateWindowRecord{}, err
	} else if present {
		if existing.Version == version.String() && existing.ManifestSHA256 == manifestSHA256 {
			return existing, nil
		}
		return UpdateWindowRecord{}, fmt.Errorf("%w: existing window for version %q", ErrUpdateWindowConflict, existing.Version)
	}
	record := UpdateWindowRecord{
		Schema:         UpdateWindowSchema,
		Version:        version.String(),
		ManifestSHA256: manifestSHA256,
		StartedAt:      window.now().UTC(),
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return UpdateWindowRecord{}, fmt.Errorf("%w: encode marker: %v", ErrUpdateWindow, err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxUpdateWindowFileBytes {
		return UpdateWindowRecord{}, fmt.Errorf("%w: marker exceeds %d bytes", ErrUpdateWindow, MaxUpdateWindowFileBytes)
	}
	if err := writeUpdateWindowFile(window.directory, markerPath, raw); err != nil {
		return UpdateWindowRecord{}, err
	}
	if err := fsyncDir(window.directory); err != nil {
		return UpdateWindowRecord{}, fmt.Errorf("%w: fsync marker directory: %v", ErrUpdateWindow, err)
	}
	return record, nil
}

// End removes the update window marker. It is idempotent and never removes a
// foreign file; a marker that does not match the managed schema is an error.
func (window *UpdateWindow) End() error {
	markerPath := window.MarkerPath()
	info, err := os.Lstat(markerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpdateWindow, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: marker is not a regular file", ErrForeignUpdateWindow)
	}
	if _, present, readErr := window.readRecord(markerPath); readErr != nil {
		return readErr
	} else if !present {
		return nil
	}
	if err := os.Remove(markerPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: remove marker: %v", ErrUpdateWindow, err)
	}
	if err := fsyncDir(window.directory); err != nil {
		return fmt.Errorf("%w: fsync marker directory: %v", ErrUpdateWindow, err)
	}
	return nil
}

// Active reports the current managed marker, if any.
func (window *UpdateWindow) Active() (UpdateWindowRecord, bool, error) {
	return window.readRecord(window.MarkerPath())
}

// readRecord strictly reads and validates the marker document.
func (window *UpdateWindow) readRecord(markerPath string) (UpdateWindowRecord, bool, error) {
	info, err := os.Lstat(markerPath)
	if errors.Is(err, fs.ErrNotExist) {
		return UpdateWindowRecord{}, false, nil
	}
	if err != nil {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: %v", ErrUpdateWindow, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker is not a regular file", ErrForeignUpdateWindow)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker must not be group/world accessible", ErrForeignUpdateWindow)
	}
	if info.Size() <= 0 || info.Size() > MaxUpdateWindowFileBytes {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker size %d outside bounds", ErrUpdateWindow, info.Size())
	}
	raw, err := os.ReadFile(markerPath)
	if err != nil {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: %v", ErrUpdateWindow, err)
	}
	var record UpdateWindowRecord
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: decode marker: %v", ErrForeignUpdateWindow, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker contains trailing data", ErrForeignUpdateWindow)
	}
	if record.Schema != UpdateWindowSchema {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: unsupported marker schema", ErrForeignUpdateWindow)
	}
	if _, err := ParseVersion(record.Version); err != nil {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker version: %v", ErrForeignUpdateWindow, err)
	}
	if err := validateSHA256Hex(record.ManifestSHA256); err != nil {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker manifest hash: %v", ErrForeignUpdateWindow, err)
	}
	if record.StartedAt.IsZero() {
		return UpdateWindowRecord{}, false, fmt.Errorf("%w: marker timestamp is missing", ErrForeignUpdateWindow)
	}
	return record, true, nil
}

// writeUpdateWindowFile writes raw to a temporary O_EXCL file in directory and
// renames it over the marker path. Existing symlinks are rejected by the
// caller's readRecord path; rename itself replaces a regular file atomically.
func writeUpdateWindowFile(directory, markerPath string, raw []byte) error {
	if info, err := os.Lstat(markerPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing to overwrite a non-regular marker", ErrForeignUpdateWindow)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrUpdateWindow, err)
	}
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	temporary := filepath.Join(directory, "."+UpdateWindowFileName+".tmp-"+suffix)
	handle, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("%w: create temporary marker: %v", ErrUpdateWindow, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()
	if _, err := handle.Write(raw); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: write temporary marker: %v", ErrUpdateWindow, err)
	}
	if err := handle.Chmod(0o600); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: chmod temporary marker: %v", ErrUpdateWindow, err)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		return fmt.Errorf("%w: fsync temporary marker: %v", ErrUpdateWindow, err)
	}
	if err := handle.Close(); err != nil {
		return fmt.Errorf("%w: close temporary marker: %v", ErrUpdateWindow, err)
	}
	if err := os.Rename(temporary, markerPath); err != nil {
		return fmt.Errorf("%w: rename marker: %v", ErrUpdateWindow, err)
	}
	cleanup = false
	return nil
}
