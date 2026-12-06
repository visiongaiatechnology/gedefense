package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Stage safely extracts a bundle source into a staging directory below the
// managed releases directory: "<releases>/<version>.staging-<random>". Only
// allowlisted files/directories are accepted, no symlinks/hardlinks/devices are
// followed and every size, count and compression-ratio limit is enforced.
//
// Stage performs structural extraction only. The release manifest signature,
// checksums and version monotonicity are verified by Verify on the staged
// directory; a bundle that fails verification is never activated. On any error
// the staging directory is removed completely.
func (updater *Updater) Stage(source BundleSource) (*StagedRelease, error) {
	switch source.Kind {
	case SourceDirectory, SourceTarGz:
	case "":
		detected, err := DetectSource(source.Path)
		if err != nil {
			return nil, err
		}
		source = detected
	default:
		return nil, fmt.Errorf("%w: unknown source kind %q", ErrBundleSource, source.Kind)
	}

	temporary, err := os.MkdirTemp(updater.releasesDir, "staging-")
	if err != nil {
		return nil, fmt.Errorf("%w: create staging directory: %v", ErrStaging, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.RemoveAll(temporary)
		}
	}()

	var extractErr error
	switch source.Kind {
	case SourceDirectory:
		extractErr = extractDirectoryBundle(source.Path, temporary)
	case SourceTarGz:
		extractErr = extractTarGzBundle(source.Path, temporary)
	}
	if extractErr != nil {
		return nil, extractErr
	}

	versionRaw, err := readBoundedRegularFile(filepath.Join(temporary, VersionFileName), MaxVersionFileBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrMissingBundleFile, VersionFileName, err)
	}
	versionText, err := parseVersionFile(versionRaw)
	if err != nil {
		return nil, err
	}
	version, err := ParseVersion(versionText)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrBundleSource, VersionFileName, err)
	}

	suffix, err := randomSuffix()
	if err != nil {
		return nil, err
	}
	staging := filepath.Join(updater.releasesDir, version.String()+".staging-"+suffix)
	if err := os.Rename(temporary, staging); err != nil {
		return nil, fmt.Errorf("%w: rename staging directory: %v", ErrStaging, err)
	}
	temporary = staging
	if err := os.Chmod(staging, 0o755); err != nil {
		return nil, fmt.Errorf("%w: set staging directory mode: %v", ErrStaging, err)
	}
	if err := fsyncDir(updater.releasesDir); err != nil {
		return nil, fmt.Errorf("%w: fsync releases directory: %v", ErrStaging, err)
	}
	files, err := inspectStagedDirectory(staging)
	if err != nil {
		return nil, err
	}
	cleanup = false
	return &StagedRelease{
		Version:       version,
		VersionString: version.String(),
		Path:          staging,
		Files:         files,
		updater:       updater,
	}, nil
}

// Discard removes the staging directory of a staged release that was not
// committed. It is idempotent.
func (updater *Updater) Discard(staged *StagedRelease) error {
	if staged == nil {
		return nil
	}
	if staged.updater != updater {
		return fmt.Errorf("%w: staged release belongs to a different updater", ErrStaging)
	}
	if !isPathWithin(updater.releasesDir, staged.Path) {
		return fmt.Errorf("%w: staging path outside the releases directory", ErrUnsafeSlotPath)
	}
	if err := os.RemoveAll(staged.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: remove staging directory: %v", ErrStaging, err)
	}
	return nil
}

// extractDirectoryBundle copies an unpacked directory bundle into destination.
func extractDirectoryBundle(sourceDir, destination string) error {
	info, err := os.Lstat(sourceDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: directory bundle must be a real directory", ErrBundleSource)
	}

	seen := make(map[string]bool)
	fileCount := 0
	var totalBytes int64
	walkErr := filepath.WalkDir(sourceDir, func(currentPath string, entry fs.DirEntry, walkError error) error {
		if walkError != nil {
			return fmt.Errorf("%w: %v", ErrBundleSource, walkError)
		}
		if currentPath == sourceDir {
			return nil
		}
		relative, err := filepath.Rel(sourceDir, currentPath)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnsafeBundle, err)
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			canonical, canonicalErr := normalizeBundlePath(relative)
			if canonicalErr != nil || !IsAllowedBundleDirectory(canonical) {
				return fmt.Errorf("%w: unexpected bundle directory %q", ErrUnexpectedBundleFile, relative)
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink entry %q", ErrBundleEntryRejected, relative)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%w: non-regular entry %q", ErrBundleEntryRejected, relative)
		}
		canonical, err := normalizeBundlePath(relative)
		if err != nil {
			return err
		}
		if !IsAllowedBundleFile(canonical) {
			return fmt.Errorf("%w: %q", ErrUnexpectedBundleFile, canonical)
		}
		if seen[canonical] {
			return fmt.Errorf("%w: duplicate entry %q", ErrUnsafeBundle, canonical)
		}
		entryInfo, err := entry.Info()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrBundleSource, err)
		}
		if err := checkFileBounds(canonical, entryInfo.Size()); err != nil {
			return err
		}
		fileCount++
		if fileCount > MaxBundleFiles {
			return fmt.Errorf("%w: more than %d files", ErrBundleLimit, MaxBundleFiles)
		}
		totalBytes += entryInfo.Size()
		if totalBytes > MaxBundleBytes {
			return fmt.Errorf("%w: bundle exceeds %d bytes", ErrBundleLimit, MaxBundleBytes)
		}
		if err := copyBundleFile(currentPath, destination, canonical, entryInfo.Size()); err != nil {
			return err
		}
		seen[canonical] = true
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	if err := fsyncDir(destination); err != nil {
		return fmt.Errorf("%w: fsync staging directory: %v", ErrStaging, err)
	}
	return nil
}

// copyBundleFile copies one regular directory-bundle file into the staging area
// with the reviewed mode.
func copyBundleFile(sourcePath, destinationRoot, canonical string, expectedSize int64) error {
	sourceInfo, err := os.Lstat(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	if !sourceInfo.Mode().IsRegular() || sourceInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is not a regular file", ErrBundleEntryRejected, canonical)
	}
	if sourceInfo.Size() != expectedSize {
		return fmt.Errorf("%w: %q changed size during staging", ErrBundleSource, canonical)
	}
	destination, err := prepareBundleFile(destinationRoot, canonical)
	if err != nil {
		return err
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	defer source.Close()
	written, err := writeBundleFile(destination, canonical, source, expectedSize)
	if err != nil {
		_ = os.Remove(destination)
		return err
	}
	if written != expectedSize {
		_ = os.Remove(destination)
		return fmt.Errorf("%w: short copy for %q", ErrBundleSource, canonical)
	}
	return nil
}

// prepareBundleFile creates the parent directories and returns the final
// destination path. The staging tree is created by the updater itself; the
// explicit Lstat checks additionally reject a pre-existing link at any
// component.
func prepareBundleFile(destinationRoot, canonical string) (string, error) {
	parent := path.Dir(canonical)
	if parent != "." {
		if !IsAllowedBundleDirectory(parent) {
			return "", fmt.Errorf("%w: unexpected directory %q", ErrUnexpectedBundleFile, parent)
		}
		current := destinationRoot
		for _, component := range strings.Split(parent, "/") {
			current = filepath.Join(current, component)
			if err := os.Mkdir(current, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
				return "", fmt.Errorf("%w: create %s: %v", ErrStaging, current, err)
			}
			// Explicitly enforce 0755 regardless of the worker service's UMask=0077 so
			// unprivileged control/access accounts can traverse bin/, lib/ and libexec/.
			if err := os.Chmod(current, 0o755); err != nil {
				return "", fmt.Errorf("%w: chmod %s: %v", ErrStaging, current, err)
			}
			info, err := os.Lstat(current)
			if err != nil {
				return "", fmt.Errorf("%w: %v", ErrStaging, err)
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", fmt.Errorf("%w: %s is not a real directory", ErrUnsafeBundle, current)
			}
		}
	}
	return safeJoin(destinationRoot, canonical)
}

// writeBundleFile writes content to destination with the reviewed explicit mode
// and fsyncs it. The destination is created exclusively (no overwrite, no
// symlink follow) with 0600 and chmodded afterwards.
func writeBundleFile(destination, canonical string, source io.Reader, expectedSize int64) (int64, error) {
	if _, err := os.Lstat(destination); err == nil {
		return 0, fmt.Errorf("%w: destination already exists: %s", ErrUnsafeBundle, destination)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, fmt.Errorf("%w: %v", ErrStaging, err)
	}
	handle, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", ErrStaging, err)
	}
	written, copyErr := io.Copy(handle, io.LimitReader(source, expectedSize+1))
	if copyErr != nil {
		_ = handle.Close()
		_ = os.Remove(destination)
		return written, fmt.Errorf("%w: write %s: %v", ErrStaging, destination, copyErr)
	}
	if written > expectedSize {
		_ = handle.Close()
		_ = os.Remove(destination)
		return written, fmt.Errorf("%w: entry exceeds declared size", ErrBundleLimit)
	}
	if err := handle.Chmod(ExpectedFileMode(canonical)); err != nil {
		_ = handle.Close()
		_ = os.Remove(destination)
		return written, fmt.Errorf("%w: chmod %s: %v", ErrStaging, destination, err)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		_ = os.Remove(destination)
		return written, fmt.Errorf("%w: fsync %s: %v", ErrStaging, destination, err)
	}
	if err := handle.Close(); err != nil {
		return written, fmt.Errorf("%w: close %s: %v", ErrStaging, destination, err)
	}
	return written, nil
}

// inspectStagedDirectory builds the file inventory of a staged release and
// re-validates modes, sizes and the allowlist. It also rejects both hybrid
// envelope variants being present at the same time.
func inspectStagedDirectory(stagingDirectory string) ([]FileRecord, error) {
	info, err := os.Lstat(stagingDirectory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: staging path is not a real directory", ErrStaging)
	}
	files := make([]FileRecord, 0, MaxBundleFiles)
	var totalBytes int64
	hybridBin, hybridJSON := false, false
	walkErr := filepath.WalkDir(stagingDirectory, func(currentPath string, entry fs.DirEntry, walkError error) error {
		if walkError != nil {
			return fmt.Errorf("%w: %v", ErrStaging, walkError)
		}
		if currentPath == stagingDirectory {
			return nil
		}
		relative, err := filepath.Rel(stagingDirectory, currentPath)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStaging, err)
		}
		relative = filepath.ToSlash(relative)
		if entry.IsDir() {
			canonical, canonicalErr := normalizeBundlePath(relative)
			if canonicalErr != nil || !IsAllowedBundleDirectory(canonical) {
				return fmt.Errorf("%w: unexpected staged directory %q", ErrUnexpectedBundleFile, relative)
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: staged symlink %q", ErrBundleEntryRejected, relative)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%w: staged non-regular entry %q", ErrBundleEntryRejected, relative)
		}
		canonical, err := normalizeBundlePath(relative)
		if err != nil {
			return err
		}
		if !IsAllowedBundleFile(canonical) {
			return fmt.Errorf("%w: %q", ErrUnexpectedBundleFile, canonical)
		}
		fileInfo, err := entry.Info()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrStaging, err)
		}
		if err := checkFileBounds(canonical, fileInfo.Size()); err != nil {
			return err
		}
		if mode := fileInfo.Mode().Perm(); mode != ExpectedFileMode(canonical) {
			return fmt.Errorf("%w: %q has mode %04o, expected %04o", ErrUnsafeBundle, canonical, mode, ExpectedFileMode(canonical))
		}
		digest, _, err := sha256RegularFile(currentPath)
		if err != nil {
			return err
		}
		totalBytes += fileInfo.Size()
		if totalBytes > MaxBundleBytes {
			return fmt.Errorf("%w: staged bundle exceeds %d bytes", ErrBundleLimit, MaxBundleBytes)
		}
		switch canonical {
		case HybridEnvelopeFileName:
			hybridBin = true
		case HybridEnvelopeJSONFileName:
			hybridJSON = true
		}
		files = append(files, FileRecord{Path: canonical, SHA256: digest, Size: fileInfo.Size(), Mode: ExpectedFileMode(canonical)})
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if hybridBin && hybridJSON {
		return nil, fmt.Errorf("%w: both hybrid envelope variants are present", ErrUnexpectedBundleFile)
	}
	if len(files) > MaxBundleFiles {
		return nil, fmt.Errorf("%w: more than %d files", ErrBundleLimit, MaxBundleFiles)
	}
	sort.Slice(files, func(left, right int) bool { return files[left].Path < files[right].Path })
	return files, nil
}

// sha256RegularFile hashes a regular non-symlink file with streaming I/O.
func sha256RegularFile(path string) (string, int64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", 0, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", 0, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeBundle, path)
	}
	handle, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer handle.Close()
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(handle, MaxBundleBytes+1))
	if err != nil {
		return "", 0, err
	}
	if written != info.Size() {
		return "", 0, fmt.Errorf("%w: %q changed size while hashing", ErrStaging, path)
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}

// readBoundedRegularFile reads a regular non-symlink file up to limit bytes.
func readBoundedRegularFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrUnsafeBundle, path)
	}
	if info.Size() <= 0 || info.Size() > limit {
		return nil, fmt.Errorf("%w: %q has invalid size %d", ErrBundleLimit, path, info.Size())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: %q exceeds %d bytes", ErrBundleLimit, path, limit)
	}
	return raw, nil
}

// parseVersionFile accepts "X.Y.Z[-suffix]" with an optional single trailing
// newline and rejects any other padding or control byte.
func parseVersionFile(raw []byte) (string, error) {
	value := strings.TrimSuffix(string(raw), "\n")
	value = strings.TrimSuffix(value, "\r")
	if value == "" || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n\t ") {
		return "", fmt.Errorf("%w: %s contains padding or control bytes", ErrBundleSource, VersionFileName)
	}
	return value, nil
}

// fsyncDir flushes directory metadata changes to disk.
func fsyncDir(directory string) error {
	handle, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// isPathWithin reports whether candidate is inside root (after cleaning) and
// does not escape it through "..".
func isPathWithin(root, candidate string) bool {
	cleanedRoot := filepath.Clean(root)
	cleanedCandidate := filepath.Clean(candidate)
	relative, err := filepath.Rel(cleanedRoot, cleanedCandidate)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
