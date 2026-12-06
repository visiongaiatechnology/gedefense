package updater

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// extractTarGzBundle streams a tar.gz bundle into destination with bounded
// memory and disk usage. Only allowlisted regular files and allowlisted parent
// directory headers are accepted; symlinks, hardlinks, devices and FIFOs are
// rejected before any file is created.
func extractTarGzBundle(sourcePath, destination string) error {
	info, err := os.Lstat(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: tar.gz bundle must be a regular non-symlink file", ErrBundleSource)
	}
	if info.Size() > MaxBundleBytes {
		return fmt.Errorf("%w: compressed bundle exceeds %d bytes", ErrBundleLimit, MaxBundleBytes)
	}
	archive, err := os.Open(sourcePath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBundleSource, err)
	}
	defer archive.Close()

	counting := &countingReader{reader: archive}
	gzipReader, err := gzip.NewReader(counting)
	if err != nil {
		return fmt.Errorf("%w: gzip header: %v", ErrBundleSource, err)
	}
	defer gzipReader.Close()

	seen := make(map[string]bool)
	fileCount := 0
	var totalBytes int64
	tarReader := tar.NewReader(gzipReader)
	for {
		header, nextErr := tarReader.Next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			return fmt.Errorf("%w: tar header: %v", ErrBundleSource, nextErr)
		}
		if strings.HasSuffix(header.Name, "/") && header.Typeflag != tar.TypeDir {
			return fmt.Errorf("%w: trailing slash on non-directory %q", ErrUnsafeBundle, header.Name)
		}
		canonical, err := normalizeBundlePath(header.Name)
		if err != nil {
			return err
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if !IsAllowedBundleDirectory(canonical) {
				return fmt.Errorf("%w: unexpected bundle directory %q", ErrUnexpectedBundleFile, canonical)
			}
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			return fmt.Errorf("%w: tar entry type %q (%q)", ErrBundleEntryRejected, header.Typeflag, header.Name)
		}
		if !IsAllowedBundleFile(canonical) {
			return fmt.Errorf("%w: %q", ErrUnexpectedBundleFile, canonical)
		}
		if seen[canonical] {
			return fmt.Errorf("%w: duplicate entry %q", ErrUnsafeBundle, canonical)
		}
		if header.Size < 0 {
			return fmt.Errorf("%w: negative size for %q", ErrUnsafeBundle, canonical)
		}
		if err := checkFileBounds(canonical, header.Size); err != nil {
			return err
		}
		fileCount++
		if fileCount > MaxBundleFiles {
			return fmt.Errorf("%w: more than %d files", ErrBundleLimit, MaxBundleFiles)
		}
		totalBytes += header.Size
		if totalBytes > MaxBundleBytes {
			return fmt.Errorf("%w: bundle exceeds %d bytes", ErrBundleLimit, MaxBundleBytes)
		}
		if err := extractTarFile(tarReader, destination, canonical, header.Size); err != nil {
			return err
		}
		seen[canonical] = true
	}

	// Drain the rest of the decompressed stream (tar padding and any trailing
	// payload) under the remaining bundle budget so a gzip bomb cannot expand
	// without bound.
	remaining := MaxBundleBytes - totalBytes
	drained, drainErr := io.Copy(io.Discard, io.LimitReader(gzipReader, remaining+1))
	if drainErr != nil && !errors.Is(drainErr, io.EOF) {
		return fmt.Errorf("%w: drain archive: %v", ErrBundleSource, drainErr)
	}
	if drained > remaining {
		return fmt.Errorf("%w: archive expands beyond %d bytes", ErrBundleLimit, MaxBundleBytes)
	}
	compressedBytes := counting.count
	if compressedBytes <= 0 {
		return fmt.Errorf("%w: empty compressed bundle", ErrBundleSource)
	}
	// Compression-ratio guard with an absolute slack for tar headers/padding.
	// The hard byte budget above remains the primary bomb defence.
	if totalBytes > MaxCompressionRatio*compressedBytes+(64<<20) {
		return fmt.Errorf("%w: compression ratio exceeds %d", ErrBundleLimit, MaxCompressionRatio)
	}
	if err := fsyncDir(destination); err != nil {
		return fmt.Errorf("%w: fsync staging directory: %v", ErrStaging, err)
	}
	return nil
}

// extractTarFile extracts one tar regular-file entry into the staging area.
func extractTarFile(reader io.Reader, destinationRoot, canonical string, size int64) error {
	destination, err := prepareBundleFile(destinationRoot, canonical)
	if err != nil {
		return err
	}
	written, err := writeBundleFile(destination, canonical, io.LimitReader(reader, size), size)
	if err != nil {
		_ = os.Remove(destination)
		return err
	}
	if written != size {
		_ = os.Remove(destination)
		return fmt.Errorf("%w: truncated entry %q", ErrBundleSource, canonical)
	}
	return nil
}

// checkFileBounds validates the per-class file size limit.
func checkFileBounds(canonical string, size int64) error {
	limit := MaxFileBytes(canonical)
	if size < 0 || size > limit {
		return fmt.Errorf("%w: %q is %d bytes, limit %d", ErrBundleLimit, canonical, size, limit)
	}
	return nil
}

// countingReader counts the bytes read from the wrapped reader (compressed
// bytes for the gzip ratio guard).
type countingReader struct {
	reader io.Reader
	count  int64
}

func (reader *countingReader) Read(buffer []byte) (int, error) {
	read, err := reader.reader.Read(buffer)
	reader.count += int64(read)
	return read, err
}
