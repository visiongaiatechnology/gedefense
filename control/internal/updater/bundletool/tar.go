package main

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

// writeDeterministicTarGz packs a bundle directory as a reproducible tar.gz:
// sorted entries, pinned epoch mtime, uid/gid 0, explicit reviewed modes and a
// fixed gzip header (no filename, no current timestamp).
func writeDeterministicTarGz(root, output string, epoch time.Time) error {
	type bundleEntry struct {
		relative string
		isdir    bool
		mode     os.FileMode
		size     int64
	}
	entries := make([]bundleEntry, 0, 16)
	walkErr := filepath.WalkDir(root, func(currentPath string, entry os.DirEntry, walkError error) error {
		if walkError != nil {
			return walkError
		}
		if currentPath == root {
			return nil
		}
		relative, err := filepath.Rel(root, currentPath)
		if err != nil {
			return err
		}
		relative = filepath.ToSlash(relative)
		switch {
		case entry.IsDir():
			if !updater.IsAllowedBundleDirectory(relative) {
				return fmt.Errorf("unexpected bundle directory %q", relative)
			}
			entries = append(entries, bundleEntry{relative: relative, isdir: true, mode: 0o755})
			return nil
		case entry.Type()&os.ModeSymlink != 0:
			return fmt.Errorf("bundle entry %q is a symlink", relative)
		case !entry.Type().IsRegular():
			return fmt.Errorf("bundle entry %q is not a regular file", relative)
		}
		if !updater.IsAllowedBundleFile(relative) {
			return fmt.Errorf("unexpected bundle file %q", relative)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		entries = append(entries, bundleEntry{
			relative: relative,
			mode:     updater.ExpectedFileMode(relative),
			size:     info.Size(),
		})
		return nil
	})
	if walkErr != nil {
		return walkErr
	}
	sort.Slice(entries, func(left, right int) bool { return entries[left].relative < entries[right].relative })

	outputHandle, err := os.OpenFile(output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = outputHandle.Close()
			_ = os.Remove(output)
		}
	}()
	gzipWriter, err := gzip.NewWriterLevel(outputHandle, gzip.BestCompression)
	if err != nil {
		return err
	}
	gzipWriter.Header.ModTime = epoch.UTC()
	gzipWriter.Header.OS = 255 // unknown OS: deterministic across toolchains
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		header := &tar.Header{
			Name:     entry.relative,
			Mode:     int64(entry.mode.Perm()),
			Uid:      0,
			Gid:      0,
			Uname:    "",
			Gname:    "",
			ModTime:  epoch.UTC(),
			Format:   tar.FormatGNU,
			Typeflag: tar.TypeReg,
			Size:     entry.size,
		}
		if entry.isdir {
			header.Name = entry.relative + "/"
			header.Typeflag = tar.TypeDir
			header.Size = 0
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		if entry.isdir {
			continue
		}
		source, err := os.Open(filepath.Join(root, filepath.FromSlash(entry.relative)))
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(tarWriter, source, entry.size)
		_ = source.Close()
		if copyErr != nil || written != entry.size {
			return fmt.Errorf("copy %q into archive failed", entry.relative)
		}
	}
	if err := tarWriter.Close(); err != nil {
		return err
	}
	if err := gzipWriter.Close(); err != nil {
		return err
	}
	if err := outputHandle.Chmod(0o644); err != nil {
		return err
	}
	if err := outputHandle.Sync(); err != nil {
		return err
	}
	if err := outputHandle.Close(); err != nil {
		return err
	}
	cleanup = false
	return nil
}
