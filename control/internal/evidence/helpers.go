// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package evidence

// Shared filesystem, identifier and memory helpers of the evidence package.
//
// The recovery-directory and archive-copy helpers mirror the incident-recovery
// primitives that still live in the Wave-0 composition root (xdr_recovery.go).
// They are kept local here so Layer 2a stays free of root imports; when the
// incident-recovery core moves in a later wave both call sites must collapse to
// one implementation. The on-disk metadata contract (RecoveryFile) is identical.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// defaultFabricSettings mirrors the compiled-in Evidence block of
// defaultIntegrityFabricSettings(Config{}). The administration layer projects
// its full namespace onto this neutral DTO.
func defaultFabricSettings() FabricSettings {
	return FabricSettings{
		MaxBytes:              64 << 20,
		VerifyIntervalSeconds: 900,
		APIRecentDefault:      100,
		APIRecentMax:          500,
		ArchiveMaxAgeDays:     defaultArchiveMaxAgeDays,
		ArchiveMaxBytes:       defaultArchiveMaxBytes,
		ArchiveMaxCount:       defaultArchiveMaxCount,
	}
}

// randomID mints a non-secret 64-bit identifier for a record that did not carry
// one. Evidence identifiers are not capabilities; authorization never depends
// on them.
func randomID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("system random source unavailable, refusing to mint evidence identifiers: %v", err)
	}
	return hex.EncodeToString(b)
}

// releaseHeapToOS returns the garbage of a completed large-transient operation
// (a full verification or a rotation archive copy) to the operating system.
// It is only called after a bounded and rare operation, never on a timer.
func releaseHeapToOS() {
	debug.FreeOSMemory()
}

// rejectSymlinkedDirectory refuses a directory whose resolved path differs from
// its cleaned path, so an archive or rotation root cannot be redirected through
// a planted symlink.
func rejectSymlinkedDirectory(path string) error {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return err
	}
	if filepath.Clean(resolved) != filepath.Clean(path) {
		return errors.New("recovery directory ancestry contains a symbolic link")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("recovery storage root must be a real directory")
	}
	return nil
}

// ensurePrivateRecoveryDirectory creates a 0700 directory and refuses symlinks
// and group/world-accessible targets.
func ensurePrivateRecoveryDirectory(path string) error {
	if err := secguard.RejectSymlink(path); err != nil {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("recovery path must be a real directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("recovery directory must not be group/world accessible")
	}
	return nil
}

// newRecoveryArchiveID returns a sortable timestamp-plus-entropy identifier.
func newRecoveryArchiveID() (string, error) {
	var entropy [8]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	return time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(entropy[:]), nil
}

// syncDirectory fsyncs a directory so a rename inside it is crash-durable.
func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	if err := dir.Sync(); err != nil {
		_ = dir.Close()
		return err
	}
	return dir.Close()
}

// archiveRecoveryFile copies one evidence artifact (checkpoint or watermark)
// without compression and returns its manifest metadata. The copy is bounded,
// identity-checked and refuses a non-regular or symlink source.
func archiveRecoveryFile(ctx context.Context, source, destination string, maxBytes int64) (RecoveryFile, error) {
	meta := RecoveryFile{Name: filepath.Base(destination)}
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		return meta, nil
	}
	if err != nil {
		return meta, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return meta, errors.New("source evidence must be a regular non-symlink file")
	}
	if info.Size() < 0 || (maxBytes > 0 && info.Size() > maxBytes) {
		return meta, errors.New("source evidence exceeds recovery archive bound")
	}
	in, err := os.Open(source)
	if err != nil {
		return meta, err
	}
	defer in.Close()
	openedInfo, err := in.Stat()
	if err != nil {
		return meta, err
	}
	if !os.SameFile(info, openedInfo) || !openedInfo.Mode().IsRegular() {
		return meta, errors.New("source evidence identity changed while opening")
	}

	out, err := os.OpenFile(destination, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return meta, err
	}
	closed := false
	defer func() {
		if !closed {
			_ = out.Close()
		}
	}()
	hash := sha256.New()
	buf := make([]byte, 64<<10)
	var copied int64
	for {
		if err := ctx.Err(); err != nil {
			return meta, err
		}
		n, readErr := in.Read(buf)
		if n > 0 {
			if maxBytes > 0 && copied+int64(n) > maxBytes {
				return meta, errors.New("source evidence exceeded recovery archive bound while reading")
			}
			if _, err := out.Write(buf[:n]); err != nil {
				return meta, err
			}
			_, _ = hash.Write(buf[:n])
			copied += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return meta, readErr
		}
	}
	if copied != openedInfo.Size() {
		return meta, errors.New("source evidence size changed while archiving")
	}
	if err := out.Sync(); err != nil {
		return meta, err
	}
	if err := out.Close(); err != nil {
		return meta, err
	}
	closed = true
	if err := os.Chmod(destination, 0o600); err != nil {
		return meta, err
	}
	meta.Present = true
	meta.Size = copied
	meta.Mode = uint32(info.Mode().Perm())
	meta.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return meta, nil
}
