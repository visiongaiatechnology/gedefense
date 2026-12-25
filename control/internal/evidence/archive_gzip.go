// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package evidence

// V6.4.1 AP E2: deterministic gzip sealing of rotation archives.
//
// The live chain stays uncompressed (append + crash recovery). Only the sealed copy is
// gzip-compressed, and the manifest carries both the compressed and the plaintext SHA-256 so
// an archived segment can still be verified end to end. Old uncompressed archives remain
// readable by the same helpers (compression is a manifest property, not a filename contract).

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// RecoveryFile is the manifest metadata of one archived evidence file. Its JSON
// shape is the historical incidentRecoveryFile contract: old uncompressed
// archives carry only Name/Present/Size/Mode/SHA256 and remain readable
// (Compression empty = plaintext).
type RecoveryFile struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Size    int64  `json:"size"`
	Mode    uint32 `json:"mode"`
	SHA256  string `json:"sha256,omitempty"`
	// V6.4.1 AP E2: gzip sealing metadata.
	Compression      string `json:"compression,omitempty"`
	PlainName        string `json:"plain_name,omitempty"`
	PlainSize        int64  `json:"plain_size,omitempty"`
	PlainSHA256      string `json:"plain_sha256,omitempty"`
	CompressedSize   int64  `json:"compressed_size,omitempty"`
	CompressedSHA256 string `json:"compressed_sha256,omitempty"`
}

// archiveCompressedRecoveryFile copies source into a deterministic gzip archive and returns
// the manifest metadata for both representations.
func archiveCompressedRecoveryFile(ctx context.Context, source, destination string, maxBytes int64) (RecoveryFile, error) {
	meta := RecoveryFile{Name: filepath.Base(destination), Compression: "gzip", PlainName: filepath.Base(source)}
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
		return meta, errors.New("source evidence exceeds archive bound")
	}
	in, err := os.Open(source)
	if err != nil {
		return meta, err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return meta, err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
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
	compressedHash := sha256.New()
	gz, err := gzip.NewWriterLevel(io.MultiWriter(out, compressedHash), gzip.BestSpeed)
	if err != nil {
		return meta, err
	}
	gz.Header.ModTime = time.Unix(0, 0)
	gz.Header.OS = 255
	plainHash := sha256.New()
	buffer := make([]byte, 64<<10)
	var copied int64
	for {
		if err := ctx.Err(); err != nil {
			return meta, err
		}
		n, readErr := in.Read(buffer)
		if n > 0 {
			if maxBytes > 0 && copied+int64(n) > maxBytes {
				return meta, errors.New("source evidence exceeded archive bound while reading")
			}
			_, _ = plainHash.Write(buffer[:n])
			if _, err := gz.Write(buffer[:n]); err != nil {
				return meta, err
			}
			copied += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return meta, readErr
		}
	}
	if copied != opened.Size() {
		return meta, errors.New("source evidence size changed while archiving")
	}
	if err := gz.Close(); err != nil {
		return meta, err
	}
	if err := out.Sync(); err != nil {
		return meta, err
	}
	if err := out.Close(); err != nil {
		return meta, err
	}
	closed = true
	stat, err := os.Stat(destination)
	if err != nil {
		return meta, err
	}
	meta.Present = true
	// Size stays the plaintext source size so the existing recovery source-stability
	// check keeps comparing like with like; the compressed size is additive metadata.
	meta.Size = copied
	meta.CompressedSize = stat.Size()
	meta.Mode = uint32(info.Mode().Perm())
	// SHA256 stays the plaintext digest (the existing source-stability and
	// manifest contracts compare it); the compressed digest is additive.
	meta.SHA256 = hex.EncodeToString(plainHash.Sum(nil))
	meta.PlainSize = copied
	meta.PlainSHA256 = meta.SHA256
	meta.CompressedSHA256 = hex.EncodeToString(compressedHash.Sum(nil))
	return meta, nil
}

// verifyArchivedRecoveryFile authenticates one archived artifact from its manifest entry,
// reading gzip archives transparently. It returns the plaintext size and digest that were
// verified.
func verifyArchivedRecoveryFile(archiveDir string, meta RecoveryFile) (int64, string, error) {
	if !meta.Present || meta.Name == "" || filepath.Base(meta.Name) != meta.Name {
		return 0, "", errors.New("archive manifest entry is not a bounded present artifact")
	}
	path := filepath.Join(archiveDir, meta.Name)
	compressedHash := sha256.New()
	plainHash := sha256.New()
	// FIND-014: a manifest name is not a path authority; refuse a symlink in the
	// final component and validate the opened file identity.
	file, err := os.OpenFile(path, os.O_RDONLY|secguard.NoFollowFlag, 0)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, "", err
	}
	expectedSize := meta.Size
	if meta.CompressedSize > 0 {
		expectedSize = meta.CompressedSize
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() != expectedSize {
		return 0, "", errors.New("archived artifact policy or size mismatch")
	}
	var reader io.Reader = io.TeeReader(file, compressedHash)
	if meta.Compression == "gzip" || strings.HasSuffix(meta.Name, ".gz") {
		gz, err := gzip.NewReader(reader)
		if err != nil {
			return 0, "", err
		}
		defer gz.Close()
		reader = gz
	}
	// FIND-014: a gzip archive must not expand without a bounded plaintext size.
	// When the manifest names the expected plaintext size we use it, otherwise a
	// conservative hard ceiling applies; overrun fails closed instead of hashing
	// an unbounded bomb.
	maxPlain := meta.PlainSize
	if maxPlain <= 0 {
		maxPlain = 1 << 30
	}
	plainSize, err := io.Copy(plainHash, io.LimitReader(reader, maxPlain+1))
	if err != nil {
		return 0, "", err
	}
	if plainSize > maxPlain {
		return 0, "", errors.New("archived plaintext exceeds the bounded size")
	}
	compressedDigest := hex.EncodeToString(compressedHash.Sum(nil))
	if meta.CompressedSHA256 != "" && compressedDigest != meta.CompressedSHA256 {
		return 0, "", errors.New("archived compressed digest mismatch")
	}
	if meta.Size > 0 && info.Size() != meta.CompressedSize && meta.CompressedSize > 0 && compressedDigest == "" {
		return 0, "", errors.New("archived compressed size mismatch")
	}
	plainDigest := hex.EncodeToString(plainHash.Sum(nil))
	if meta.PlainSHA256 != "" && plainDigest != meta.PlainSHA256 {
		return 0, "", errors.New("archived plaintext digest mismatch")
	}
	if meta.PlainSize > 0 && plainSize != meta.PlainSize {
		return 0, "", errors.New("archived plaintext size mismatch")
	}
	return plainSize, plainDigest, nil
}
