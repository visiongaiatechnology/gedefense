// STATUS: DIAMANT VGT SUPREME
package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func verifyRecoverySourceStable(ctx context.Context, source string, archived incidentRecoveryFile, maxBytes int64) error {
	info, err := os.Lstat(source)
	if errors.Is(err, os.ErrNotExist) {
		if archived.Present {
			return errors.New("source disappeared after archival")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if !archived.Present {
		return errors.New("source appeared after archival")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("source is no longer a regular non-symlink file")
	}
	if info.Size() != archived.Size || (maxBytes > 0 && info.Size() > maxBytes) {
		return errors.New("source size changed after archival")
	}
	f, err := os.Open(source)
	if err != nil {
		return err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return errors.New("source identity changed while verifying archive")
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	var read int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
			read += int64(n)
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if read != archived.Size || hex.EncodeToString(h.Sum(nil)) != archived.SHA256 {
		return errors.New("source digest no longer matches archived evidence")
	}
	return nil
}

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

func newRecoveryArchiveID() (string, error) {
	var entropy [8]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return "", err
	}
	return time.Now().UTC().Format("20060102T150405.000000000Z") + "-" + hex.EncodeToString(entropy[:]), nil
}

func archiveRecoveryFile(ctx context.Context, source, destination string, maxBytes int64) (incidentRecoveryFile, error) {
	meta := incidentRecoveryFile{Name: filepath.Base(destination)}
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

func replaceWithFreshIncidentChain(l *IncidentLogger) error {
	parent := filepath.Dir(l.path)
	var entropy [8]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return err
	}
	suffix := ".recovery-new-" + hex.EncodeToString(entropy[:])
	logTmp := l.path + suffix
	headTmp := l.headPath + suffix
	defer os.Remove(logTmp)
	defer os.Remove(headTmp)

	logFile, err := os.OpenFile(logTmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := logFile.Sync(); err != nil {
		_ = logFile.Close()
		return err
	}
	if err := logFile.Close(); err != nil {
		return err
	}

	headData := []byte("\n")
	if l.crypto != nil {
		sealed, err := l.crypto.Encrypt(l.headPath, "incident-head", 0, headData)
		if err != nil {
			return err
		}
		headData = append(sealed, '\n')
	}
	headFile, err := os.OpenFile(headTmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := headFile.Write(headData); err == nil {
		err = headFile.Sync()
	}
	closeErr := headFile.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	// Head first is intentional. If the host crashes between the two renames,
	// the old corrupt log and the fresh head still fail closed on the next boot.
	if err := os.Rename(headTmp, l.headPath); err != nil {
		return err
	}
	if err := syncDirectory(parent); err != nil {
		return err
	}
	if err := os.Rename(logTmp, l.path); err != nil {
		return err
	}
	return syncDirectory(parent)
}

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

// Rotate seals the segment because the retention budget is reached and continues with a fresh chain.
//
// A full forensic log must not hold the protection hostage: reaching the budget stops the recording,
// degrades XDR, and that degradation pauses the automatic response and blocks every promotion until
// somebody archives the segment by hand - which happened twice on the production host in a single
// day. Rotation is therefore automatic at the budget, and it reuses the audited sealing path.
//
// It must not reuse the recovery precondition. The rotation fires at ninety percent of the budget,
// while the ledger is still healthy, and the recovery path refuses an intact ledger by design
// ("incident ledger recovery is not required"). That refusal was reported as a rotation failure,
// degraded XDR, and left the log recording until it hit its hard limit - where the very same call
// suddenly succeeded and reported a recovery. The mechanics are shared; the precondition is not.
func (l *IncidentLogger) Rotate(ctx context.Context, reason string) (IncidentRecoveryResult, error) {
	digest := sha256.Sum256([]byte(reason))
	return l.archiveIncidentSegments(ctx, hex.EncodeToString(digest[:]), incidentArchiveTriggerRetention)
}

// StoredBytes reports the sealed size and the budget it is measured against.
func (l *IncidentLogger) StoredBytes() (int64, int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.expectedSize, l.maxBytes
}
