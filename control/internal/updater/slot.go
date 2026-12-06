package updater

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// SlotState is the managed current/previous state. Empty strings mean "no slot
// installed"; current is never removed by the updater.
type SlotState struct {
	Current  string
	Previous string
}

// SlotPath returns the absolute release slot path for version.
func (updater *Updater) SlotPath(version Version) string {
	return filepath.Join(updater.releasesDir, version.String())
}

// Current returns the current/previous slot state without changing anything.
func (updater *Updater) Current() (SlotState, error) {
	currentVersion, currentPresent, err := updater.readSlotLink(updater.currentLink)
	if err != nil {
		return SlotState{}, err
	}
	previousVersion, previousPresent, err := updater.readSlotLink(updater.previousLink)
	if err != nil {
		return SlotState{}, err
	}
	state := SlotState{}
	if currentPresent {
		state.Current = currentVersion.String()
	}
	if previousPresent {
		state.Previous = previousVersion.String()
	}
	return state, nil
}

// Activate atomically points current to the release slot of version and moves
// the former current target to previous first. The operation is idempotent when
// current already points at the requested version.
func (updater *Updater) Activate(version Version) (SlotState, error) {
	if err := updater.requireSlotDirectory(version); err != nil {
		return SlotState{}, err
	}
	currentVersion, currentPresent, err := updater.readSlotLink(updater.currentLink)
	if err != nil {
		return SlotState{}, err
	}
	previousVersion, previousPresent, err := updater.readSlotLink(updater.previousLink)
	if err != nil {
		return SlotState{}, err
	}
	if currentPresent && currentVersion.Compare(version) == 0 && currentVersion.String() == version.String() {
		state := SlotState{Current: currentVersion.String()}
		if previousPresent {
			state.Previous = previousVersion.String()
		}
		return state, nil
	}
	// Re-point previous at the release that is currently active before current
	// is switched, so a crash in between leaves a consistent
	// (current=old, previous=older) or (current=old, previous=old) state.
	if currentPresent {
		if err := updater.writeSlotLink(updater.previousLink, currentVersion); err != nil {
			return SlotState{}, fmt.Errorf("%w: update previous slot: %v", ErrSlot, err)
		}
	}
	if err := updater.writeSlotLink(updater.currentLink, version); err != nil {
		return SlotState{}, fmt.Errorf("%w: update current slot: %v", ErrSlot, err)
	}
	if err := fsyncDir(updater.rootDir); err != nil {
		return SlotState{}, fmt.Errorf("%w: fsync root directory: %v", ErrSlot, err)
	}
	return updater.Current()
}

// Rollback atomically switches current back to the previous release and makes
// the formerly current release the new previous slot. It fails closed when no
// valid previous slot exists.
func (updater *Updater) Rollback() (SlotState, error) {
	currentVersion, currentPresent, err := updater.readSlotLink(updater.currentLink)
	if err != nil {
		return SlotState{}, err
	}
	previousVersion, previousPresent, err := updater.readSlotLink(updater.previousLink)
	if err != nil {
		return SlotState{}, err
	}
	if !currentPresent {
		return SlotState{}, fmt.Errorf("%w: no current release slot", ErrNoCurrentSlot)
	}
	if !previousPresent {
		return SlotState{}, fmt.Errorf("%w: no previous release slot", ErrNoPreviousSlot)
	}
	if err := updater.requireSlotDirectory(previousVersion); err != nil {
		return SlotState{}, fmt.Errorf("%w: previous slot: %v", ErrSlot, err)
	}
	if err := updater.requireSlotDirectory(currentVersion); err != nil {
		return SlotState{}, fmt.Errorf("%w: current slot: %v", ErrSlot, err)
	}
	// Order matters for crash consistency: first move current into previous
	// (so previous never dangles for a rollback), then switch current.
	if err := updater.writeSlotLink(updater.previousLink, currentVersion); err != nil {
		return SlotState{}, fmt.Errorf("%w: update previous slot: %v", ErrSlot, err)
	}
	if err := updater.writeSlotLink(updater.currentLink, previousVersion); err != nil {
		return SlotState{}, fmt.Errorf("%w: update current slot: %v", ErrSlot, err)
	}
	if err := fsyncDir(updater.rootDir); err != nil {
		return SlotState{}, fmt.Errorf("%w: fsync root directory: %v", ErrSlot, err)
	}
	return updater.Current()
}

// ErrSlotMissing reports a missing release slot directory.
var ErrSlotMissing = errors.New("updater: release slot directory missing")

// requireSlotDirectory validates that releases/<version> is a real directory
// below the releases root (no symlink, no escape).
func (updater *Updater) requireSlotDirectory(version Version) error {
	slotPath := updater.SlotPath(version)
	info, err := os.Lstat(slotPath)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %s", ErrSlotMissing, slotPath)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSlot, err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: slot is not a real directory: %s", ErrUnsafeSlotPath, slotPath)
	}
	resolvedReleases, err := filepath.EvalSymlinks(updater.releasesDir)
	if err != nil {
		return fmt.Errorf("%w: resolve releases directory: %v", ErrSlot, err)
	}
	resolvedSlot, err := filepath.EvalSymlinks(slotPath)
	if err != nil {
		return fmt.Errorf("%w: resolve slot: %v", ErrSlot, err)
	}
	if !isPathWithin(resolvedReleases, resolvedSlot) {
		return fmt.Errorf("%w: slot escapes the releases directory: %s", ErrUnsafeSlotPath, slotPath)
	}
	return nil
}

// readSlotLink reads and validates a managed slot symlink. A missing link is
// reported as (zero, false, nil); anything that is not a safe symlink to an
// existing release slot is an error.
func (updater *Updater) readSlotLink(linkPath string) (Version, bool, error) {
	info, err := os.Lstat(linkPath)
	if errors.Is(err, fs.ErrNotExist) {
		return Version{}, false, nil
	}
	if err != nil {
		return Version{}, false, fmt.Errorf("%w: %v", ErrSlot, err)
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return Version{}, false, fmt.Errorf("%w: %s must be a symlink", ErrUnsafeSlotPath, linkPath)
	}
	target, err := os.Readlink(linkPath)
	if err != nil {
		return Version{}, false, fmt.Errorf("%w: %v", ErrSlot, err)
	}
	version, err := updater.versionFromSlotTarget(target)
	if err != nil {
		return Version{}, false, err
	}
	if err := updater.requireSlotDirectory(version); err != nil {
		return Version{}, false, fmt.Errorf("%w: %s target is unusable: %v", ErrSlot, linkPath, err)
	}
	return version, true, nil
}

// versionFromSlotTarget validates a slot symlink target and extracts its
// version. Accepted forms are the canonical relative target
// "releases/<version>" and an absolute path below the releases directory.
func (updater *Updater) versionFromSlotTarget(target string) (Version, error) {
	cleaned := filepath.Clean(target)
	var versionText string
	if filepath.IsAbs(cleaned) {
		if !isPathWithin(updater.releasesDir, cleaned) {
			return Version{}, fmt.Errorf("%w: absolute slot target escapes the releases directory: %q", ErrUnsafeSlotPath, target)
		}
		relative, err := filepath.Rel(updater.releasesDir, cleaned)
		if err != nil || strings.ContainsRune(relative, filepath.Separator) {
			return Version{}, fmt.Errorf("%w: slot target is not a direct release slot: %q", ErrUnsafeSlotPath, target)
		}
		versionText = relative
	} else {
		relativeToRoot, err := filepath.Rel(updater.rootDir, filepath.Join(updater.rootDir, cleaned))
		if err != nil || relativeToRoot != filepath.Join("releases", filepath.Base(relativeToRoot)) {
			return Version{}, fmt.Errorf("%w: relative slot target is not releases/<version>: %q", ErrUnsafeSlotPath, target)
		}
		parts := strings.Split(filepath.ToSlash(cleaned), "/")
		if len(parts) != 2 || parts[0] != "releases" {
			return Version{}, fmt.Errorf("%w: relative slot target is not releases/<version>: %q", ErrUnsafeSlotPath, target)
		}
		versionText = parts[1]
	}
	version, err := ParseVersion(versionText)
	if err != nil {
		return Version{}, fmt.Errorf("%w: slot target version: %v", ErrSlot, err)
	}
	return version, nil
}

// writeSlotLink atomically creates/replaces a managed symlink pointing at
// releases/<version>. A temporary symlink in the same directory is renamed over
// the target; existing directories or regular files are never deleted.
func (updater *Updater) writeSlotLink(linkPath string, version Version) error {
	if err := updater.requireSlotDirectory(version); err != nil {
		return err
	}
	info, err := os.Lstat(linkPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %v", ErrSlot, err)
	}
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			// Fine: it is replaced atomically by rename below.
		} else {
			return fmt.Errorf("%w: refusing to replace a non-symlink at %s", ErrUnsafeSlotPath, linkPath)
		}
	}
	suffix, err := randomSuffix()
	if err != nil {
		return err
	}
	temporary := filepath.Join(updater.rootDir, "."+filepath.Base(linkPath)+".tmp-"+suffix)
	target := filepath.Join("releases", version.String())
	if err := os.Symlink(target, temporary); err != nil {
		return fmt.Errorf("%w: create temporary symlink: %v", ErrSlot, err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(temporary)
		}
	}()
	if err := os.Rename(temporary, linkPath); err != nil {
		return fmt.Errorf("%w: rename slot symlink: %v", ErrSlot, err)
	}
	cleanup = false
	return nil
}

// readCurrentVersion is used by verification for anti-rollback enforcement. A
// missing current slot is a fresh installation; a corrupt current link fails
// closed.
func (updater *Updater) readCurrentVersion() (bool, Version, error) {
	version, present, err := updater.readSlotLink(updater.currentLink)
	if err != nil {
		return false, Version{}, err
	}
	return present, version, nil
}
