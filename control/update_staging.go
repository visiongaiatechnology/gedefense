// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.1 / AP 6c: authenticated offline-update upload staging.
//
// The control plane is the authenticated front door for an uploaded A/B bundle,
// but it is deliberately NOT the component that commits a release: it streams
// the archive into its own private staging tree, runs the updater verification
// core against a control-owned staging root (never /opt/vgt/gedefense), and hands
// the verified archive plus a worker-compatible job file to the privileged A/B
// updater worker. The worker re-verifies the bundle zero-trust before commit.
//
// Invariants:
//   - no write ever happens below /opt/vgt/gedefense;
//   - the archive is written once, to an exclusive 0600 temp file, and only moved
//     into the watched queue after updater verification succeeded;
//   - final names are basenames only, the watched directory must be a real
//     directory (no symlink), and existing jobs are never silently overwritten;
//   - job files stay byte-compatible with the worker's strict schema (only
//     schema/bundle/requested_at). Rich upload metadata lives in a bounded
//     sibling .meta.json that the worker ignores.

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	// updateJobSchema is the worker's strict job schema (sync point with
	// control/cmd/gedefense-updater/apply.go).
	updateJobSchema = "vgt.gedefense.update-job.v1"
	// updateJobMetaSchema names the bounded upload metadata sidecar.
	updateJobMetaSchema = "vgt.gedefense.update-job-meta.v1"
	// updateJobSuffix is the path-unit trigger suffix.
	updateJobSuffix = ".vgtupdate"
	// updateUploadNameMaxBytes bounds an uploaded bundle basename.
	updateUploadNameMaxBytes = 180
	// updateJobFileMaxBytes bounds one job or metadata document.
	updateJobFileMaxBytes = 4096
	// updateUploadIncomingMode / updateUploadStagingMode keep the private
	// incoming directory and the worker queue separated by privilege.
	updateUploadIncomingMode = 0o700
	updateUploadQueueMode    = 0o770
	// updateUploadFsyncTimeout bounds the durability flush of one directory.
	updateUploadFsyncTimeout = 5 * time.Second
)

// updateUploadPolicy is the resolved staging contract. It is a package value so
// the handler file does not need to change the APIServer struct; deployments and
// tests can point it at their own tree.
type updateUploadPolicy struct {
	StateDir    string
	StagedDir   string
	RejectedDir string
	IncomingDir string
	StageRoot   string
	MaxBytes    int64
	PinnedKey   ed25519.PublicKey
	// PinnedOverlapKey is the optional compile-time rotation overlap anchor from
	// the same build pin mechanism as PinnedKey. Test overrides may leave it nil.
	PinnedOverlapKey ed25519.PublicKey
	Now              func() time.Time
	// StrictPermissions enforces the production ownership/mode contract for the
	// runtime-created incoming/stage directories (0700, current euid) and the
	// queue group-write contract. Test overrides leave it false.
	StrictPermissions bool
}

// runtimeStatOwner returns the raw ownership of one path (Linux stat).
func runtimeStatOwner(path string) (syscall.Stat_t, bool) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return syscall.Stat_t{}, false
	}
	return stat, true
}

// updateUploadPolicyOverride is set only by tests (same package). Production
// builds never assign it, so the pinned release anchor cannot be chosen by an
// operator or environment at runtime.
var (
	updateUploadPolicyOverride *updateUploadPolicy
	updateUploadPolicyOnce     sync.Once
	updateUploadPolicyValue    updateUploadPolicy
	updateUploadPolicyErr      error
	updateUploadMu             sync.Mutex
)

var (
	// errUpdateUploadTooLarge maps to 413.
	errUpdateUploadTooLarge = errors.New("update upload exceeds the accepted size")
	// errUpdateUploadFormat maps to 400/415/422.
	errUpdateUploadFormat = errors.New("update upload is not an accepted bundle")
	// errUpdateUploadVerification maps to 422.
	errUpdateUploadVerification = errors.New("update bundle verification failed")
	// errUpdateUploadConflict maps to 409.
	errUpdateUploadConflict = errors.New("update job conflicts with the staged state")
	// errUpdateUploadNotFound maps to 404.
	errUpdateUploadNotFound = errors.New("update job not found")
	// errUpdateUploadStorage maps to 503.
	errUpdateUploadStorage = errors.New("update staging is unavailable")
)

func envOr(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

// resolveUpdateUploadPolicy returns the production staging contract or the
// test override. Environment variables only relocate the staging tree; the
// release trust anchor and the size cap stay fixed.
func resolveUpdateUploadPolicy() (updateUploadPolicy, error) {
	if updateUploadPolicyOverride != nil {
		policy := *updateUploadPolicyOverride
		if policy.MaxBytes <= 0 {
			policy.MaxBytes = updater.MaxBundleBytes
		}
		if policy.Now == nil {
			policy.Now = time.Now
		}
		return policy, nil
	}
	updateUploadPolicyOnce.Do(func() {
		stateDir := envOr("GEDEFENSE_UPDATE_STATE_DIR", "/var/lib/vgt/gedefense")
		updatesDir := filepath.Join(stateDir, "updates")
		config, configErr := updater.ProductionConfig()
		if configErr != nil {
			// An invalid compile-time release pin is a hard trust-configuration
			// error: never fall back to another anchor or start the upload path.
			updateUploadPolicyErr = fmt.Errorf("%w: %v", errUpdateUploadVerification, configErr)
			return
		}
		policy := updateUploadPolicy{
			StateDir:          stateDir,
			StagedDir:         envOr("GEDEFENSE_UPDATE_STAGED_DIR", filepath.Join(updatesDir, "staged")),
			RejectedDir:       envOr("GEDEFENSE_UPDATE_REJECTED_DIR", filepath.Join(updatesDir, "rejected")),
			IncomingDir:       envOr("GEDEFENSE_UPDATE_INCOMING_DIR", filepath.Join(updatesDir, "incoming")),
			StageRoot:         envOr("GEDEFENSE_UPDATE_STAGE_ROOT", filepath.Join(stateDir, "updates-control")),
			MaxBytes:          updater.MaxBundleBytes,
			PinnedKey:         config.PinnedReleasePublicKey,
			PinnedOverlapKey:  config.PinnedReleaseOverlapPublicKey,
			Now:               time.Now,
			StrictPermissions: true,
		}
		for _, path := range []string{policy.StagedDir, policy.RejectedDir, policy.IncomingDir, policy.StageRoot} {
			if !filepath.IsAbs(path) {
				updateUploadPolicyErr = fmt.Errorf("%w: staging path is not absolute", errUpdateUploadStorage)
				return
			}
		}
		updateUploadPolicyValue = policy
	})
	return updateUploadPolicyValue, updateUploadPolicyErr
}

// ensureUpdateDirs creates/validates the real staging directories. The watched
// queue must already be a real directory when it exists; it is created 0750 only
// when absent (a pre-provisioned root:gedefense queue keeps its mode).
func ensureUpdateDirs(policy updateUploadPolicy) error {
	for _, privateDirectory := range []string{policy.IncomingDir, policy.StageRoot} {
		if err := os.MkdirAll(privateDirectory, updateUploadIncomingMode); err != nil {
			return fmt.Errorf("%w: private staging directory: %v", errUpdateUploadStorage, err)
		}
		if err := validateUpdateRuntimeDirectory(privateDirectory, updateUploadIncomingMode, policy.StrictPermissions); err != nil {
			return err
		}
	}
	for _, directory := range []string{policy.StagedDir, policy.RejectedDir} {
		if err := os.MkdirAll(directory, updateUploadQueueMode); err != nil {
			return fmt.Errorf("%w: queue directory: %v", errUpdateUploadStorage, err)
		}
		if err := validateUpdateRuntimeDirectory(directory, updateUploadQueueMode, policy.StrictPermissions); err != nil {
			return err
		}
		if policy.StrictPermissions {
			info, statErr := os.Lstat(directory)
			if statErr != nil || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o020 == 0 || info.Mode().Perm()&0o002 != 0 {
				return fmt.Errorf("%w: update queue must be group-writable root:gedefense 0770", errUpdateUploadStorage)
			}
			if stat, ok := runtimeStatOwner(directory); !ok || int(stat.Gid) != os.Getegid() {
				return fmt.Errorf("%w: update queue group is not the control-plane group", errUpdateUploadStorage)
			}
		}
	}
	return nil
}

// validateUpdateRuntimeDirectory enforces the real-directory, no-symlink and
// (in production) exact-mode/current-owner contract for runtime-created dirs.
func validateUpdateRuntimeDirectory(path string, mode os.FileMode, strict bool) error {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: staging path is not a real directory", errUpdateUploadStorage)
	}
	if !strict {
		return nil
	}
	if info.Mode().Perm() != mode.Perm() {
		return fmt.Errorf("%w: runtime staging directory has an unexpected mode", errUpdateUploadStorage)
	}
	stat, ok := runtimeStatOwner(path)
	if !ok || stat.Gid != uint32(os.Getegid()) {
		return fmt.Errorf("%w: runtime staging directory has an unexpected owner", errUpdateUploadStorage)
	}
	// FIND-015: production provisioning creates the queue/staging directories as
	// root:gedefense 0770 because the control plane runs unprivileged. Accept the
	// provisioned root owner as well as the current (test/dev) owner; never accept
	// a foreign owner or a different group.
	if stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: runtime staging directory has an unexpected owner", errUpdateUploadStorage)
	}
	return nil
}

// sanitizeUpdateBundleName accepts a basename of a gzip bundle only.
func sanitizeUpdateBundleName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" || len(name) > updateUploadNameMaxBytes {
		return "", errUpdateUploadFormat
	}
	if name != filepath.Base(name) || strings.ContainsAny(name, "/\\\x00") {
		return "", errUpdateUploadFormat
	}
	if strings.HasPrefix(name, ".") {
		return "", errUpdateUploadFormat
	}
	for _, character := range name {
		if character < 0x20 || character == 0x7f {
			return "", errUpdateUploadFormat
		}
	}
	switch {
	case strings.HasSuffix(name, ".tar.gz"), strings.HasSuffix(name, ".tgz"):
		return name, nil
	default:
		// A .vgtupdate upload is an archive whose final queue job must not
		// collide with the archive itself; it is accepted under its basename.
		if strings.HasSuffix(name, updateJobSuffix) && len(name) > len(updateJobSuffix) {
			return name, nil
		}
		return "", errUpdateUploadFormat
	}
}

// preverifyUpdateArchive runs the updater verification core against a
// control-owned staging root. This is a pre-check only: the privileged worker
// repeats the full zero-trust verification before any commit.
func preverifyUpdateArchive(policy updateUploadPolicy, archivePath string) (version, manifestSHA256 string, err error) {
	config, configErr := updater.ConfigFromEnvironment(updater.Config{
		RootDir:                       policy.StageRoot,
		PinnedReleasePublicKey:        policy.PinnedKey,
		PinnedReleaseOverlapPublicKey: policy.PinnedOverlapKey,
		Now:                           policy.Now,
	})
	if configErr != nil {
		// A closed legacy window without a pinned hybrid registry, or an invalid
		// registry, must reject the upload instead of falling back to Ed25519.
		return "", "", fmt.Errorf("%w: %v", errUpdateUploadVerification, configErr)
	}
	instance, err := updater.New(config)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", errUpdateUploadStorage, err)
	}
	staged, err := instance.Stage(updater.TarGzSource(archivePath))
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", errUpdateUploadFormat, err)
	}
	verified, err := instance.Verify(staged, updater.VerifyOptions{})
	discardErr := instance.Discard(staged)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", errUpdateUploadVerification, err)
	}
	if discardErr != nil {
		return "", "", fmt.Errorf("%w: staging cleanup: %v", errUpdateUploadStorage, discardErr)
	}
	return verified.VersionString, verified.ManifestSHA256, nil
}
