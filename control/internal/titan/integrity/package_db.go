// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package integrity

// Package-ownership evidence read directly from the local package databases.
//
// The network-facing control plane must not execute local commands, so no
// package manager binary is ever started. Titan reads the on-disk databases
// instead:
//   - Debian/Ubuntu: /var/lib/dpkg/status for the installed-package set and
//     /var/lib/dpkg/info/<package>.list for the absolute file lists.
//   - Arch: /var/lib/pacman/local/<package>/files (%FILES% section), package
//     name from desc (%NAME%).
//   - RPM systems: there is no unshelled reliable reader available, therefore
//     ownership evidence is reported as explicitly unavailable instead of
//     executing rpm.
//
// Every read is bounded, every path is validated, symlinks are never followed,
// and a database that cannot be read yields no ownership evidence: missing
// evidence lowers trust, it never authorizes a change.

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	defaultPackageIndexTTL  = 5 * time.Minute
	maxPackageIndexEntries  = 100000
	maxDPKGListFiles        = 50000
	maxDPKGStatusBytes      = 16 << 20
	maxDPKGListBytes        = 8 << 20
	maxDPKGTotalListBytes   = 128 << 20
	maxDPKGInstalledEntries = 200000
	maxPacmanDirs           = 20000
	maxPacmanMetaBytes      = 4 << 20
	maxPacmanTotalMetaBytes = 64 << 20
)

// packageDBConfig is the bounded, test-overridable database configuration.
type packageDBConfig struct {
	dpkgRoot            string
	pacmanRoot          string
	rpmRoot             string
	ttl                 time.Duration
	maxEntries          int
	maxDPKGListFiles    int
	maxStatusBytes      int64
	maxListBytes        int64
	maxTotalListBytes   int64
	maxDPKGInstalled    int
	maxPacmanDirs       int
	maxPacmanMetaBytes  int64
	maxPacmanTotalBytes int64
}

func defaultPackageDBConfig() packageDBConfig {
	return packageDBConfig{
		dpkgRoot: "/var/lib/dpkg", pacmanRoot: "/var/lib/pacman", rpmRoot: "/var/lib/rpm",
		ttl: defaultPackageIndexTTL, maxEntries: maxPackageIndexEntries,
		maxDPKGListFiles: maxDPKGListFiles, maxStatusBytes: maxDPKGStatusBytes,
		maxListBytes: maxDPKGListBytes, maxTotalListBytes: maxDPKGTotalListBytes,
		maxDPKGInstalled: maxDPKGInstalledEntries, maxPacmanDirs: maxPacmanDirs,
		maxPacmanMetaBytes: maxPacmanMetaBytes, maxPacmanTotalBytes: maxPacmanTotalMetaBytes,
	}
}

type localPackageVerifier struct {
	cfg packageDBConfig
	now func() time.Time

	mu      sync.Mutex
	index   map[string]PackageOwner
	manager string
	builtAt time.Time
	lastErr error
}

// NewPackageVerifier returns the bounded, local-database package ownership
// verifier. It never executes package-manager binaries.
func NewPackageVerifier() PackageVerifier {
	return &localPackageVerifier{
		cfg: defaultPackageDBConfig(),
		now: func() time.Time { return time.Now().UTC() },
	}
}

// Owner resolves package ownership from the cached local database index.
// Missing evidence and unreadable databases both return an error; an unowned
// path inside a readable database returns (zero, false, nil).
func (v *localPackageVerifier) Owner(ctx context.Context, path string) (PackageOwner, bool, error) {
	if v == nil {
		return PackageOwner{}, false, errors.New("package ownership evidence unavailable")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !validOwnershipPath(path) {
		return PackageOwner{}, false, errors.New("package ownership path is invalid")
	}
	index, err := v.cachedIndex(ctx)
	if err != nil {
		return PackageOwner{}, false, err
	}
	owner, exists := index[filepath.Clean(path)]
	if !exists {
		return PackageOwner{}, false, nil
	}
	return owner, true, nil
}

func (v *localPackageVerifier) cachedIndex(ctx context.Context) (map[string]PackageOwner, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.index != nil && v.now().Sub(v.builtAt) < v.cfg.ttl {
		return v.index, nil
	}
	index, manager, err := buildPackageIndex(ctx, v.cfg)
	if err != nil {
		// A failed rebuild must not serve a stale index as if it were current
		// evidence: the caller sees missing evidence and lowers trust.
		v.index = nil
		v.manager = ""
		v.lastErr = err
		return nil, err
	}
	v.index = index
	v.manager = manager
	v.builtAt = v.now()
	v.lastErr = nil
	return index, nil
}

// buildPackageIndex selects the readable local database and builds the bounded
// path index. It never executes a package manager.
func buildPackageIndex(ctx context.Context, cfg packageDBConfig) (map[string]PackageOwner, string, error) {
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	wanted := cfg.dpkgRoot
	if ti, err := os.Lstat(wanted); err != nil || !ti.IsDir() {
		wanted = ""
	}
	if wanted != "" {
		if regularNonSymlinkFile(filepath.Join(cfg.dpkgRoot, "status")) {
			index, err := indexDPKG(ctx, cfg)
			if err != nil {
				return nil, "", err
			}
			return index, "dpkg", nil
		}
	}
	pacmanLocal := filepath.Join(cfg.pacmanRoot, "local")
	if nonSymlinkDirectory(pacmanLocal) {
		index, err := indexPacman(ctx, cfg)
		if err != nil {
			return nil, "", err
		}
		return index, "pacman", nil
	}
	if rpmDatabasePresent(cfg.rpmRoot) {
		return nil, "", errors.New("package manager ownership evidence unavailable: rpm database cannot be read without command execution")
	}
	return nil, "", errors.New("package manager ownership evidence unavailable: no readable local package database (dpkg status or pacman local)")
}
