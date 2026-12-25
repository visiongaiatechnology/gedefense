// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

type candidateKey struct {
	Dev uint32
	Ino uint64
}

type candidate struct {
	Entry   PlanEntry
	Trusted bool
	// Names are every walked path that maps to this kernel identity (hard links).
	// Evidence is looked up per name, because package ownership and the FIM
	// baseline are recorded per path while the kernel policy is per inode.
	Names []string
}

type planCollector struct {
	ctx      context.Context
	settings settings.TitanExecFabricSettings
	deps     PlanDeps

	candidates map[candidateKey]candidate
	rejected   int
	visited    int
}

func (c *planCollector) collect() error {
	for _, path := range c.settings.AllowPaths {
		if err := c.collectExplicit(path); err != nil {
			return err
		}
	}
	for _, root := range c.settings.ExecRoots {
		if err := c.collectExecRoot(root); err != nil {
			return err
		}
	}
	// c.settings.DevRoots are deliberately not walked: phase 1 documents them and
	// they never become a kernel allowance (§2, §7.1).
	return nil
}

func (c *planCollector) collectExplicit(raw string) error {
	info, err := c.inspect(raw, "allow path")
	if err != nil {
		return err
	}
	if info.IsDir() {
		return c.walkDirectory(raw, 0, true)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("titan exec allow path %q is not a regular file or directory", raw)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("titan exec allow path %q is not executable", raw)
	}
	identity, ok := identityOf(info)
	if !ok {
		return fmt.Errorf("titan exec allow path %q has no usable inode identity", raw)
	}
	c.addCandidate(raw, identity, true)
	return nil
}

func (c *planCollector) collectExecRoot(raw string) error {
	info, err := c.inspect(raw, "exec root")
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("titan exec exec root %q is not a directory", raw)
	}
	return c.walkDirectory(raw, 0, false)
}

// inspect rejects an explicitly configured path that cannot be trusted as-is: a
// symlink anywhere in the configured path would silently point the walk (and the
// operator's intent) somewhere else (§7.2 "kein stiller Follow").
func (c *planCollector) inspect(raw, label string) (os.FileInfo, error) {
	if _, err := settings.TitanExecCanonicalPath(raw); err != nil {
		return nil, fmt.Errorf("titan exec %s %q: %w", label, raw, err)
	}
	if err := rejectSymlinkComponents(raw); err != nil {
		return nil, fmt.Errorf("titan exec %s %q: %w", label, raw, err)
	}
	info, err := os.Lstat(raw)
	if err != nil {
		return nil, fmt.Errorf("titan exec %s %q cannot be inspected: %w", label, raw, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("titan exec %s %q is a symlink; list the resolved path instead", label, raw)
	}
	return info, nil
}

func (c *planCollector) walkDirectory(dir string, depth int, explicit bool) error {
	if depth > walkMaxDepth {
		c.rejected++
		return nil
	}
	if err := c.ctx.Err(); err != nil {
		return err
	}
	directory, err := os.Open(dir)
	if err != nil {
		// A directory that cannot be read means the plan would be incomplete; that
		// is a plan error, never a silent partial allowlist (§7.2).
		return fmt.Errorf("titan exec walk of %q failed: %w", dir, err)
	}
	defer directory.Close()
	for {
		children, readErr := directory.ReadDir(walkReadBatch)
		for _, child := range children {
			if err := c.ctx.Err(); err != nil {
				return err
			}
			c.visited++
			if c.visited > walkVisitLimit {
				return fmt.Errorf("titan exec walk exceeded the bounded visit limit of %d files", walkVisitLimit)
			}
			path := filepath.Join(dir, child.Name())
			if child.Type()&os.ModeSymlink != 0 {
				// Symlinks are skipped, counted, and never followed.
				c.rejected++
				continue
			}
			if child.IsDir() {
				if err := c.walkDirectory(path, depth+1, explicit); err != nil {
					return err
				}
				continue
			}
			info, err := child.Info()
			if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
				c.rejected++
				continue
			}
			identity, ok := identityOf(info)
			if !ok {
				return fmt.Errorf("titan exec walk of %q: %q has no usable inode identity", dir, path)
			}
			c.addCandidate(path, identity, explicit)
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return fmt.Errorf("titan exec walk of %q failed: %w", dir, readErr)
		}
	}
}

// addCandidate stores one candidate per kernel identity. Hard links share
// (dev, ino): one deterministic (lexicographically smallest) path is kept and the
// strongest evidence wins, because the kernel policy is per inode, not per name.
func (c *planCollector) addCandidate(path string, identity inodeIdentity, trusted bool) {
	key := candidateKey{Dev: identity.Dev, Ino: identity.Ino}
	entry := PlanEntry{
		Path: path, ObservedDev: identity.Dev, ObservedIno: identity.Ino, ObservedCtimeNS: identity.CtimeNS,
		Action: settings.TitanExecActionAllow, Flags: c.entryFlags(),
	}
	existing, exists := c.candidates[key]
	if !exists {
		c.candidates[key] = candidate{Entry: entry, Trusted: trusted, Names: []string{path}}
		return
	}
	merged := existing
	merged.Trusted = existing.Trusted || trusted
	merged.Names = append(merged.Names, path)
	if path < existing.Entry.Path {
		merged.Entry = entry
	}
	c.candidates[key] = merged
}

func (c *planCollector) entryFlags() uint8 {
	if c.settings.RequireCtime {
		return settings.TitanExecPolicyFlagRequireCtime
	}
	return 0
}

// resolve applies the documented phase-1 trust ladder to every candidate: a file
// under an exec root becomes an entry only with package ownership or a FIM
// baseline digest match; an explicit allow path is its own authorization (§7.2).
func (c *planCollector) resolve() ([]PlanEntry, int, error) {
	entries := make([]PlanEntry, 0, len(c.candidates))
	unverified := 0
	for _, cand := range c.candidates {
		trusted := cand.Trusted
		if !trusted {
			for _, name := range cand.Names {
				verified, err := c.verify(name)
				if err != nil {
					return nil, 0, err
				}
				if verified {
					trusted = true
					break
				}
			}
		}
		if !trusted {
			unverified++
			continue
		}
		entries = append(entries, cand.Entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, unverified, nil
}

func (c *planCollector) verify(path string) (bool, error) {
	if err := c.ctx.Err(); err != nil {
		return false, err
	}
	if c.deps.Packages != nil {
		owner, owned, err := c.deps.Packages.Owner(c.ctx, path)
		if err == nil && owned && (owner.Package != "" || owner.Manager != "") {
			return true, nil
		}
	}
	if c.deps.FIM != nil && c.deps.ReadIdentity != nil {
		record, _, known := c.deps.FIM.TitanBaselineRecord(path)
		if known && fimEvidenceMatches(c.deps.ReadIdentity, path, record) {
			return true, nil
		}
	}
	return false, nil
}

// fimEvidenceMatches requires the real on-disk digest to equal the approved
// baseline; a mere baseline record for the path is not evidence.
func fimEvidenceMatches(readIdentity ReadIdentityFunc, path string, record BaselineRecord) bool {
	if record.SHA256 == "" || readIdentity == nil {
		return false
	}
	identity := readIdentity(path, planHashMaxBytes)
	if identity.Error != "" || !identity.Exists || identity.Symlink || !identity.Regular || identity.SHA256 == "" {
		return false
	}
	if record.Size != 0 && record.Size != identity.Size {
		return false
	}
	return strings.EqualFold(record.SHA256, identity.SHA256)
}

// --------------------------------------------------------------- inode identity

type inodeIdentity struct {
	Dev     uint32
	Ino     uint64
	CtimeNS uint64
}

func identityOf(info os.FileInfo) (inodeIdentity, bool) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat == nil {
		return inodeIdentity{}, false
	}
	seconds := int64(stat.Ctim.Sec)
	nanoseconds := int64(stat.Ctim.Nsec)
	if seconds < 0 || nanoseconds < 0 {
		return inodeIdentity{}, false
	}
	return inodeIdentity{
		Dev:     uint32(stat.Dev),
		Ino:     stat.Ino,
		CtimeNS: uint64(seconds)*1_000_000_000 + uint64(nanoseconds),
	}, true
}

// rejectSymlinkComponents verifies that no component of an operator-configured
// path is a symlink. Only the configured roots are checked this way; entries
// discovered by the bounded walk are checked per child.
func rejectSymlinkComponents(path string) error {
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return errors.New("path must be absolute")
	}
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(clean, string(filepath.Separator)), string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return fmt.Errorf("path component %q cannot be inspected: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("path component %q is a symlink", current)
		}
	}
	return nil
}
