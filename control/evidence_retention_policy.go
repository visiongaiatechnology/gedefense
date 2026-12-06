// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP E3: administrable archive hygiene (defaults 30 days / 2 GiB / 24 archives).
//
// The hard-coded 24-archive ceiling ignored both age and total bytes. A busy host could keep
// 24 multi-hundred-MB segments for ever. The policy below is validated with safe floors, is
// applied from the Integrity settings document, and never removes the archive named by an
// authenticated rotation marker (a start-up that finds that marker without its archive refuses
// to run).

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"time"
)

const (
	defaultArchiveMaxAgeDays = 30
	defaultArchiveMaxBytes   = int64(2 << 30)
	defaultArchiveMaxCount   = 24
	minArchiveMaxAgeDays     = 1
	minArchiveMaxBytes       = int64(256 << 20)
	minArchiveMaxCount       = 2
)

type archiveRetentionPolicy struct {
	MaxAgeDays int
	MaxBytes   int64
	MaxCount   int
}

var archiveRetentionCurrent atomic.Pointer[archiveRetentionPolicy]

func init() {
	policy := defaultArchiveRetentionPolicy()
	archiveRetentionCurrent.Store(&policy)
}

func defaultArchiveRetentionPolicy() archiveRetentionPolicy {
	return archiveRetentionPolicy{MaxAgeDays: defaultArchiveMaxAgeDays, MaxBytes: defaultArchiveMaxBytes, MaxCount: defaultArchiveMaxCount}
}

// normalizeArchiveRetentionPolicy applies 0/unset defaults and the safe floors.
func normalizeArchiveRetentionPolicy(policy archiveRetentionPolicy) archiveRetentionPolicy {
	if policy.MaxAgeDays <= 0 {
		policy.MaxAgeDays = defaultArchiveMaxAgeDays
	}
	if policy.MaxBytes <= 0 {
		policy.MaxBytes = defaultArchiveMaxBytes
	}
	if policy.MaxCount <= 0 {
		policy.MaxCount = defaultArchiveMaxCount
	}
	if policy.MaxAgeDays < minArchiveMaxAgeDays {
		policy.MaxAgeDays = minArchiveMaxAgeDays
	}
	if policy.MaxBytes < minArchiveMaxBytes {
		policy.MaxBytes = minArchiveMaxBytes
	}
	return policy
}

func effectiveArchiveRetention() archiveRetentionPolicy {
	if policy := archiveRetentionCurrent.Load(); policy != nil {
		return normalizeArchiveRetentionPolicy(*policy)
	}
	return defaultArchiveRetentionPolicy()
}

func setArchiveRetentionPolicy(policy archiveRetentionPolicy) {
	normalized := normalizeArchiveRetentionPolicy(policy)
	archiveRetentionCurrent.Store(&normalized)
}

// archiveRetentionFromIntegrity projects the settings document into the effective policy.
func archiveRetentionFromIntegrity(settings *IntegrityFabricSettings) {
	if settings == nil {
		setArchiveRetentionPolicy(defaultArchiveRetentionPolicy())
		return
	}
	setArchiveRetentionPolicy(archiveRetentionPolicy{
		MaxAgeDays: settings.Evidence.ArchiveMaxAgeDays,
		MaxBytes:   settings.Evidence.ArchiveMaxBytes,
		MaxCount:   settings.Evidence.ArchiveMaxCount,
	})
}

func archiveAgeExceeded(info os.FileInfo, policy archiveRetentionPolicy, now time.Time) bool {
	cutoff := now.Add(-time.Duration(policy.MaxAgeDays) * 24 * time.Hour)
	return info.ModTime().Before(cutoff)
}

// pruneArchivesByRetention removes oldest complete archives until the age, byte and count
// ceilings hold. Only directories directly below archiveRoot with a manifest are candidates;
// the marker-protected archive is never removed.
func pruneArchivesByRetention(archiveRoot, prefix string, policy archiveRetentionPolicy, protected string) (int, error) {
	policy = normalizeArchiveRetentionPolicy(policy)
	entries, err := os.ReadDir(archiveRoot)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	type candidate struct {
		dir     string
		modTime time.Time
		bytes   int64
	}
	complete := make([]candidate, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || len(name) <= len(prefix) || name[:len(prefix)] != prefix {
			continue
		}
		dir := filepath.Join(archiveRoot, name)
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
			continue
		}
		var bytes int64
		_ = filepath.Walk(dir, func(path string, walkInfo os.FileInfo, walkErr error) error {
			if walkErr != nil || walkInfo == nil || walkInfo.IsDir() || walkInfo.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			bytes += walkInfo.Size()
			return nil
		})
		complete = append(complete, candidate{dir: dir, modTime: info.ModTime(), bytes: bytes})
	}
	sort.Slice(complete, func(i, j int) bool { return complete[i].dir < complete[j].dir })
	now := time.Now().UTC()
	var total int64
	for _, item := range complete {
		total += item.bytes
	}
	// AP E3: archive_max_bytes is the combined ceiling over archive/ and
	// xdr-recovery/. Both roots live next to each other below the evidence state
	// directory, so the sibling root's complete archives are charged against the
	// same byte budget even though this call only removes from its own root.
	if siblingBytes := archiveSiblingManagedBytes(archiveRoot); siblingBytes > 0 {
		total += siblingBytes
	}
	removed := 0
	for _, item := range complete {
		if len(complete)-removed <= policy.MaxCount && total <= policy.MaxBytes && !archiveAgeExceededFromTime(item.modTime, policy, now) {
			break
		}
		if protected != "" && filepath.Base(item.dir) == prefix+protected {
			continue
		}
		if err := os.RemoveAll(item.dir); err != nil {
			return removed, err
		}
		total -= item.bytes
		removed++
	}
	return removed, nil
}

// archiveSiblingManagedBytes returns the bytes of complete sealed archives in the
// sibling root of the evidence retention layout: archive/ and xdr-recovery/ share
// one archive_max_bytes budget. Symlinks and entries without a manifest are never
// counted or followed.
func archiveSiblingManagedBytes(archiveRoot string) int64 {
	base := filepath.Base(filepath.Clean(archiveRoot))
	parent := filepath.Dir(filepath.Clean(archiveRoot))
	var sibling string
	switch base {
	case "archive":
		sibling = filepath.Join(parent, "xdr-recovery")
	case "xdr-recovery":
		sibling = filepath.Join(parent, "archive")
	default:
		return 0
	}
	entries, err := os.ReadDir(sibling)
	if err != nil {
		return 0
	}
	var total int64
	counted := 0
	for _, entry := range entries {
		if counted >= 512 || !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		dir := filepath.Join(sibling, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err != nil {
			continue
		}
		counted++
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, walkErr error) error {
			if walkErr != nil || info == nil || info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			total += info.Size()
			return nil
		})
	}
	return total
}

func archiveAgeExceededFromTime(modTime time.Time, policy archiveRetentionPolicy, now time.Time) bool {
	return modTime.Before(now.Add(-time.Duration(policy.MaxAgeDays) * 24 * time.Hour))
}

// pruneLegacyArchiveLeftovers removes old entries below archiveRoot that are not part of the
// current manifest schema (beta5-*, evidence-v3-*, unmanifested JSONLs). Only direct regular
// entries or directories without a manifest are touched; symlinks and the protected archive
// are never followed.
func pruneLegacyArchiveLeftovers(archiveRoot string, policy archiveRetentionPolicy, protected string) int {
	policy = normalizeArchiveRetentionPolicy(policy)
	entries, err := os.ReadDir(archiveRoot)
	if err != nil {
		return 0
	}
	now := time.Now().UTC()
	removed := 0
	for _, entry := range entries {
		if removed >= 256 {
			break
		}
		name := entry.Name()
		if entry.Type()&os.ModeSymlink != 0 || name == "manifest.json" {
			continue
		}
		info, err := entry.Info()
		if err != nil || !archiveAgeExceededFromTime(info.ModTime(), policy, now) {
			continue
		}
		path := filepath.Join(archiveRoot, name)
		if protected != "" && (name == protected || name == "evidence-"+protected) {
			continue
		}
		if entry.IsDir() {
			if _, err := os.Stat(filepath.Join(path, "manifest.json")); err == nil {
				continue
			}
			if entry.Type()&os.ModeSymlink != 0 {
				continue
			}
			if err := os.RemoveAll(path); err == nil {
				removed++
			}
			continue
		}
		if !info.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(path); err == nil {
			removed++
		}
	}
	return removed
}
