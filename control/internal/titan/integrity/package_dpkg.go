// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package integrity

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func indexDPKG(ctx context.Context, cfg packageDBConfig) (map[string]PackageOwner, error) {
	statusRaw, err := readBoundedRegularFile(filepath.Join(cfg.dpkgRoot, "status"), cfg.maxStatusBytes)
	if err != nil {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg status cannot be read safely")
	}
	installed, err := parseDPKGStatus(statusRaw, cfg.maxDPKGInstalled)
	if err != nil {
		return nil, err
	}
	if len(installed) == 0 {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg status contains no installed packages")
	}
	infoDir := filepath.Join(cfg.dpkgRoot, "info")
	if !nonSymlinkDirectory(infoDir) {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg info directory cannot be read safely")
	}
	entries, err := os.ReadDir(infoDir)
	if err != nil {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg info directory cannot be listed")
	}
	index := make(map[string]PackageOwner, 4096)
	listFiles := 0
	var totalBytes int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".list") || !entry.Type().IsRegular() {
			continue
		}
		listFiles++
		if listFiles > cfg.maxDPKGListFiles {
			return nil, errors.New("package manager ownership evidence unavailable: dpkg file-list count exceeds the bound")
		}
		packageName := strings.TrimSuffix(name, ".list")
		if !dpkgPackageInstalled(packageName, installed) {
			continue
		}
		raw, readErr := readBoundedRegularFile(filepath.Join(infoDir, name), cfg.maxListBytes)
		if readErr != nil {
			// A single unreadable list is skipped; the rest of the database still
			// provides evidence. The path is then "unknown", which lowers trust.
			continue
		}
		totalBytes += int64(len(raw))
		if totalBytes > cfg.maxTotalListBytes {
			return nil, errors.New("package manager ownership evidence unavailable: dpkg file-list bytes exceed the bound")
		}
		// The file list name carries a multiarch suffix (base-files:amd64);
		// report the canonical package name without it.
		displayName := packageName
		if colon := strings.IndexByte(displayName, ':'); colon > 0 {
			displayName = displayName[:colon]
		}
		owner := PackageOwner{Manager: "dpkg", Package: boundedPackageName(displayName)}
		if owner.Package == "" {
			continue
		}
		for _, line := range bytes.Split(raw, []byte{'\n'}) {
			path, ok := normalizeDPKGListPath(string(line))
			if !ok {
				continue
			}
			if len(index) >= cfg.maxEntries {
				return nil, errors.New("package manager ownership evidence unavailable: dpkg path index exceeds the bound")
			}
			index[path] = owner
		}
	}
	if len(index) == 0 {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg file lists produced no ownership entries")
	}
	return index, nil
}

func parseDPKGStatus(raw []byte, maxInstalled int) (map[string]struct{}, error) {
	installed := make(map[string]struct{}, 1024)
	var name, arch, status string
	flush := func() {
		defer func() { name, arch, status = "", "", "" }()
		if name == "" || status == "" {
			return
		}
		if !strings.Contains(status, "installed") {
			return
		}
		if arch != "" {
			installed[name+":"+arch] = struct{}{}
		}
		installed[name] = struct{}{}
	}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			flush()
			continue
		}
		field, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(field) {
		case "Package":
			name = boundedPackageName(value)
		case "Architecture":
			arch = boundedPackageName(value)
		case "Status":
			status = strings.ToLower(value)
		}
		if name == "" || arch == "" {
			continue
		}
		if len(installed) > maxInstalled {
			return nil, errors.New("package manager ownership evidence unavailable: dpkg installed-package count exceeds the bound")
		}
	}
	flush()
	if len(installed) > maxInstalled {
		return nil, errors.New("package manager ownership evidence unavailable: dpkg installed-package count exceeds the bound")
	}
	return installed, nil
}

func dpkgPackageInstalled(listPackage string, installed map[string]struct{}) bool {
	base := listPackage
	if index := strings.IndexByte(listPackage, ':'); index > 0 {
		base = listPackage[:index]
	}
	_, fullExists := installed[listPackage]
	_, baseExists := installed[base]
	return fullExists || baseExists
}

func normalizeDPKGListPath(raw string) (string, bool) {
	value := strings.TrimRight(raw, "\r")
	value = strings.TrimSpace(value)
	if value == "" || strings.HasPrefix(value, "#") {
		return "", false
	}
	value = strings.TrimSuffix(value, "/")
	if value == "" || len(value) > config.TitanMaxPathBytes || strings.ContainsRune(value, '\x00') {
		return "", false
	}
	if !filepath.IsAbs(value) {
		return "", false
	}
	clean := filepath.Clean(value)
	if clean != value || clean == string(filepath.Separator) {
		return "", false
	}
	return clean, true
}
