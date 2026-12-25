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

func indexPacman(ctx context.Context, cfg packageDBConfig) (map[string]PackageOwner, error) {
	entries, err := os.ReadDir(filepath.Join(cfg.pacmanRoot, "local"))
	if err != nil {
		return nil, errors.New("package manager ownership evidence unavailable: pacman local database cannot be listed")
	}
	index := make(map[string]PackageOwner, 4096)
	directories := 0
	var totalBytes int64
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		directories++
		if directories > cfg.maxPacmanDirs {
			return nil, errors.New("package manager ownership evidence unavailable: pacman package directory count exceeds the bound")
		}
		dir := filepath.Join(cfg.pacmanRoot, "local", entry.Name())
		descRaw, readErr := readBoundedRegularFile(filepath.Join(dir, "desc"), cfg.maxPacmanMetaBytes)
		if readErr != nil {
			continue
		}
		totalBytes += int64(len(descRaw))
		filesRaw, readErr := readBoundedRegularFile(filepath.Join(dir, "files"), cfg.maxPacmanMetaBytes)
		if readErr != nil {
			continue
		}
		totalBytes += int64(len(filesRaw))
		if totalBytes > cfg.maxPacmanTotalBytes {
			return nil, errors.New("package manager ownership evidence unavailable: pacman metadata bytes exceed the bound")
		}
		packageName := pacmanName(descRaw)
		if packageName == "" {
			continue
		}
		owner := PackageOwner{Manager: "pacman", Package: packageName}
		for _, path := range pacmanFiles(filesRaw) {
			if len(index) >= cfg.maxEntries {
				return nil, errors.New("package manager ownership evidence unavailable: pacman path index exceeds the bound")
			}
			index[path] = owner
		}
	}
	if len(index) == 0 {
		return nil, errors.New("package manager ownership evidence unavailable: pacman database produced no ownership entries")
	}
	return index, nil
}

func pacmanName(descRaw []byte) string {
	section := ""
	for _, line := range bytes.Split(descRaw, []byte{'\n'}) {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "%") && strings.HasSuffix(trimmed, "%") {
			section = trimmed
			continue
		}
		if section == "%NAME%" {
			return boundedPackageName(trimmed)
		}
	}
	return ""
}

func pacmanFiles(filesRaw []byte) []string {
	paths := make([]string, 0, 1024)
	section := ""
	for _, line := range bytes.Split(filesRaw, []byte{'\n'}) {
		trimmed := strings.TrimSpace(string(line))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "%") && strings.HasSuffix(trimmed, "%") {
			section = trimmed
			continue
		}
		if section != "%FILES%" {
			continue
		}
		if len(trimmed) > config.TitanMaxPathBytes || strings.ContainsRune(trimmed, '\x00') || strings.Contains(trimmed, "..") {
			continue
		}
		relative := strings.TrimPrefix(trimmed, "/")
		relative = strings.TrimSuffix(relative, "/")
		if relative == "" {
			continue
		}
		clean := filepath.Clean("/" + relative)
		if !filepath.IsAbs(clean) || clean == string(filepath.Separator) {
			continue
		}
		paths = append(paths, clean)
	}
	return paths
}
