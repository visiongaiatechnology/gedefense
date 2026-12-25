// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package integrity

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// fimTraversalFailure is the structured cause of a failed protected-root walk:
// the protected root, the concrete path that failed and the original error.
// The public HTTP error stays opaque; the control journal line behind its
// error_id carries all three, and Unwrap keeps errors.Is/As classification.
type fimTraversalFailure struct {
	Root string
	Path string
	Err  error
}

func (e *fimTraversalFailure) Error() string {
	return fmt.Sprintf("protected root traversal failed: root=%q path=%q: %v", e.Root, e.Path, e.Err)
}

func (e *fimTraversalFailure) Unwrap() error { return e.Err }

// fimTraversalError builds the structured walk error from root, concrete path
// and cause.
func fimTraversalError(root, path string, err error) error {
	return &fimTraversalFailure{Root: root, Path: path, Err: err}
}

// fimWalkError classifies an error reported by filepath.WalkDir or
// DirEntry.Info. A non-root entry that disappeared between listing and stat is
// a normal event in dynamic content directories and is skipped. Every other
// error - a missing root, a permission problem or any real traversal error -
// fails closed and names the root, the concrete path and the cause.
func fimWalkError(root, path string, err error) error {
	if err == nil {
		return nil
	}
	if filepath.Clean(path) != filepath.Clean(root) && errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return fimTraversalError(root, path, err)
}

func (e *FIMEngine) collect() ([]string, error) {
	policy := e.policySnapshot()
	unique := make(map[string]struct{})
	totalBytes := int64(0)
	walk := e.walkDir
	if walk == nil {
		walk = filepath.WalkDir
	}
	for _, root := range e.roots {
		info, err := os.Lstat(root)
		if err != nil {
			return nil, fmt.Errorf("protected root unavailable: root=%q: %w", root, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("protected root is a symlink: %s", root)
		}
		if info.Mode().IsRegular() {
			if err := addFIMCandidate(unique, root, info, &totalBytes, policy); err != nil {
				return nil, err
			}
			continue
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("protected root has unsupported type: %s", root)
		}
		if err := walk(root, func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return fimWalkError(root, path, walkErr)
			}
			if entry == nil {
				return fimTraversalError(root, path, errors.New("walk entry unavailable"))
			}
			if entry.Type()&os.ModeSymlink != 0 {
				if filepath.Clean(path) == filepath.Clean(root) {
					return fimTraversalError(root, path, errors.New("protected root became a symlink during walk"))
				}
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if entry.IsDir() {
				return nil
			}
			if filepath.Clean(path) == filepath.Clean(root) {
				return fimTraversalError(root, path, errors.New("protected root changed type during walk"))
			}
			info, err := entry.Info()
			if err != nil {
				return fimWalkError(root, path, err)
			}
			if !info.Mode().IsRegular() {
				return nil
			}
			if err := addFIMCandidate(unique, filepath.Clean(path), info, &totalBytes, policy); err != nil {
				return fimTraversalError(root, path, err)
			}
			return nil
		}); err != nil {
			var traversal *fimTraversalFailure
			if errors.As(err, &traversal) {
				return nil, err
			}
			return nil, fmt.Errorf("protected root traversal failed: root=%q: %w", root, err)
		}
	}
	files := make([]string, 0, len(unique))
	for path := range unique {
		files = append(files, path)
	}
	sort.Strings(files)
	return files, nil
}
