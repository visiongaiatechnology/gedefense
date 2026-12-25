// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package integrity

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func normalizeFIMRoots(paths []string) ([]string, error) {
	if len(paths) == 0 || len(paths) > 256 {
		return nil, errors.New("FIM requires 1-256 protected roots")
	}
	unique := make(map[string]struct{}, len(paths))
	for _, raw := range paths {
		if strings.ContainsRune(raw, '\x00') || !filepath.IsAbs(raw) {
			return nil, errors.New("FIM roots must be absolute paths without NUL")
		}
		cleaned := filepath.Clean(raw)
		if cleaned == string(filepath.Separator) {
			return nil, errors.New("FIM refuses an unbounded filesystem-root target")
		}
		if err := fimDynamicRootError(cleaned); err != nil {
			return nil, err
		}
		unique[cleaned] = struct{}{}
	}
	roots := make([]string, 0, len(unique))
	for root := range unique {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	return roots, nil
}

// fimDynamicRootReason classifies paths a byte-hash baseline cannot keep
// stable: web document roots, runtime state directories and dynamic content
// segments. Runtime-written content (uploads, caches, upgrades, sessions,
// growing logs) would otherwise turn every legitimate write into a permanent
// TAMPERED/NEW finding and every transient file into a traversal fault.
//
// Exact matches are deliberate: an explicitly chosen stable code subpath below
// a document root (for example /var/www/html/wp-content/plugins/<name>) stays
// allowed, while the aggregate content root and its dynamic segments are not.
// /tmp is intentionally not rejected: t.TempDir() roots live there and /tmp
// itself stays usable for explicit tests; /var/tmp is the rejected runtime
// temporary directory.
func fimDynamicRootReason(root string) string {
	clean := filepath.Clean(root)
	switch clean {
	case "/var/www", "/var/www/html", "/var/www/htdocs", "/var/www/wordpress",
		"/var/www/public", "/var/www/public_html", "/var/www/html/wordpress",
		"/srv/www", "/srv/www/html", "/srv/http",
		"/usr/share/nginx/html", "/usr/local/www", "/usr/local/www/nginx",
		"/usr/share/apache2/default-site/htdocs":
		return "web document root with dynamic application content"
	}
	for _, prefix := range []string{"/var/cache", "/var/tmp", "/var/run", "/run", "/dev/shm", "/var/log"} {
		if clean == prefix || strings.HasPrefix(clean, prefix+"/") {
			return "dynamic runtime state below " + prefix
		}
	}
	segments := strings.Split(strings.Trim(clean, "/"), "/")
	for index, segment := range segments {
		switch segment {
		case "upload", "uploads", "cache", "caches", "upgrade", "upgrades", "session", "sessions":
			return fmt.Sprintf("dynamic %q content segment", segment)
		case "wp-content":
			if index == len(segments)-1 {
				return "dynamic WordPress content root (contains uploads, caches and upgrades)"
			}
		}
	}
	return ""
}

// fimDynamicRootError returns the actionable refusal for a dynamic root: the
// path, the reason and what an operator should configure instead.
func fimDynamicRootError(root string) error {
	reason := fimDynamicRootReason(root)
	if reason == "" {
		return nil
	}
	return fmt.Errorf(
		"FIM root %q refused: %s. Keep uploads, caches, upgrades, sessions and other runtime-written content outside the FIM baseline; use stable system/binary roots such as /etc, /usr/bin or /opt/vgt/gedefense/current, or configure an explicit stable code subpath",
		filepath.Clean(root), reason,
	)
}

// filterFIMDynamicPresetRoots removes dynamic web/content roots that the
// security-root preset added automatically. Explicitly configured roots are
// never removed here: an operator who names a dynamic root must receive the
// hard, actionable refusal from normalizeFIMRoots instead of a silently reduced
// baseline. addedSecurityRoots is the subset returned by
// secguard.SecurityProtectionRoots; protectedPaths is configured+added in that order.
func filterFIMDynamicPresetRoots(protectedPaths, addedSecurityRoots []string) (kept, keptAdded, skipped []string) {
	automatic := make(map[string]struct{}, len(addedSecurityRoots))
	for _, root := range addedSecurityRoots {
		automatic[root] = struct{}{}
	}
	kept = make([]string, 0, len(protectedPaths))
	for _, root := range protectedPaths {
		if _, isAutomatic := automatic[root]; isAutomatic && fimDynamicRootReason(root) != "" {
			continue
		}
		kept = append(kept, root)
	}
	keptAdded = make([]string, 0, len(addedSecurityRoots))
	for _, root := range addedSecurityRoots {
		if fimDynamicRootReason(root) != "" {
			skipped = append(skipped, root)
			continue
		}
		keptAdded = append(keptAdded, root)
	}
	return kept, keptAdded, skipped
}

// FIMDynamicRootSkipMessage is the clear journal line for a dynamic web root
// the attack-visibility preset proposed and FIM deliberately did not adopt.
func FIMDynamicRootSkipMessage(root string) string {
	return fmt.Sprintf(
		"FIM skipped dynamic web root %s: stable system/binary roots are monitored instead; configure explicit stable code roots if needed",
		root,
	)
}

// ResolveFIMProtectionRoots builds the root set handed to NewFIMEngine. The
// security-root preset may still propose dynamic web roots for XDR visibility;
// FIM filters those automatic candidates, while an explicitly configured
// dynamic root stays in the list so normalizeFIMRoots fails closed with a clear
// message. The preset itself is shared with XDR and is not changed here.
func ResolveFIMProtectionRoots(configured []string, includeSecurityRoots bool, limit int, candidates []string) (roots, added, skipped []string) {
	protectedPaths, presetAdded := secguard.SecurityProtectionRoots(configured, includeSecurityRoots, limit, candidates)
	return filterFIMDynamicPresetRoots(protectedPaths, presetAdded)
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
