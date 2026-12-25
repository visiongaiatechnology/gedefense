package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
)

// Bounds shared by the Titan configuration validator and the Titan policy
// compiler. Keeping them in one place prevents the startup config and the
// runtime policy from drifting apart.
const (
	TitanMinJournalEvents = 50
	TitanMaxJournalEvents = 2000
	TitanMinJournalBytes  = 256 << 10
	TitanMaxJournalBytes  = 8 << 20
	TitanMinFileBytes     = 1 << 10
	TitanMaxFileBytes     = 64 << 20
	TitanMaxRoots         = 32
	TitanMaxPathBytes     = 4096
)

type TitanMode string

const (
	TitanModeObserve TitanMode = "OBSERVE"
	TitanModeContain TitanMode = "CONTAIN"
	TitanModeStrict  TitanMode = "STRICT"
)

// ValidTitanMode reports whether mode is one of the three supported Titan
// policy modes.
func ValidTitanMode(mode TitanMode) bool {
	return mode == TitanModeObserve || mode == TitanModeContain || mode == TitanModeStrict
}

// NormalizeTitanPaths canonicalizes a bounded path list for Titan policy
// configuration. The same normalizer is used for startup config, persisted
// policy and API requests.
func NormalizeTitanPaths(values []string, limit int) ([]string, error) {
	if len(values) > limit {
		return nil, fmt.Errorf("list exceeds %d entries", limit)
	}
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if len(value) > TitanMaxPathBytes || strings.ContainsRune(value, '\x00') {
			return nil, errors.New("path contains NUL or is too long")
		}
		if !filepath.IsAbs(value) {
			return nil, fmt.Errorf("path %q is not absolute", value)
		}
		clean := filepath.Clean(value)
		if clean != value {
			return nil, fmt.Errorf("path %q is not canonical", value)
		}
		if clean == string(filepath.Separator) {
			return nil, errors.New("the filesystem root is not a bounded Titan target")
		}
		if _, duplicate := seen[clean]; duplicate {
			continue
		}
		seen[clean] = struct{}{}
		result = append(result, clean)
	}
	sort.Strings(result)
	return result, nil
}
