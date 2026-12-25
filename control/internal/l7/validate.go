// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"net"
	pathpkg "path"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func safeLocationKey(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 64 {
		value = value[:64]
	}
	var b strings.Builder
	b.Grow(len(value))
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "field"
	}
	return b.String()
}

func safeProcessName(value string) string {
	value = strings.TrimSpace(value)
	if len(value) > 64 {
		value = value[:64]
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return ""
		}
	}
	return value
}

func isHTTPToken(value string, maxLen int) bool {
	if value == "" || len(value) > maxLen {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func canonicalL7RoutePath(decodedPath string, asterisk bool) string {
	if asterisk {
		return "*"
	}
	if decodedPath == "" {
		return "/"
	}
	cleaned := pathpkg.Clean(decodedPath)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned
}

func l7HostHasPort(normalizedHost string) bool {
	_, _, err := net.SplitHostPort(normalizedHost)
	return err == nil
}

// canonicalAllowedHost resolves a request Host against the snapshot's explicit
// allowed_hosts list. When no allowlist is configured it returns ("", false) so
// callers never trust an arbitrary attacker-supplied Host as a rate-limit key.
func (s *l7RuntimeSnapshot) canonicalAllowedHost(rawHost string) (string, bool) {
	if s == nil || len(s.allowedHosts) == 0 {
		return "", false
	}
	normalized, err := settings.NormalizeL7Host(rawHost)
	if err != nil {
		return "", false
	}
	if _, ok := s.allowedHosts[normalized]; ok {
		return normalized, true
	}
	if hostname, _, err := net.SplitHostPort(normalized); err == nil {
		if strings.Contains(hostname, ":") {
			hostname = "[" + hostname + "]"
		}
		if _, ok := s.allowedHostNames[hostname]; ok {
			return hostname, true
		}
	}
	return "", false
}

// hostAllowed enforces the optional allowed_hosts allowlist at the L7 edge.
// When allowed_hosts is empty, any structurally valid Host is permitted.
func (s *l7RuntimeSnapshot) hostAllowed(normalizedHost string) (string, bool) {
	if s == nil || len(s.allowedHosts) == 0 {
		return "", true
	}
	return s.canonicalAllowedHost(normalizedHost)
}

func MaxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func MinInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
