package config

import (
	"errors"
	"net"
	"strings"
)

// ParseTLSWireHostname validates a TLS wire hostname (SNI/extension payload).
// It returns the canonical hostname and whether the input was an IP literal.
// The parser is shared with the L7 TLS sensor through the package-main facade.
func ParseTLSWireHostname(raw []byte) (string, bool, error) {
	if len(raw) == 0 || len(raw) > 255 {
		return "", false, errors.New("hostname length out of bounds")
	}
	for _, b := range raw {
		if b <= 0x20 || b >= 0x7f {
			return "", false, errors.New("hostname contains non-ASCII or control bytes")
		}
	}
	host := string(raw)
	if host != strings.TrimSpace(host) {
		return "", false, errors.New("hostname contains surrounding whitespace")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), true, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 {
		return "", false, errors.New("DNS name length out of bounds")
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false, errors.New("invalid DNS label")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", false, errors.New("invalid DNS label character")
			}
		}
	}
	return host, false, nil
}

// NormalizeTLSHostname lower-cases and trims a configured hostname or pattern.
func NormalizeTLSHostname(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	return host
}

// NormalizeTLSAllowedPattern canonicalizes one l7.tls_allowed_domains entry.
// A wildcard is only accepted as a leading "*." and IP literals are rejected.
func NormalizeTLSAllowedPattern(pattern string) (string, error) {
	pattern = NormalizeTLSHostname(pattern)
	if pattern == "" {
		return "", errors.New("TLS allowed domain is empty")
	}
	wildcard := strings.HasPrefix(pattern, "*.")
	host := pattern
	if wildcard {
		host = strings.TrimPrefix(pattern, "*.")
		if host == "" || strings.Contains(host, "*") {
			return "", errors.New("invalid TLS wildcard domain")
		}
	} else if strings.Contains(pattern, "*") {
		return "", errors.New("TLS wildcard is only allowed as leading '*.'")
	}
	normalized, directIP, err := ParseTLSWireHostname([]byte(host))
	if err != nil {
		return "", err
	}
	if directIP {
		return "", errors.New("TLS allowed domain must be a DNS name, not an IP literal")
	}
	if wildcard {
		return "*." + normalized, nil
	}
	return normalized, nil
}
