// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

import (
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

var safeHostLabelRE = regexp.MustCompile(`^(?i)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var safeFilenameTokenRE = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)
var guardianMetadataPrefixes = []netip.Prefix{
	netip.MustParsePrefix("169.254.169.254/32"), // AWS/GCP/Azure/OCI/OpenStack IMDS
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud IMDS
	netip.MustParsePrefix("168.63.129.16/32"),   // Azure WireServer / host resolver
	netip.MustParsePrefix("192.0.0.192/32"),     // Oracle Cloud instance metadata
	netip.MustParsePrefix("fd00:ec2::254/128"),  // AWS IMDSv2 IPv6
}

// ValidateListenAddr ensures the local Guardian listener binds to an explicit
// IP:port in the unprivileged range (1024..65535) with no URL syntax or CRLF.
func ValidateListenAddr(raw string) (string, int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		value = DefaultListenAddr
	}
	if hasControlOrScheme(value) {
		return "", 0, errors.New("guardian listen address contains forbidden characters or URL syntax")
	}
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return "", 0, errors.New("guardian listen address must be host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1024 || port > 65535 {
		return "", 0, errors.New("guardian listen port must be between 1024 and 65535")
	}
	if host != "" {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", 0, errors.New("guardian listen host must be a numeric IP address")
		}
		if addr.Zone() != "" {
			return "", 0, errors.New("guardian listen host must not include an IPv6 zone ID")
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), port, nil
}

// ValidateAdvertisedEndpoint strictly validates the host:port written into QR
// codes and pairing downloads. It rejects schemes (http://), paths, queries,
// fragments, userinfo (@), CRLF, control chars, unspecified/multicast IPs, and
// ports outside 1024..65535 so untrusted input can never turn a pairing file
// into an SSRF/open-redirect vector on the receiving PC or mobile client.
func ValidateAdvertisedEndpoint(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", nil
	}
	if len(value) > 260 || hasControlOrScheme(value) {
		return "", errors.New("guardian advertised endpoint must be a plain host:port without URL syntax")
	}
	host, portStr, err := net.SplitHostPort(value)
	if err != nil {
		return "", errors.New("guardian advertised endpoint must be host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1024 || port > 65535 {
		return "", errors.New("guardian advertised port must be between 1024 and 65535")
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("guardian advertised host is empty")
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if addr.Zone() != "" {
			return "", errors.New("guardian advertised IP must not include an IPv6 zone ID")
		}
		unmapped := addr.Unmap()
		if unmapped.IsUnspecified() || unmapped.IsMulticast() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() {
			return "", errors.New("guardian advertised IP must not be unspecified, multicast, or link-local")
		}
		for _, prefix := range guardianMetadataPrefixes {
			if prefix.Contains(unmapped) {
				return "", errors.New("guardian advertised IP must not be a cloud metadata address")
			}
		}
		return net.JoinHostPort(addr.String(), strconv.Itoa(port)), nil
	}
	if len(host) > 253 {
		return "", errors.New("guardian advertised hostname is too long")
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !safeHostLabelRE.MatchString(label) {
			return "", errors.New("guardian advertised hostname contains invalid label")
		}
	}
	return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port)), nil
}

// SanitizeClientLabel produces a bounded plain-text display label with control
// characters stripped.
func SanitizeClientLabel(raw string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) || r == '<' || r == '>' {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= MaxLabelLen {
			break
		}
	}
	label := strings.TrimSpace(b.String())
	if label == "" {
		return "guardian-client"
	}
	return label
}

// SafePairFilename constructs a strictly sanitized attachment filename free of
// path separators, quotes, CRLF, or traversal sequences.
func SafePairFilename(nodeID string) string {
	clean := safeFilenameTokenRE.ReplaceAllString(strings.TrimSpace(nodeID), "-")
	clean = strings.Trim(clean, "-_")
	if clean == "" {
		clean = "node"
	}
	if len(clean) > 40 {
		clean = clean[:40]
	}
	return "guardian-pair-" + clean + ".vgtg.json"
}

// TruncateSummary keeps emitted plain-text summaries bounded and free of
// control characters.
func TruncateSummary(raw string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range raw {
		if unicode.IsControl(r) && r != ' ' {
			continue
		}
		if b.Len()+len(string(r)) > maxBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func hasControlOrScheme(value string) bool {
	if strings.Contains(value, "://") ||
		strings.ContainsAny(value, "/\\?#@ \t\r\n\"'<>`;") {
		return true
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
