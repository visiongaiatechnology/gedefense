// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import (
	"net/netip"
	"regexp"
	"strings"
)

// Strict regex whitelist: eliminates ', ", ;, --, whitespace, tabs, newlines, control characters
var threatTokenRegex = regexp.MustCompile(`^[0-9a-fA-F.:\/]+$`)

// IsCloudMetadataNetip reports whether addr is a cloud metadata / link-local
// special-use endpoint that a feed indicator or observation must never match.
func IsCloudMetadataNetip(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.Is4() {
		b := addr.As4()
		// 169.254.0.0/16 Link-Local / IMDS (AWS, GCP, Azure, OCI)
		if b[0] == 169 && b[1] == 254 {
			return true
		}
		// 100.100.100.200 (Alibaba Cloud IMDS)
		if b[0] == 100 && b[1] == 100 && b[2] == 100 && b[3] == 200 {
			return true
		}
		// 168.63.129.16 (Azure WireServer / Host Resolver)
		if b[0] == 168 && b[1] == 63 && b[2] == 129 && b[3] == 16 {
			return true
		}
		return false
	}
	// AWS IMDSv2 IPv6: [fd00:ec2::254]
	awsIMDSv6, _ := netip.ParseAddr("fd00:ec2::254")
	if addr == awsIMDSv6 {
		return true
	}
	if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	return false
}

// ParseThreatToken applies strict mathematical length boundary (3 <= len <= 49),
// regex whitelisting, netip validation, and anti-poisoning filtering.
// Invariant 3: Does not discard a threat CIDR merely because an allowlist address falls inside it;
// allowlist precedence is enforced during kernel and Styx evaluation.
func ParseThreatToken(tok string) (string, bool) {
	// 1. Length boundary: strictly 3 <= len <= 49
	if len(tok) < 3 || len(tok) > 49 {
		return "", false
	}
	// 2. Regex-Whitelist: ^[0-9a-fA-F.:\/]+$
	if !threatTokenRegex.MatchString(tok) {
		return "", false
	}
	// 3. Validation: Einzel-IPs or CIDR
	var prefix netip.Prefix
	if strings.Contains(tok, "/") {
		parsed, err := netip.ParsePrefix(tok)
		if err != nil {
			return "", false
		}
		// Disallow /0 default route (0.0.0.0/0 or ::/0)
		if parsed.Bits() == 0 {
			return "", false
		}
		if parsed.Addr().Is4() && (parsed.Bits() < 1 || parsed.Bits() > 32) {
			return "", false
		}
		if parsed.Addr().Is6() && (parsed.Bits() < 1 || parsed.Bits() > 128) {
			return "", false
		}
		prefix = parsed.Masked()
	} else {
		addr, err := netip.ParseAddr(tok)
		if err != nil {
			return "", false
		}
		bits := 32
		if addr.Is6() {
			bits = 128
		}
		prefix = netip.PrefixFrom(addr.Unmap(), bits)
	}

	// 3b. IPv4-mapped IPv6 forms (::ffff:a.b.c.d/128) are the same indicator as
	// their IPv4 counterpart. Normalise them to the canonical IPv4 prefix before
	// indexing so feed IOC and observed traffic are evaluated symmetrically
	// (F-17 / CHAIN-015).
	prefix, ok := NormalizeThreatPrefix(prefix)
	if !ok {
		return "", false
	}
	// FIND-010: a /1 supernet (or any prefix broader than the documented
	// minimum) can cover loopback/private/metadata networks while its base
	// address looks public. Overlap, not just the base address, decides.
	if ThreatPrefixTooBroad(prefix) || ThreatPrefixTouchesReserved(prefix) {
		return "", false
	}
	addr := prefix.Addr()
	// 4. Anti-Poisoning: Ausschluss von Loopback, RFC 1918, Multicast, Link-Local, Cloud-Metadata, 0.0.0.0
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return "", false
	}
	if IsCloudMetadataNetip(addr) {
		return "", false
	}

	return prefix.String(), true
}
