// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

import (
	"net/netip"
	"strings"
)

// ParseAllowlistPrefixes turns operator allowlist entries (bare IPs or CIDRs)
// into the prefixes the beacon detector ignores as trusted management/defense
// peers. Empty entries are skipped, CIDRs are masked to their network address,
// a bare address becomes a single-host prefix, and malformed entries are
// skipped: settings validation owns rejecting bad operator input. The semantics
// are identical to the historical root helper.
func ParseAllowlistPrefixes(entries []string) []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(entries))
	for _, raw := range entries {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(trimmed); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		} else if addr, addrErr := netip.ParseAddr(trimmed); addrErr == nil {
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}
