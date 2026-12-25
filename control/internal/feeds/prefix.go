// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import "net/netip"

// NormalizeThreatPrefix converts an IPv4-mapped IPv6 prefix into the equivalent
// canonical IPv4 prefix and masks the result. A mapped prefix shorter than /96
// has no IPv4 equivalent and is rejected rather than stored as an inert form.
func NormalizeThreatPrefix(prefix netip.Prefix) (netip.Prefix, bool) {
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	addr := prefix.Addr()
	bits := prefix.Bits()
	if addr.Is4In6() {
		if bits < 96 {
			return netip.Prefix{}, false
		}
		bits -= 96
		addr = addr.Unmap()
		if !addr.Is4() || bits < 0 || bits > 32 {
			return netip.Prefix{}, false
		}
	}
	prefix = netip.PrefixFrom(addr, bits).Masked()
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}
	return prefix, true
}
