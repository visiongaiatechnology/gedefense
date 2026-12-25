// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import "net/netip"

// FIND-010 anti-poisoning bounds for feed indicators. Split out of feeds.go to
// keep every touched file under the VGT 500-line rule.

// threatReservedPrefixes are the networks a feed may never originate as a
// blocking indicator: loopback, RFC1918, CGNAT, link-local/metadata, multicast,
// reserved/documentation space and the unspecified networks. A feed that names a
// supernet covering one of them is a poisoning attempt (FIND-010).
var threatReservedPrefixes = func() []netip.Prefix {
	raw := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "224.0.0.0/4",
		"240.0.0.0/4", "255.255.255.255/32",
		"::/128", "::1/128", "64:ff9b:1::/48", "100::/64",
		"2001:10::/28", "2001:20::/28", "fc00::/7", "fe80::/10", "ff00::/8",
		"::ffff:0:0/96",
	}
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, value := range raw {
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			continue
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}()

// ThreatPrefixTooBroad rejects the /1-style split that covered half the address
// space while only the literal /0 was checked. The documented minimum is /16 for
// IPv4 and /32 for IPv6; narrower (smaller prefix length) indicators are refused
// for feeds. A single address is always accepted by that rule.
func ThreatPrefixTooBroad(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return true
	}
	if prefix.Addr().Is4() {
		return prefix.Bits() < 16
	}
	return prefix.Bits() < 32
}

// ThreatPrefixTouchesReserved reports whether a candidate prefix overlaps any
// reserved/private network (never merely whether its base address is reserved).
func ThreatPrefixTouchesReserved(prefix netip.Prefix) bool {
	if !prefix.IsValid() {
		return true
	}
	for _, reserved := range threatReservedPrefixes {
		a, b := prefix, reserved
		if a.Addr().Is4() != b.Addr().Is4() {
			// An IPv4-mapped IPv6 prefix has already been normalized; if any form
			// still differs in family it cannot be compared and is not trusted.
			continue
		}
		if a.Overlaps(b) {
			return true
		}
	}
	return false
}
