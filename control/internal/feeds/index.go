// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
)

// ComputeFingerprint returns the deterministic SHA-256 digest of a deduplicated
// indicator set. The empty set has the all-zero digest; input order does not
// influence the result.
func ComputeFingerprint(items []string) string {
	if len(items) == 0 {
		return "0000000000000000000000000000000000000000000000000000000000000000"
	}
	sorted := append([]string(nil), items...)
	sort.Strings(sorted)
	hasher := sha256.New()
	for _, item := range sorted {
		hasher.Write([]byte(item))
		hasher.Write([]byte{'\n'})
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

type ThreatIndex struct {
	mu          sync.RWMutex
	v4          map[int]map[[4]byte]struct{}
	v6          map[int]map[[16]byte]struct{}
	v4Lengths   []int
	v6Lengths   []int
	count       int
	generation  uint64
	fingerprint string
}

func NewThreatIndex() *ThreatIndex {
	return &ThreatIndex{
		v4:          make(map[int]map[[4]byte]struct{}),
		v6:          make(map[int]map[[16]byte]struct{}),
		fingerprint: "0000000000000000000000000000000000000000000000000000000000000000",
	}
}

// MaskIPv4 clears every host bit after prefix in ip.
func MaskIPv4(ip [4]byte, prefix int) [4]byte {
	for bit := prefix; bit < 32; bit++ {
		byteIndex := bit / 8
		bitIndex := uint(7 - bit%8)
		ip[byteIndex] &^= 1 << bitIndex
	}
	return ip
}

// MaskIPv6 clears every host bit after prefix in ip.
func MaskIPv6(ip [16]byte, prefix int) [16]byte {
	for bit := prefix; bit < 128; bit++ {
		byteIndex := bit / 8
		bitIndex := uint(7 - bit%8)
		ip[byteIndex] &^= 1 << bitIndex
	}
	return ip
}

func (t *ThreatIndex) Replace(items []string) {
	v4 := make(map[int]map[[4]byte]struct{})
	v6 := make(map[int]map[[16]byte]struct{})
	for _, raw := range items {
		parsedPrefix, err := netip.ParsePrefix(raw)
		if err != nil {
			continue
		}
		normalized, ok := NormalizeThreatPrefix(parsedPrefix)
		if !ok {
			continue
		}
		ones := normalized.Bits()
		addr := normalized.Addr()
		if addr.Is4() {
			var key [4]byte
			copy(key[:], addr.AsSlice())
			if v4[ones] == nil {
				v4[ones] = make(map[[4]byte]struct{})
			}
			v4[ones][key] = struct{}{}
			continue
		}
		var key [16]byte
		copy(key[:], addr.AsSlice())
		if v6[ones] == nil {
			v6[ones] = make(map[[16]byte]struct{})
		}
		v6[ones][key] = struct{}{}
	}
	v4Lengths := make([]int, 0, len(v4))
	v6Lengths := make([]int, 0, len(v6))
	count := 0
	for prefix, entries := range v4 {
		v4Lengths = append(v4Lengths, prefix)
		count += len(entries)
	}
	for prefix, entries := range v6 {
		v6Lengths = append(v6Lengths, prefix)
		count += len(entries)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(v4Lengths)))
	sort.Sort(sort.Reverse(sort.IntSlice(v6Lengths)))
	fp := ComputeFingerprint(items)

	t.mu.Lock()
	t.v4, t.v6 = v4, v6
	t.v4Lengths, t.v6Lengths = v4Lengths, v6Lengths
	t.count = count
	t.fingerprint = fp
	t.generation++
	t.mu.Unlock()
}

func (t *ThreatIndex) ContainsString(raw string) bool {
	parsedAddr, parseErr := netip.ParseAddr(strings.TrimSpace(raw))
	var ip net.IP
	if parseErr == nil {
		// Central unmap: an IPv4-mapped observation (::ffff:a.b.c.d) must match
		// the same indicators as the plain IPv4 event and the reverse direction
		// (F-17 / CHAIN-015).
		ip = net.IP(parsedAddr.Unmap().AsSlice())
	} else {
		ip = net.ParseIP(raw)
	}
	if ip == nil {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if four := ip.To4(); four != nil {
		var address [4]byte
		copy(address[:], four)
		for _, prefix := range t.v4Lengths {
			if _, ok := t.v4[prefix][MaskIPv4(address, prefix)]; ok {
				return true
			}
		}
		return false
	}
	sixteen := ip.To16()
	if sixteen == nil {
		return false
	}
	var address [16]byte
	copy(address[:], sixteen)
	for _, prefix := range t.v6Lengths {
		if _, ok := t.v6[prefix][MaskIPv6(address, prefix)]; ok {
			return true
		}
	}
	return false
}

func (t *ThreatIndex) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.count
}

func (t *ThreatIndex) Fingerprint() string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.fingerprint
}

func (t *ThreatIndex) Generation() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.generation
}
