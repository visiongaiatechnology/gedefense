// STATUS: DIAMANT VGT SUPREME
//
// GF-004 (Welle 7): hard host self-IP guard.
//
// The automatic containment paths (Kinetic ExecuteDecision, XDR remote
// quarantine and the automatic XDR ResponseEngine IP containment) must never
// ban one of the host's own interface addresses or loopback. The guard is
// evaluated before every block mutation in those paths, is fail-closed when the
// local address set cannot be established, and records a dedicated
// KINETIC.SELF_BAN_PREVENTED audit event instead of mutating state or kernel.
//
// Manual operator blocks (POST /api/v1/blocks) do not use these paths and are
// deliberately not touched.
package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
)

const (
	selfBanPreventedKind   = "KINETIC.SELF_BAN_PREVENTED"
	selfBanPreventedAction = "self_ban_prevented"
	selfBanSourceKinetic   = kinetic.SelfBanSourceKinetic
	selfBanSourceXDR       = "xdr"
	selfBanMaxRuleBytes    = 256
	selfBanMaxMessageBytes = 1024
)

// ErrSelfBanPrevented is returned by every automatic containment path after the
// host self-IP guard refused the target. The canonical sentinel is defined in
// internal/kinetic; this root alias keeps errors.Is identity across the root
// guard, the migrated response engine, the XDR correlator and the policy
// ResponseEngine. It is an expected safety suppression, not a failed response:
// callers must not treat it as a failure or retry it.
var ErrSelfBanPrevented = kinetic.ErrSelfBanPrevented

// selfIPAddrSource is the host address enumeration used by the guard.
// Production always uses net.InterfaceAddrs; tests replace it through
// withSelfIPAddrsForTest (see self_ip_guard_test.go) to pin deterministic
// local addresses or to simulate an enumeration failure.
var (
	selfIPAddrSourceMu sync.RWMutex
	selfIPAddrSource   = net.InterfaceAddrs
)

func currentSelfIPAddrSource() func() ([]net.Addr, error) {
	selfIPAddrSourceMu.RLock()
	source := selfIPAddrSource
	selfIPAddrSourceMu.RUnlock()
	return source
}

// selfIPAlwaysProtectedNets are loopback ranges that can never be automatic
// ban targets even when the OS address table does not list them (for example
// 127.0.0.2, which is usually not assigned to an interface).
var selfIPAlwaysProtectedNets = mustSelfIPNets("127.0.0.0/8", "::1/128")

func mustSelfIPNets(cidrs ...string) []*net.IPNet {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, network, err := net.ParseCIDR(cidr)
		if err != nil || network == nil {
			panic("self_ip_guard: invalid built-in CIDR " + cidr)
		}
		nets = append(nets, network)
	}
	return nets
}

// canonicalSelfIP returns the canonical 4-byte (IPv4) or 16-byte (IPv6) form so
// IPv4-mapped IPv6 forms from any source compare equal to their IPv4 form.
func canonicalSelfIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	if v16 := ip.To16(); v16 != nil {
		return v16
	}
	return nil
}

// localHostSelfIPs collects every address currently assigned to a local network
// interface (IPv4 + IPv6) plus loopback. The enumeration is deliberately not
// cached: an interface or address change must take effect for the next
// automatic decision. A nil error plus a non-empty slice is the only state in
// which the guard can positively clear a target; an error (or an empty /
// unparsable enumeration result) means "unknown" and every caller must fail
// closed, i.e. not ban.
func localHostSelfIPs() ([]net.IP, error) {
	source := currentSelfIPAddrSource()
	if source == nil {
		return nil, errors.New("host interface address source is unavailable")
	}
	addrs, err := source()
	if err != nil {
		return nil, fmt.Errorf("host interface address enumeration failed: %w", err)
	}
	if len(addrs) == 0 {
		return nil, errors.New("host interface address enumeration returned no addresses")
	}
	ips := make([]net.IP, 0, len(addrs)+2)
	seen := make(map[string]struct{}, len(addrs)+2)
	add := func(ip net.IP) {
		canonical := canonicalSelfIP(ip)
		if canonical == nil {
			return
		}
		key := canonical.String()
		if _, duplicate := seen[key]; duplicate {
			return
		}
		seen[key] = struct{}{}
		ips = append(ips, canonical)
	}
	for _, raw := range addrs {
		switch addr := raw.(type) {
		case *net.IPNet:
			if addr != nil {
				add(addr.IP)
			}
		case *net.IPAddr:
			if addr != nil {
				add(addr.IP)
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("host interface address enumeration returned no usable IP addresses")
	}
	// Loopback is always a host-self address, even if a platform address table
	// omitted it. The full 127.0.0.0/8 and ::1/128 ranges are enforced by
	// selfIPAlwaysProtectedNets.
	add(net.ParseIP("127.0.0.1"))
	add(net.ParseIP("::1"))
	return ips, nil
}

// selfIPTargetMatch evaluates one target against an already collected local
// address set. It accepts a literal IP or a CIDR in any textual form and
// reports the matched own address (or loopback network) for the audit message.
// A parse error is returned as an error so callers fail closed.
func selfIPTargetMatch(target string, localIPs []net.IP) (bool, string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return false, "", errors.New("target is empty")
	}
	var targetIP net.IP
	var targetNet *net.IPNet
	if ip := net.ParseIP(trimmed); ip != nil {
		targetIP = canonicalSelfIP(ip)
		if targetIP == nil {
			return false, "", fmt.Errorf("target %q is not a usable IP address", target)
		}
	} else {
		_, network, err := net.ParseCIDR(trimmed)
		if err != nil || network == nil {
			return false, "", fmt.Errorf("target %q is neither an IP address nor a CIDR", target)
		}
		targetNet = unmapSelfIPNet(network)
	}
	for _, loopback := range selfIPAlwaysProtectedNets {
		if targetNet != nil {
			// The target CIDR contains a loopback address, or is itself a
			// subnet of a loopback network.
			if targetNet.Contains(loopback.IP) || loopback.Contains(targetNet.IP) {
				return true, loopback.String(), nil
			}
			continue
		}
		if loopback.Contains(targetIP) {
			return true, loopback.String(), nil
		}
	}
	for _, local := range localIPs {
		canonical := canonicalSelfIP(local)
		if canonical == nil {
			continue
		}
		if targetNet != nil {
			if targetNet.Contains(canonical) {
				return true, canonical.String(), nil
			}
			continue
		}
		if canonical.Equal(targetIP) {
			return true, canonical.String(), nil
		}
	}
	return false, "", nil
}

// unmapSelfIPNet converts an IPv4-mapped IPv6 CIDR (::ffff:a.b.c.d/n with
// n >= 96) to its IPv4 equivalent so it cannot bypass comparison against a
// canonical 4-byte local IPv4 address. All other networks are returned
// unchanged.
func unmapSelfIPNet(network *net.IPNet) *net.IPNet {
	if network == nil {
		return nil
	}
	ones, bits := network.Mask.Size()
	if bits != 128 || ones < 96 {
		return network
	}
	v4 := network.IP.To4()
	if v4 == nil {
		return network
	}
	return &net.IPNet{IP: v4, Mask: net.CIDRMask(ones-96, 32)}
}

// selfIPGuardMatch is the single decision helper for the hard host self-IP
// guard. It collects the current local addresses and matches target against
// them (literal IP or CIDR, IPv4 or IPv6, including loopback).
//
// Return contract (stable; also reused by the startup self-heal):
//   - self=true, err=nil: target overlaps a host-self address or loopback.
//   - self=false, err=nil: target is unrelated to this host.
//   - err!=nil: the local address set could not be established, or the target
//     could not be parsed. Callers must fail closed: no automatic ban and no
//     automatic deletion of persisted blocks.
func selfIPGuardMatch(target string) (bool, string, error) {
	localIPs, err := localHostSelfIPs()
	if err != nil {
		return false, "", err
	}
	return selfIPTargetMatch(target, localIPs)
}

// recordSelfBanPrevented emits the dedicated GF-004 audit event and evidence
// record for one prevented automatic ban. It only appends to the evidence
// ledger and the in-memory event ring (never to the block table or the kernel),
// so it cannot recurse into any containment path and never creates a ban.
func (s *State) recordSelfBanPrevented(target, ruleID, source, detail string, now time.Time) {
	if s == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	target = strings.TrimSpace(target)
	ruleID = strings.TrimSpace(ruleID)
	if ruleID == "" {
		ruleID = "unknown"
	}
	if len(ruleID) > selfBanMaxRuleBytes {
		ruleID = ruleID[:selfBanMaxRuleBytes]
	}
	source = strings.TrimSpace(source)
	if source == "" {
		source = "unknown"
	}
	detail = strings.TrimSpace(detail)
	message := fmt.Sprintf("Host self-IP guard prevented automatic ban: target=%s rule=%s source=%s time=%s; %s",
		target, ruleID, source, now.Format(time.RFC3339), detail)
	if len(message) > selfBanMaxMessageBytes {
		message = message[:selfBanMaxMessageBytes]
	}
	record := EvidenceRecord{
		ID: randomID(), Time: now, Severity: "high", Kind: selfBanPreventedKind,
		Source: source, Message: message, Target: target,
		RuleID: ruleID, Action: selfBanPreventedAction,
	}
	_ = s.RecordEvidence(record)
	event := Event{
		ID: record.ID, Time: record.Time, Severity: record.Severity,
		Kind: record.Kind, Source: record.Source, Message: record.Message, Target: record.Target,
	}
	s.mu.Lock()
	s.events = append(s.events, event)
	if s.eventCap > 0 && len(s.events) > s.eventCap {
		s.events = append([]Event(nil), s.events[len(s.events)-s.eventCap:]...)
	}
	subscribers := make([]chan Event, 0, len(s.subscribers))
	for ch := range s.subscribers {
		subscribers = append(subscribers, ch)
	}
	s.mu.Unlock()
	for _, ch := range subscribers {
		select {
		case ch <- event:
		default:
		}
	}
}
