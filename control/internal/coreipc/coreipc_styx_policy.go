// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// CoreStyxFlowEvent mirrors one decoded STYX_FLOW_EVENTS record (ABI-1 §3.2,
// text wire §3.3). DstIP is normalised the way the kernel normalises it: an
// IPv4 destination is a 4-byte net.IP, an IPv6 destination 16 bytes.
type CoreStyxFlowEvent struct {
	CgroupID    uint64
	TimestampNS uint64
	TxBytes     uint64
	RxBytes     uint64
	PID         int
	UID         uint32
	DstIP       net.IP
	DstPort     uint16
	SrcPort     uint16
	Packets     uint32
	Family      uint8
	Proto       uint8
	Direction   uint8
	TCPFlags    uint8
	Verdict     uint8
	Comm        string
}

// CoreStyxFlowHealth mirrors the fixed six-counter STYX_FLOW_HEALTH payload.
type CoreStyxFlowHealth struct {
	Emitted           uint64
	RingDrops         uint64
	AggInsertFailures uint64
	ParseErrors       uint64
	DropsTotal        uint64
	PolicyDrops       uint64
}

// styxCommand issues one STYX_* command and classifies the backwards-compatible
// "unknown command" rejection as ErrStyxUnavailable.
func (c *Client) styxCommand(parts ...string) (string, error) {
	response, err := c.command(parts...)
	if err != nil {
		message := strings.ToLower(err.Error())
		if strings.Contains(message, "unknown command") || strings.Contains(message, "unsupported command") {
			return "", fmt.Errorf("%w: %v", ErrStyxUnavailable, err)
		}
		return "", err
	}
	return response, nil
}

// styxExpect issues a command and requires one exact OK payload from the core.
func (c *Client) styxExpect(expected string, parts ...string) error {
	response, err := c.styxCommand(parts...)
	if err != nil {
		return err
	}
	if response != expected {
		return fmt.Errorf("core returned unexpected styx state %q", response)
	}
	return nil
}

func validStyxFamily(family uint8) bool {
	return family == 4 || family == 6
}

// styxCanonicalCIDR validates one block/allow/resolver target the way the core
// does: family-correct, canonical (host bits zero), no whitespace or NUL, and
// never an IPv4-mapped IPv6 form (the kernel would have to unmap it, and a
// mismatch here is exactly the kind of bypass §6.3 documents).
func styxCanonicalCIDR(family uint8, cidr string) (string, error) {
	if !validStyxFamily(family) {
		return "", errors.New("styx family must be 4 or 6")
	}
	if cidr == "" || len(cidr) > 128 || strings.ContainsAny(cidr, " \t\r\n\x00") {
		return "", errors.New("styx cidr contains rejected characters")
	}
	var addr netip.Addr
	prefixBits := 128
	if family == 4 {
		prefixBits = 32
	}
	if strings.Contains(cidr, "/") {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return "", errors.New("styx cidr is not a valid prefix")
		}
		if prefix != prefix.Masked() {
			return "", errors.New("styx cidr is not canonical")
		}
		addr = prefix.Addr()
		prefixBits = prefix.Bits()
	} else {
		parsed, err := netip.ParseAddr(cidr)
		if err != nil {
			return "", errors.New("styx cidr is not a valid address")
		}
		addr = parsed
	}
	if addr.Is4In6() {
		return "", errors.New("styx cidr must not be an IPv4-mapped IPv6 address")
	}
	if family == 4 {
		if !addr.Is4() {
			return "", errors.New("styx cidr family mismatch")
		}
		if prefixBits < 4 || prefixBits > 32 {
			return "", errors.New("styx cidr prefix length out of range")
		}
	} else {
		if !addr.Is6() {
			return "", errors.New("styx cidr family mismatch")
		}
		if prefixBits < 8 || prefixBits > 128 {
			return "", errors.New("styx cidr prefix length out of range")
		}
	}
	if addr.IsUnspecified() {
		return "", errors.New("styx cidr is unspecified")
	}
	return netip.PrefixFrom(addr, prefixBits).String(), nil
}

// StyxCapabilities is the capability gate from §8.1: it reports the advertised
// version and ErrStyxUnavailable for a core without the command family.
func (c *Client) StyxCapabilities() (string, error) {
	return c.StyxVersion()
}

// StyxEpoch returns the 16-hex-character epoch that changes on every core start.
func (c *Client) StyxEpoch() (string, error) {
	epoch, err := c.styxCommand("STYX_EPOCH")
	if err != nil {
		return "", err
	}
	if len(epoch) != 16 || !validStyxHexText(epoch) {
		return "", errors.New("core returned an invalid styx epoch")
	}
	return strings.ToLower(epoch), nil
}

// StyxModeDel removes one per-cgroup mode entry (idempotent on the core).
func (c *Client) StyxModeDel(cgroupID uint64) error {
	if cgroupID == 0 {
		return errors.New("styx mode cgroup id is invalid")
	}
	return c.styxExpect("deleted", "STYX_MODE_DEL", strconv.FormatUint(cgroupID, 10))
}

func (c *Client) styxAllow(verb, expected string, family uint8, scope string, cgroupID uint64, cidr string, portLo, portHi uint16, protoMask uint8) error {
	canonical, err := styxCanonicalCIDR(family, cidr)
	if err != nil {
		return err
	}
	switch scope {
	case "cell":
		if cgroupID == 0 {
			return errors.New("styx cell scope requires a cgroup id")
		}
	case "global":
		if cgroupID != 0 {
			return errors.New("styx global scope must not carry a cgroup id")
		}
	default:
		return errors.New("styx scope must be cell or global")
	}
	if portLo > portHi {
		return errors.New("styx port range is inverted")
	}
	if protoMask > 3 {
		return errors.New("styx proto mask is out of range")
	}
	return c.styxExpect(expected, verb,
		strconv.FormatUint(uint64(family), 10), scope, strconv.FormatUint(cgroupID, 10), canonical,
		strconv.FormatUint(uint64(portLo), 10), strconv.FormatUint(uint64(portHi), 10),
		strconv.FormatUint(uint64(protoMask), 10))
}

// StyxAllowAdd adds one allowlist rule (cell or global scope).
func (c *Client) StyxAllowAdd(family uint8, scope string, cgroupID uint64, cidr string, portLo, portHi uint16, protoMask uint8) error {
	return c.styxAllow("STYX_ALLOW_ADD", "added", family, scope, cgroupID, cidr, portLo, portHi, protoMask)
}

// StyxAllowDel removes one allowlist rule.
func (c *Client) StyxAllowDel(family uint8, scope string, cgroupID uint64, cidr string, portLo, portHi uint16, protoMask uint8) error {
	return c.styxAllow("STYX_ALLOW_DEL", "deleted", family, scope, cgroupID, cidr, portLo, portHi, protoMask)
}

func (c *Client) styxCIDROp(verb, expected string, family uint8, cidr string) error {
	canonical, err := styxCanonicalCIDR(family, cidr)
	if err != nil {
		return err
	}
	return c.styxExpect(expected, verb, strconv.FormatUint(uint64(family), 10), canonical)
}

// StyxBlockAdd adds one mandatory-veto block target.
func (c *Client) StyxBlockAdd(family uint8, cidr string) error {
	return c.styxCIDROp("STYX_BLOCK_ADD", "added", family, cidr)
}

// StyxBlockDel removes one mandatory-veto block target.
func (c *Client) StyxBlockDel(family uint8, cidr string) error {
	return c.styxCIDROp("STYX_BLOCK_DEL", "deleted", family, cidr)
}

// StyxResolverAdd adds one DNS/DoT resolver target.
func (c *Client) StyxResolverAdd(family uint8, cidr string) error {
	return c.styxCIDROp("STYX_RESOLVER_ADD", "added", family, cidr)
}

// StyxResolverDel removes one DNS/DoT resolver target.
func (c *Client) StyxResolverDel(family uint8, cidr string) error {
	return c.styxCIDROp("STYX_RESOLVER_DEL", "deleted", family, cidr)
}

// StyxFlowHealth reports the six kernel-side flow counters.
func (c *Client) StyxFlowHealth() (CoreStyxFlowHealth, error) {
	response, err := c.styxCommand("STYX_FLOW_HEALTH")
	if err != nil {
		return CoreStyxFlowHealth{}, err
	}
	return parseCoreStyxFlowHealth(response)
}

func parseStyxUint(field string, bits int) (uint64, error) {
	if field == "" || len(field) > 20 {
		return 0, errors.New("core returned an empty or oversized styx counter")
	}
	for i := 0; i < len(field); i++ {
		if field[i] < '0' || field[i] > '9' {
			return 0, errors.New("core returned a non-decimal styx counter")
		}
	}
	value, err := strconv.ParseUint(field, 10, bits)
	if err != nil {
		return 0, errors.New("core returned an out-of-range styx counter")
	}
	return value, nil
}

func validStyxHexText(field string) bool {
	if len(field) == 0 || len(field)%2 != 0 {
		return false
	}
	for i := 0; i < len(field); i++ {
		character := field[i]
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') &&
			(character < 'A' || character > 'F') {
			return false
		}
	}
	return true
}

func decodeStyxHex(field string, maxBytes int) ([]byte, error) {
	if len(field) > maxBytes*2 || !validStyxHexText(field) {
		return nil, errors.New("core returned a malformed styx hex field")
	}
	decoded, err := hex.DecodeString(field)
	if err != nil || len(decoded) > maxBytes {
		return nil, errors.New("core returned a malformed styx hex field")
	}
	return decoded, nil
}

func parseCoreStyxFlowEvent(record string) (CoreStyxFlowEvent, error) {
	fields := strings.Split(record, ":")
	if len(fields) != 16 {
		return CoreStyxFlowEvent{}, errors.New("core returned a malformed styx flow event")
	}
	cgroupBytes, cgroupErr := decodeStyxHex(fields[0], 8)
	tsNS, tsErr := parseStyxUint(fields[1], 64)
	txBytes, txErr := parseStyxUint(fields[2], 64)
	rxBytes, rxErr := parseStyxUint(fields[3], 64)
	pid, pidErr := parseStyxUint(fields[4], 32)
	uid, uidErr := parseStyxUint(fields[5], 32)
	dstPort, dstPortErr := parseStyxUint(fields[7], 16)
	srcPort, srcPortErr := parseStyxUint(fields[8], 16)
	packets, packetsErr := parseStyxUint(fields[9], 32)
	family, familyErr := parseStyxUint(fields[10], 8)
	proto, protoErr := parseStyxUint(fields[11], 8)
	direction, directionErr := parseStyxUint(fields[12], 8)
	tcpFlags, tcpFlagsErr := parseStyxUint(fields[13], 8)
	verdict, verdictErr := parseStyxUint(fields[14], 8)
	if cgroupErr != nil || len(cgroupBytes) != 8 || tsErr != nil || txErr != nil || rxErr != nil ||
		pidErr != nil || uidErr != nil || dstPortErr != nil || srcPortErr != nil || packetsErr != nil ||
		familyErr != nil || protoErr != nil || directionErr != nil || tcpFlagsErr != nil || verdictErr != nil {
		return CoreStyxFlowEvent{}, errors.New("core returned invalid styx flow event fields")
	}
	if family != 4 && family != 6 {
		return CoreStyxFlowEvent{}, errors.New("core returned an invalid styx flow family")
	}
	if proto != 0 && proto != 6 && proto != 17 {
		return CoreStyxFlowEvent{}, errors.New("core returned an invalid styx flow protocol")
	}
	if direction != 1 && direction != 2 {
		return CoreStyxFlowEvent{}, errors.New("core returned an invalid styx flow direction")
	}
	if verdict > 5 || tsNS == 0 || packets == 0 {
		return CoreStyxFlowEvent{}, errors.New("core returned out-of-range styx flow counters")
	}
	// A kernel PID fits a signed 32-bit pid_t; a larger wire value is corruption,
	// not a process. Zero is accepted (a flow aggregate whose first packet had no
	// readable task context stays attributable by cgroup).
	if pid > 1<<31-1 {
		return CoreStyxFlowEvent{}, errors.New("core returned an out-of-range styx flow pid")
	}
	if proto == 0 && (dstPort != 0 || srcPort != 0) {
		return CoreStyxFlowEvent{}, errors.New("core returned styx ports for a neutral protocol")
	}
	if proto != 6 && tcpFlags != 0 {
		return CoreStyxFlowEvent{}, errors.New("core returned TCP flags for a non-TCP flow")
	}
	dstBytes, dstErr := decodeStyxHex(fields[6], 16)
	if dstErr != nil {
		return CoreStyxFlowEvent{}, errors.New("core returned a malformed styx flow destination")
	}
	// Canonical family address: 4 bytes for IPv4, 16 for IPv6. A 16-byte
	// "IPv4" record (e.g. an IPv4-mapped form) is rejected instead of un-mapped,
	// because the canonical form is part of the ABI contract.
	expectedAddressBytes := 16
	if family == 4 {
		expectedAddressBytes = 4
	}
	if len(dstBytes) != expectedAddressBytes {
		return CoreStyxFlowEvent{}, errors.New("core returned a non-canonical styx flow destination")
	}
	dstAddr, addrOK := netip.AddrFromSlice(dstBytes)
	if !addrOK || dstAddr.IsUnspecified() || (family == 4) != dstAddr.Is4() {
		return CoreStyxFlowEvent{}, errors.New("core returned an invalid styx flow destination")
	}
	var comm string
	if fields[15] != "" {
		commBytes, commErr := decodeStyxHex(fields[15], 16)
		if commErr != nil || len(commBytes) == 0 {
			return CoreStyxFlowEvent{}, errors.New("core returned an invalid styx flow comm")
		}
		for _, character := range commBytes {
			if character < 0x20 || character == 0x7f || character == ' ' {
				return CoreStyxFlowEvent{}, errors.New("core returned a styx flow comm with rejected characters")
			}
		}
		comm = string(commBytes)
	}
	return CoreStyxFlowEvent{
		CgroupID: uint64(cgroupBytes[0])<<56 | uint64(cgroupBytes[1])<<48 | uint64(cgroupBytes[2])<<40 | uint64(cgroupBytes[3])<<32 |
			uint64(cgroupBytes[4])<<24 | uint64(cgroupBytes[5])<<16 | uint64(cgroupBytes[6])<<8 | uint64(cgroupBytes[7]),
		TimestampNS: tsNS,
		TxBytes:     txBytes,
		RxBytes:     rxBytes,
		PID:         int(pid),
		UID:         uint32(uid),
		DstIP:       net.IP(dstAddr.AsSlice()),
		DstPort:     uint16(dstPort),
		SrcPort:     uint16(srcPort),
		Packets:     uint32(packets),
		Family:      uint8(family),
		Proto:       uint8(proto),
		Direction:   uint8(direction),
		TCPFlags:    uint8(tcpFlags),
		Verdict:     uint8(verdict),
		Comm:        comm,
	}, nil
}

func parseCoreStyxFlowHealth(response string) (CoreStyxFlowHealth, error) {
	if len(response) > 160 {
		return CoreStyxFlowHealth{}, errors.New("core returned an oversized styx flow health payload")
	}
	fields := strings.Split(response, ":")
	if len(fields) != 6 {
		return CoreStyxFlowHealth{}, errors.New("core returned malformed styx flow health")
	}
	values := make([]uint64, len(fields))
	for i, field := range fields {
		value, err := parseStyxUint(field, 64)
		if err != nil {
			return CoreStyxFlowHealth{}, errors.New("core returned invalid styx flow health counters")
		}
		values[i] = value
	}
	return CoreStyxFlowHealth{
		Emitted:           values[0],
		RingDrops:         values[1],
		AggInsertFailures: values[2],
		ParseErrors:       values[3],
		DropsTotal:        values[4],
		PolicyDrops:       values[5],
	}, nil
}
