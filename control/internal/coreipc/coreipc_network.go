// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type CoreIngressEvent struct {
	Family       uint8
	Protocol     uint8
	TCPFlags     uint8
	AttemptCount uint8
	SrcPort      uint16
	DstPort      uint16
	Packets      uint32
	Bytes        uint32
	SYNCount     uint32
	ACKCount     uint32
	WindowEpoch  uint64
	Source       net.IP
	Destination  net.IP
}

type CoreIngressHealth struct {
	EventsEmitted       uint64
	RingDrops           uint64
	TrackInsertFailures uint64
	// P1 (CVE-2026-139281 mitigation): frames the IPv6 guard dropped before the
	// kernel's stateful conntrack path saw them. Additive wire fields; an older
	// core reports zero/absent and the parser stays compatible.
	IPv6FragmentDrops  uint64
	IPv6ExtHeaderDrops uint64
	// Mode names the hook that is actually enforcing ingress: "native" for XDP in the
	// driver path, "generic" for XDP in the generic path, and "tc-ingress" when neither
	// was available and the kernel enforces at the traffic-control layer instead. The
	// core decides this at attach time and it is the only honest answer to whether this
	// host's hardware is doing the work.
	//
	// Empty means the core is older than the field, which is reported as unknown rather
	// than assumed to be native.
	Mode string
}

type CoreEgressDropEvent struct {
	PID         int
	UID         uint32
	Family      uint8
	Protocol    uint8
	Destination net.IP
	Comm        string
}

// SyncCoreAllowlist applies the management allowlist through the authenticated
// core channel. The root compatibility wrapper passes the *Client unchanged.
func SyncCoreAllowlist(core *Client, targets []string) error {
	if core == nil {
		return errors.New("core client is unavailable")
	}
	if len(targets) == 0 {
		return errors.New("management allowlist is empty")
	}
	for _, target := range targets {
		if err := core.AllowAdd(target); err != nil {
			return fmt.Errorf("allowlist synchronization failed for %s: %w", target, err)
		}
	}
	return nil
}

func (c *Client) AllowAdd(target string) error {
	_, err := c.command("ALLOW_ADD", target)
	return err
}
func (c *Client) AllowDelete(target string) error {
	_, err := c.command("ALLOW_DEL", target)
	return err
}

func (c *Client) Ping() (string, error)      { return c.command("PING") }
func (c *Client) Add(target string) error    { _, err := c.command("ADD", target); return err }
func (c *Client) Delete(target string) error { _, err := c.command("DEL", target); return err }
func (c *Client) ContainAdd(target string) error {
	_, err := c.command("CONTAIN_ADD", target)
	return err
}
func (c *Client) ContainDelete(target string) error {
	_, err := c.command("CONTAIN_DEL", target)
	return err
}

// CoreActionDispatcher implementation
func (c *Client) BlockIP(ip string) error {
	return c.Add(ip)
}

func (c *Client) UnblockIP(ip string) error {
	return c.Delete(ip)
}

func (c *Client) IngressEvents() ([]CoreIngressEvent, error) {
	response, err := c.command("INGRESS_EVENTS")
	if err != nil {
		return nil, err
	}
	return parseCoreIngressEvents(response)
}

func (c *Client) IngressHealth() (CoreIngressHealth, error) {
	response, err := c.command("INGRESS_HEALTH")
	if err != nil {
		return CoreIngressHealth{}, err
	}
	return parseCoreIngressHealth(response)
}

func parseCoreIngressHealth(response string) (CoreIngressHealth, error) {
	fields := strings.Split(response, ":")
	// Three fields before the enforcement mode was reported, four after, six
	// after the IPv6 pre-conntrack guard counters. All widths are accepted so an
	// independently upgraded core and control plane never read a version
	// mismatch as a broken kernel. The mode is always field four when present.
	if len(fields) != 3 && len(fields) != 4 && len(fields) != 6 {
		return CoreIngressHealth{}, errors.New("core returned malformed ingress health")
	}
	emitted, err1 := strconv.ParseUint(fields[0], 10, 64)
	ringDrops, err2 := strconv.ParseUint(fields[1], 10, 64)
	trackFailures, err3 := strconv.ParseUint(fields[2], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return CoreIngressHealth{}, errors.New("core returned invalid ingress health counters")
	}
	mode := ""
	if len(fields) >= 4 {
		mode = normalizeIngressMode(fields[3])
	}
	fragmentDrops, extDrops := uint64(0), uint64(0)
	if len(fields) == 6 {
		var err4, err5 error
		fragmentDrops, err4 = strconv.ParseUint(fields[4], 10, 64)
		extDrops, err5 = strconv.ParseUint(fields[5], 10, 64)
		if err4 != nil || err5 != nil {
			return CoreIngressHealth{}, errors.New("core returned invalid IPv6 guard counters")
		}
	}
	return CoreIngressHealth{
		EventsEmitted: emitted, RingDrops: ringDrops, TrackInsertFailures: trackFailures,
		IPv6FragmentDrops: fragmentDrops, IPv6ExtHeaderDrops: extDrops,
		Mode: mode,
	}, nil
}

// normalizeIngressMode maps the core's own spelling onto the vocabulary the interface
// uses. An unrecognised value is preserved verbatim rather than dropped: if a future core
// reports a mode this build does not know, the operator should see it, not "unknown".
func normalizeIngressMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "native":
		return "NATIVE_XDP"
	case "generic":
		return "GENERIC_XDP"
	case "tc-ingress", "tc":
		return "TC_INGRESS"
	case "":
		return ""
	default:
		return strings.ToUpper(strings.TrimSpace(raw))
	}
}

func parseCoreIngressEvents(response string) ([]CoreIngressEvent, error) {
	if response == "empty" {
		return nil, nil
	}
	records := strings.Split(response, ",")
	if len(records) > maxCoreIngressEventsPerResponse {
		return nil, errors.New("core returned too many ingress events")
	}
	events := make([]CoreIngressEvent, 0, len(records))
	for _, record := range records {
		fields := strings.Split(record, ":")
		if len(fields) != 13 {
			return nil, errors.New("core returned malformed ingress event")
		}
		family64, familyErr := strconv.ParseUint(fields[0], 10, 8)
		protocol64, protocolErr := strconv.ParseUint(fields[1], 10, 8)
		flags64, flagsErr := strconv.ParseUint(fields[2], 10, 8)
		attempt64, attemptErr := strconv.ParseUint(fields[3], 10, 8)
		srcPort64, srcPortErr := strconv.ParseUint(fields[4], 10, 16)
		dstPort64, dstPortErr := strconv.ParseUint(fields[5], 10, 16)
		packets64, packetsErr := strconv.ParseUint(fields[6], 10, 32)
		bytes64, bytesErr := strconv.ParseUint(fields[7], 10, 32)
		syn64, synErr := strconv.ParseUint(fields[8], 10, 32)
		ack64, ackErr := strconv.ParseUint(fields[9], 10, 32)
		windowEpoch, epochErr := strconv.ParseUint(fields[10], 10, 64)
		source, sourceErr := hex.DecodeString(fields[11])
		destination, destinationErr := hex.DecodeString(fields[12])
		family := uint8(family64)
		expectedAddressBytes := 16
		if family == 4 {
			expectedAddressBytes = 4
		}
		if familyErr != nil || protocolErr != nil || flagsErr != nil || attemptErr != nil || srcPortErr != nil ||
			dstPortErr != nil || packetsErr != nil || bytesErr != nil || synErr != nil || ackErr != nil || epochErr != nil ||
			sourceErr != nil || destinationErr != nil || (family != 4 && family != 6) ||
			packets64 == 0 || syn64 > packets64 || ack64 > packets64 || attempt64 > packets64 ||
			(protocol64 == 6 && attempt64 != syn64) || windowEpoch == 0 || len(source) != expectedAddressBytes ||
			len(destination) != expectedAddressBytes {
			return nil, errors.New("core returned invalid ingress event fields")
		}
		srcIP := make(net.IP, len(source))
		dstIP := make(net.IP, len(destination))
		copy(srcIP, source)
		copy(dstIP, destination)
		events = append(events, CoreIngressEvent{
			Family: family, Protocol: uint8(protocol64), TCPFlags: uint8(flags64), AttemptCount: uint8(attempt64),
			SrcPort: uint16(srcPort64), DstPort: uint16(dstPort64),
			Packets: uint32(packets64), Bytes: uint32(bytes64), SYNCount: uint32(syn64), ACKCount: uint32(ack64),
			WindowEpoch: windowEpoch, Source: srcIP, Destination: dstIP,
		})
	}
	return events, nil
}

func parseCoreEgressDropEvents(response string) ([]CoreEgressDropEvent, error) {
	if response == "empty" {
		return nil, nil
	}
	records := strings.Split(response, ",")
	if len(records) > 24 {
		return nil, errors.New("core returned too many egress events")
	}
	events := make([]CoreEgressDropEvent, 0, len(records))
	for _, record := range records {
		fields := strings.Split(record, ":")
		if len(fields) != 6 {
			return nil, errors.New("core returned malformed egress event")
		}
		pid64, pidErr := strconv.ParseUint(fields[0], 10, 32)
		uid64, uidErr := strconv.ParseUint(fields[1], 10, 32)
		family64, familyErr := strconv.ParseUint(fields[2], 10, 8)
		protocol64, protocolErr := strconv.ParseUint(fields[3], 10, 8)
		address, addressErr := hex.DecodeString(fields[4])
		comm, commErr := hex.DecodeString(fields[5])
		family := uint8(family64)
		expectedAddressBytes := 16
		if family == 4 {
			expectedAddressBytes = 4
		}
		if pidErr != nil || uidErr != nil || familyErr != nil || protocolErr != nil ||
			addressErr != nil || commErr != nil || (family != 4 && family != 6) ||
			len(address) != expectedAddressBytes || len(comm) > 16 ||
			strings.ContainsRune(string(comm), '\x00') {
			return nil, errors.New("core returned invalid egress event fields")
		}
		destination := make(net.IP, len(address))
		copy(destination, address)
		events = append(events, CoreEgressDropEvent{
			PID:         int(pid64),
			UID:         uint32(uid64),
			Family:      family,
			Protocol:    uint8(protocol64),
			Destination: destination,
			Comm:        string(comm),
		})
	}
	return events, nil
}
