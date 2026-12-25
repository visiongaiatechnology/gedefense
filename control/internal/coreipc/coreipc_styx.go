// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ------------------------------------------------------------------ styx egress
//
// POINT 3 (docs/POINT3-EGRESS-BEACON.md, ABI-3): the privileged core owns the
// per-cgroup egress maps; the unprivileged control plane may only reach them
// through the authenticated VGT4 channel. Everything below is additive. A core
// that predates the STYX_* command family answers "ERR unknown command"; that
// maps onto the ErrStyxUnavailable sentinel so the caller can report the sensor
// as capability-missing instead of treating an old core as an XDR outage.

const (
	// maxStyxFlowEventsPerResponse mirrors the core's own batch ceiling (V6.2:
	// MAX_STYX_FLOW_EVENTS_PER_RESPONSE = 64, raised from 8 so one drain can clear
	// a burst). The control plane enforces the raised ceiling independently and
	// defensively: a buggy or hostile core must not be able to force unbounded
	// parsing work per poll.
	maxStyxFlowEventsPerResponse = 64
	// maxStyxFlowPayloadBytes bounds the text-wire payload before it is split
	// (V6.2: MAX_STYX_FLOW_PAYLOAD_BYTES = 16 KiB, raised from 2 KiB).
	maxStyxFlowPayloadBytes = 16 << 10
	// maxStyxFlowRecordBytes bounds one record before it is split into fields; the
	// fixed wire record is far below this, so an oversized record is corruption.
	maxStyxFlowRecordBytes = 512
)

// ErrStyxUnavailable marks the backwards-compatible answer of a core that does
// not implement the STYX_* command family yet. It is a capability fact, not an
// XDR degradation.
var ErrStyxUnavailable = errors.New("styx capability unavailable")

// StyxVersion negotiates the Styx ABI. A pre-STYX core yields ErrStyxUnavailable.
func (c *Client) StyxVersion() (string, error) {
	version, err := c.styxCommand("STYX_VERSION")
	if err != nil {
		return "", err
	}
	if version != "styx-v1" {
		return "", fmt.Errorf("core returned unsupported styx version %q", version)
	}
	return version, nil
}

// StyxGlobal applies the host-wide default mode (0..2) and flags.
func (c *Client) StyxGlobal(mode, flags uint8) error {
	if mode > 2 {
		return errors.New("styx global mode is out of range")
	}
	return c.styxExpect("applied", "STYX_GLOBAL",
		strconv.FormatUint(uint64(mode), 10), strconv.FormatUint(uint64(flags), 10))
}

// StyxModeSet applies a per-cgroup mode (0..2) and flags.
func (c *Client) StyxModeSet(cgroupID uint64, mode, flags uint8) error {
	if cgroupID == 0 {
		return errors.New("styx mode cgroup id is invalid")
	}
	if mode > 2 {
		return errors.New("styx mode is out of range")
	}
	return c.styxExpect("applied", "STYX_MODE_SET", strconv.FormatUint(cgroupID, 10),
		strconv.FormatUint(uint64(mode), 10), strconv.FormatUint(uint64(flags), 10))
}

// StyxFlowEvents drains one bounded batch of aggregated flow events. The second
// return value is the core's saturating ring-drop delta since the last poll; a
// positive value is a visibility loss, never a silent success.
func (c *Client) StyxFlowEvents() ([]CoreStyxFlowEvent, uint64, error) {
	response, err := c.styxCommand("STYX_FLOW_EVENTS")
	if err != nil {
		return nil, 0, err
	}
	return parseCoreStyxFlowEvents(response)
}

// parseCoreStyxFlowEvents decodes the §3.3 text wire. It is all-or-nothing: one
// malformed record rejects the whole batch so the caller never acts on a
// partially parsed aggregate. It never panics.
func parseCoreStyxFlowEvents(response string) ([]CoreStyxFlowEvent, uint64, error) {
	if len(response) > maxStyxFlowPayloadBytes {
		return nil, 0, errors.New("core returned an oversized styx flow batch")
	}
	if response == "empty" {
		return nil, 0, nil
	}
	if strings.TrimSpace(response) != response || strings.IndexByte(response, 0) >= 0 {
		return nil, 0, errors.New("core returned a malformed styx flow batch")
	}
	droppedText, recordsText, ok := strings.Cut(response, "|")
	if !ok {
		return nil, 0, errors.New("core returned a malformed styx flow batch")
	}
	dropped, err := parseStyxUint(droppedText, 64)
	if err != nil {
		return nil, 0, errors.New("core returned an invalid styx flow drop counter")
	}
	if recordsText == "" {
		return nil, dropped, nil
	}
	records := strings.Split(recordsText, ",")
	if len(records) > maxStyxFlowEventsPerResponse {
		return nil, 0, errors.New("core returned too many styx flow events")
	}
	events := make([]CoreStyxFlowEvent, 0, len(records))
	for _, record := range records {
		if len(record) == 0 || len(record) > maxStyxFlowRecordBytes {
			return nil, 0, errors.New("core returned an oversized or empty styx flow record")
		}
		event, err := parseCoreStyxFlowEvent(record)
		if err != nil {
			return nil, 0, err
		}
		events = append(events, event)
	}
	return events, dropped, nil
}
