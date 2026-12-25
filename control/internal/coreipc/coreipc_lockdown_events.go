// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"errors"
	"strings"
)

// parseCoreLockdownEvents decodes "empty" or
// "<dropped>|<seq:ts:source:reason:phase:outcome>,…" as an Alles-oder-Nichts
// batch: one malformed record rejects the whole answer and returns no partial
// state (§5, same contract as the StyX/Titan parsers).
func parseCoreLockdownEvents(payload string) ([]CoreLockdownEvent, uint64, error) {
	if payload == "empty" {
		return nil, 0, nil
	}
	if len(payload) == 0 || len(payload) > maxLockdownPayloadBytes {
		return nil, 0, errors.New("core returned an oversized lockdown event batch")
	}
	batch := strings.SplitN(payload, "|", 2)
	if len(batch) != 2 {
		return nil, 0, errors.New("core returned a malformed lockdown event batch")
	}
	dropped, err := parseStyxUint(batch[0], 64)
	if err != nil {
		return nil, 0, errors.New("core returned an invalid lockdown event drop counter")
	}
	if batch[1] == "" {
		return nil, dropped, nil
	}
	records := strings.Split(batch[1], ",")
	if len(records) > maxLockdownEventsPerResponse {
		return nil, 0, errors.New("core returned too many lockdown events")
	}
	events := make([]CoreLockdownEvent, 0, len(records))
	for _, record := range records {
		fields := strings.Split(record, ":")
		if len(fields) != 6 {
			return nil, 0, errors.New("core returned a malformed lockdown event")
		}
		values := make([]uint64, len(fields))
		for index, field := range fields {
			value, parseErr := parseStyxUint(field, 64)
			if parseErr != nil {
				return nil, 0, errors.New("core returned an invalid lockdown event field")
			}
			values[index] = value
		}
		if values[0] == 0 || values[1] == 0 {
			return nil, 0, errors.New("core returned a lockdown event without sequence or timestamp")
		}
		if values[2] < 1 || values[2] > 4 || values[3] < 1 || values[3] > 8 ||
			values[4] > 8 || values[5] < 1 || values[5] > 5 {
			return nil, 0, errors.New("core returned out-of-range lockdown event enums")
		}
		events = append(events, CoreLockdownEvent{
			Seq: values[0], Timestamp: values[1],
			Source: uint8(values[2]), Reason: uint8(values[3]), Phase: uint8(values[4]), Outcome: uint8(values[5]),
		})
	}
	return events, dropped, nil
}
