package parsercells

// STATUS: DIAMANT VGT SUPREME
// Code extracted from control package main (Welle 3A: internal/parsercells).
//
// POINT 2 / P2-T3: the all-or-nothing VGTGC2 wire payload codec of the parser-cell
// client (field lists, CELL_LIST row framing, field/state validators). Unknown,
// duplicate or missing fields and out-of-charset values are refused, never repaired.

import (
	"strconv"
	"strings"
)

// BuildPayload encodes key=value fields in order. An empty field list is the
// empty payload; duplicates, unknown characters or a field count above the hard
// bound are refused rather than repaired.
func BuildPayload(fields []string) (string, error) {
	if len(fields) == 0 {
		return "", nil
	}
	if len(fields) > MaxFields {
		return "", ProtocolError("payload carries too many fields")
	}
	parts := make([]string, 0, len(fields))
	for _, field := range fields {
		key, value, ok := strings.Cut(field, "=")
		if !ok || !PayloadKeyValid(key) || !PayloadValueValid(value) {
			return "", ProtocolError("payload field is not wire-safe")
		}
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, FieldSep), nil
}

// ParsePayload decodes one payload against an exact ordered key list. Every
// requested key must appear exactly once; unknown, duplicate, missing or
// out-of-charset fields fail closed.
func ParsePayload(raw []byte, keys ...string) ([]string, error) {
	if len(raw) > ResponseMaxBytes {
		return nil, ProtocolError("payload exceeds the response bound")
	}
	if len(raw) == 0 {
		if len(keys) != 0 {
			return nil, ProtocolError("empty payload for a command that requires fields")
		}
		return nil, nil
	}
	allowed := make(map[string]int, len(keys))
	for index, key := range keys {
		allowed[key] = index
	}
	parts := strings.Split(string(raw), FieldSep)
	if len(parts) > MaxFields {
		return nil, ProtocolError("payload carries too many fields")
	}
	values := make([]string, len(keys))
	seen := make([]bool, len(keys))
	for _, part := range parts {
		key, value, ok := strings.Cut(part, "=")
		if !ok || !PayloadKeyValid(key) || !PayloadValueValid(value) {
			return nil, ProtocolError("malformed payload field")
		}
		index, allowedKey := allowed[key]
		if !allowedKey {
			return nil, ProtocolError("unknown payload field")
		}
		if seen[index] {
			return nil, ProtocolError("duplicate payload field")
		}
		seen[index] = true
		values[index] = value
	}
	for _, present := range seen {
		if !present {
			return nil, ProtocolError("missing payload field")
		}
	}
	return values, nil
}

// ParseList decodes a CELL_LIST answer: a `count=<n>` header line followed by
// exactly n bounded row lines. The count must match the delivered rows and each
// row is validated all-or-nothing.
func ParseList(raw []byte) ([]Remote, error) {
	text := strings.TrimSuffix(string(raw), "\n")
	if text == "" || strings.Contains(text, "\n\n") || len(text) > ResponseMaxBytes {
		return nil, ProtocolError("malformed list framing")
	}
	lines := strings.Split(text, "\n")
	countFields, err := ParsePayload([]byte(lines[0]), "count")
	if err != nil {
		return nil, err
	}
	count, err := uintField(countFields, 0, MaxListCells)
	if err != nil || int(count) != len(lines)-1 {
		return nil, ProtocolError("list count does not match the delivered rows")
	}
	out := make([]Remote, 0, count)
	for _, line := range lines[1:] {
		fields, err := ParsePayload([]byte(line), "uuid", "generation", "cgroup_id", "profile", "state", "expires_at", "pid", "export_size")
		if err != nil {
			return nil, err
		}
		var row Remote
		if row.UUID, err = hexField(fields, 0, 32); err != nil {
			return nil, err
		}
		if row.Generation, err = uintField(fields, 1, 1<<32); err != nil || row.Generation == 0 {
			return nil, ProtocolError("invalid generation in list row")
		}
		if row.CgroupID, err = uintField(fields, 2, 1<<63); err != nil || row.CgroupID == 0 {
			return nil, ProtocolError("invalid cgroup id in list row")
		}
		row.Profile = fields[3]
		if row.Profile != "" && !ProfileValid(row.Profile) {
			return nil, ProtocolError("invalid profile in list row")
		}
		row.State = fields[4]
		if !StateValid(row.State) {
			return nil, ProtocolError("invalid state in list row")
		}
		expiresAt, err := intField(fields, 5, 1<<62)
		if err != nil {
			return nil, err
		}
		pid, err := intField(fields, 6, 1<<22)
		if err != nil {
			return nil, err
		}
		exportSize, err := intField(fields, 7, MaxExportBytesCap)
		if err != nil {
			return nil, err
		}
		row.ExpiresAt, row.PID, row.ExportSize = int64(expiresAt), pid, int64(exportSize)
		out = append(out, row)
	}
	return out, nil
}

// PayloadKeyValid accepts the documented lower_snake_case field keys (max 32
// bytes, no leading digit, no separators).
func PayloadKeyValid(key string) bool {
	if key == "" || len(key) > 32 {
		return false
	}
	for index, character := range key {
		allowed := character == '_' || (character >= 'a' && character <= 'z')
		if index > 0 {
			allowed = allowed || (character >= '0' && character <= '9')
		}
		if !allowed {
			return false
		}
	}
	return true
}

// PayloadValueValid accepts the closed wire charset (letters, digits and
// . _ : / + - ,) up to 4096 bytes. The comma is needed only for the documented
// `profiles=<csv-ids>` capability field; the field separator is 0x1f, never a
// comma, so it cannot inject a field.
func PayloadValueValid(value string) bool {
	if len(value) > MaxValueBytes {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == ':', character == '/', character == '+', character == '-':
		case character == ',':
		default:
			return false
		}
	}
	return true
}

// Token sanitises an operator-supplied correlation string (burn reason,
// evidence id) into the payload charset. It is correlation only: no path, no
// argv, bounded to ErrorMaxBytes.
func Token(value string) string {
	if value == "" {
		return "-"
	}
	converted := make([]byte, 0, len(value))
	for index := 0; index < len(value) && len(converted) < ErrorMaxBytes; index++ {
		character := value[index]
		switch {
		case character >= 'a' && character <= 'z', character >= 'A' && character <= 'Z',
			character >= '0' && character <= '9', character == '.', character == '_',
			character == ':', character == '/', character == '+', character == '-':
			converted = append(converted, character)
		default:
			converted = append(converted, '-')
		}
	}
	if len(converted) == 0 {
		return "-"
	}
	return string(converted)
}

// StateValid reports whether state belongs to the closed helper/cell state
// vocabulary.
func StateValid(state string) bool {
	switch state {
	case "ok", "degraded", "requested", "spawned", "isolated", "expiring", "burning", "burned", "failed":
		return true
	}
	return false
}

// ProfileValid reports whether profile is a protocol-safe parser-cell profile id
// (non-empty, at most MaxProfileIDBytes, letters, digits, '.', '_' or '-' only).
// It mirrors config.ParserCellProfileValid because this package is stdlib-only;
// the root contract test locks both copies together. The same check gates
// startup config and live payloads.
func ProfileValid(profile string) bool {
	if profile == "" || len(profile) > MaxProfileIDBytes {
		return false
	}
	for _, character := range profile {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case character == '.', character == '_', character == '-':
		default:
			return false
		}
	}
	return true
}

// ProfileList decodes the comma-separated capability profile csv. An empty csv
// is the honest empty list; too many or invalid ids fail closed.
func ProfileList(csv string) ([]string, error) {
	if csv == "" {
		return []string{}, nil
	}
	profiles := strings.Split(csv, ",")
	if len(profiles) > MaxProfiles {
		return nil, ProtocolError("helper advertises too many profiles")
	}
	for _, profile := range profiles {
		if !ProfileValid(profile) {
			return nil, ProtocolError("helper advertises an invalid profile id")
		}
	}
	return profiles, nil
}

func uintField(fields []string, index int, max uint64) (uint64, error) {
	value, err := strconv.ParseUint(fields[index], 10, 64)
	if err != nil || value > max {
		return 0, ProtocolError("invalid numeric field")
	}
	return value, nil
}

func intField(fields []string, index, max int) (int, error) {
	value, err := uintField(fields, index, uint64(max))
	return int(value), err
}

func boolField(fields []string, index int) (bool, error) {
	switch fields[index] {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, ProtocolError("invalid boolean field")
}

func hexField(fields []string, index, length int) (string, error) {
	value := fields[index]
	if len(value) != length || strings.ToLower(value) != value {
		return "", ProtocolError("invalid hex field")
	}
	for _, character := range value {
		if !(character >= '0' && character <= '9') && !(character >= 'a' && character <= 'f') {
			return "", ProtocolError("invalid lowercase hex field")
		}
	}
	return value, nil
}
