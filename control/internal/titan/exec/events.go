// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

// POINT 1 / P1-T5: the Titan exec-gate §3.3 event text wire parser and raw
// kernel comm decoder/sanitizer (moved out of control/titan_exec_events.go and
// control/xdr_lineage.go in Wave 4 / Titan S3). The XDR bridge remains in root
// control/titan_exec_events.go until the XDR domain block.

import (
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	// §3.3: one answer carries at most eight records and at most 2048 bytes. The
	// control plane enforces both independently: a buggy or hostile core must not
	// be able to force unbounded parsing work per poll.
	MaxEventsPerResponse  = 8
	MaxEventsPayloadBytes = 2048

	// §3.1 hook, action and reason values this control plane validates against.
	HookBprm uint8 = 1
	HookMmap uint8 = 2

	ActionAudit uint8 = 1
	ActionDeny  uint8 = 2

	ReasonNone          uint8 = 0
	ReasonUnlinked      uint8 = 1
	ReasonTmpfs         uint8 = 2
	ReasonMemfd         uint8 = 3
	ReasonNotAllowlist  uint8 = 4
	ReasonWX            uint8 = 5
	ReasonAnonNoJit     uint8 = 6
	ReasonReadFailure   uint8 = 7
	ReasonStateNotRdy   uint8 = 8
	ReasonCtimeMismatch uint8 = 9
	ReasonFSHard        uint8 = 10
	ReasonUntrustedPath uint8 = 11
	ReasonNonRootOwner  uint8 = 12
	ReasonWorldWritable uint8 = 13
	ReasonMax           uint8 = 13

	// PROT_EXEC from <linux/mman.h>; an anonymous executable mmap without the JIT
	// scope exception is the only null-identity mmap the producer can emit (§3.2).
	ProtExec uint32 = 0x4
)

// CoreTitanExecEvent mirrors one decoded §3.3 record. All numeric fields are
// kernel facts carried through unchanged; only Comm is text (the producer's
// NUL-truncated task name). It is never serialized directly: the API view type
// carries exactly these bounded fields.
type CoreTitanExecEvent struct {
	CgroupID   uint64
	TsNS       uint64
	Dev        uint32
	InodeMode  uint32
	Ino        uint64
	Generation uint32
	PID        uint32
	TGID       uint32
	UID        uint32
	GID        uint32
	Prot       uint32
	FFlags     uint32
	Hook       uint8
	Action     uint8
	Reason     uint8
	Flags      uint8
	Comm       string
}

// ParseCoreTitanExecEvents decodes the §3.3 text wire. It is all-or-nothing: one
// malformed record rejects the whole batch, so no caller can act on a partially
// parsed batch. It never panics and never returns partial state.
func ParseCoreTitanExecEvents(payload string) (events []CoreTitanExecEvent, dropped uint64, err error) {
	if len(payload) == 0 || len(payload) > MaxEventsPayloadBytes {
		return nil, 0, errors.New("core returned an empty or oversized titan exec event batch")
	}
	if payload == "empty" {
		return nil, 0, nil
	}
	// The record grammar has no whitespace and no NUL; accepting either would blur
	// the boundary between fields and let a hostile core smuggle separators.
	if strings.TrimSpace(payload) != payload || strings.ContainsAny(payload, "\x00\r\n\t ") {
		return nil, 0, errors.New("core returned a malformed titan exec event batch")
	}
	droppedText, recordsText, ok := strings.Cut(payload, "|")
	if !ok {
		return nil, 0, errors.New("core returned a malformed titan exec event batch")
	}
	dropped, err = parseDecimal(droppedText, 64)
	if err != nil {
		return nil, 0, errors.New("core returned an invalid titan exec drop counter")
	}
	if recordsText == "" {
		// <dropped>| is the loss-only shape. Zero drops without a record is not a
		// producer output ("empty" is) and is rejected instead of repaired.
		if dropped == 0 {
			return nil, 0, errors.New("core returned a titan exec batch without records and without drops")
		}
		return nil, dropped, nil
	}
	records := strings.Split(recordsText, ",")
	if len(records) > MaxEventsPerResponse {
		return nil, 0, errors.New("core returned too many titan exec events")
	}
	events = make([]CoreTitanExecEvent, 0, len(records))
	for _, record := range records {
		event, recordErr := ParseCoreTitanExecEvent(record)
		if recordErr != nil {
			return nil, 0, recordErr
		}
		events = append(events, event)
	}
	return events, dropped, nil
}

// ParseCoreTitanExecEvent decodes and validates one §3.3 record against the
// §3.2 reject matrix. Rejection is the only repair.
func ParseCoreTitanExecEvent(record string) (CoreTitanExecEvent, error) {
	malformed := errors.New("core returned a malformed titan exec event record")
	fields := strings.Split(record, ":")
	if len(fields) != 16 {
		return CoreTitanExecEvent{}, malformed
	}
	cgroupID, cgroupErr := parseDecimal(fields[0], 64)
	tsNS, tsErr := parseDecimal(fields[1], 64)
	dev, devErr := parseDecimal(fields[2], 32)
	inodeMode, modeErr := parseDecimal(fields[3], 32)
	ino, inoErr := parseDecimal(fields[4], 64)
	generation, generationErr := parseDecimal(fields[5], 32)
	pid, pidErr := parseDecimal(fields[6], 32)
	tgid, tgidErr := parseDecimal(fields[7], 32)
	uid, uidErr := parseDecimal(fields[8], 32)
	gid, gidErr := parseDecimal(fields[9], 32)
	prot, protErr := parseDecimal(fields[10], 32)
	fFlags, fFlagsErr := parseDecimal(fields[11], 32)
	hook, hookErr := parseDecimal(fields[12], 8)
	action, actionErr := parseDecimal(fields[13], 8)
	reason, reasonErr := parseDecimal(fields[14], 8)
	if cgroupErr != nil || tsErr != nil || devErr != nil || modeErr != nil || inoErr != nil ||
		generationErr != nil || pidErr != nil || tgidErr != nil || uidErr != nil || gidErr != nil ||
		protErr != nil || fFlagsErr != nil || hookErr != nil || actionErr != nil || reasonErr != nil {
		return CoreTitanExecEvent{}, errors.New("core returned invalid titan exec event fields")
	}
	comm, commErr := DecodeComm(fields[15])
	if commErr != nil {
		return CoreTitanExecEvent{}, commErr
	}
	event := CoreTitanExecEvent{
		CgroupID: cgroupID, TsNS: tsNS, Dev: uint32(dev), InodeMode: uint32(inodeMode), Ino: ino,
		Generation: uint32(generation), PID: uint32(pid), TGID: uint32(tgid), UID: uint32(uid),
		GID: uint32(gid), Prot: uint32(prot), FFlags: uint32(fFlags), Hook: uint8(hook),
		Action: uint8(action), Reason: uint8(reason), Comm: comm,
	}
	if event.Hook != HookBprm && event.Hook != HookMmap {
		return CoreTitanExecEvent{}, errors.New("core returned an invalid titan exec hook")
	}
	if event.Action != ActionAudit && event.Action != ActionDeny {
		return CoreTitanExecEvent{}, errors.New("core returned an invalid titan exec action")
	}
	if event.Reason > ReasonMax {
		return CoreTitanExecEvent{}, errors.New("core returned an invalid titan exec reason")
	}
	if event.PID == 0 || event.TsNS == 0 {
		return CoreTitanExecEvent{}, errors.New("core returned a titan exec event without pid or timestamp")
	}
	// mmap events always carry the requested protection (§3.2); a zero value there
	// means the producer emitted an unusable record.
	if event.Hook == HookMmap && event.Prot == 0 {
		return CoreTitanExecEvent{}, errors.New("core returned an mmap event without a protection mask")
	}
	// A deny needs a ground the gate can name.
	if event.Action == ActionDeny &&
		(event.Reason == ReasonNone || event.Reason == ReasonReadFailure) {
		return CoreTitanExecEvent{}, errors.New("core returned a titan exec deny without a policy ground")
	}
	// A half-null identity is corruption; a fully null identity is only producible
	// for a read-failure audit or an anonymous executable mmap without JIT scope
	// (§3.2 identity exceptions). Everything else is rejected.
	if (event.Dev == 0) != (event.Ino == 0) {
		return CoreTitanExecEvent{}, errors.New("core returned a titan exec event with a half-null identity")
	}
	if event.Dev == 0 && event.Ino == 0 {
		readFailureAudit := event.Action == ActionAudit && event.Reason == ReasonReadFailure
		anonymousExecMmap := event.Hook == HookMmap && event.Reason == ReasonAnonNoJit &&
			event.Prot&ProtExec != 0
		if !readFailureAudit && !anonymousExecMmap {
			return CoreTitanExecEvent{}, errors.New("core returned a titan exec event with an identity the producer cannot emit")
		}
	}
	// The flags byte is carried through unchanged: Phase 1 defines bit0 (ctime
	// mismatch observed) and bit1 (scope snapshot), the producer owns the rest.
	// f_flags is Phase 1 reserved and never rejected for being 0 (§3.2).
	return event, nil
}

// parseDecimal accepts the canonical decimal shape only: digits, no sign, no
// leading zero (except for the value zero itself) and within the field width.
// The core's format! output is canonical, so a deviation is a protocol
// violation, not a number to repair.
func parseDecimal(field string, bits int) (uint64, error) {
	invalid := errors.New("core returned a non-canonical titan exec counter")
	if field == "" || len(field) > 20 {
		return 0, invalid
	}
	if len(field) > 1 && field[0] == '0' {
		return 0, invalid
	}
	for index := 0; index < len(field); index++ {
		if field[index] < '0' || field[index] > '9' {
			return 0, invalid
		}
	}
	value, err := strconv.ParseUint(field, 10, bits)
	if err != nil {
		return 0, invalid
	}
	return value, nil
}

// DecodeComm decodes the comm hex field. The kernel fills the task name from
// arbitrary process-controlled bytes (PR_SET_NAME allows anything but NUL, at
// most 15 bytes plus terminator), so this function accepts every hex sequence
// up to 16 bytes and only enforces the NUL-padding shape of §3.2. Rejecting the
// bytes would let one hostile comm record suppress a whole all-or-nothing batch;
// rendering is the sanitiser's job, not the parser's.
func DecodeComm(field string) (string, error) {
	invalid := errors.New("core returned an invalid titan exec comm")
	if len(field) > 2*16 || len(field)%2 != 0 {
		return "", invalid
	}
	if len(field) == 0 {
		return "", nil
	}
	decoded, err := hex.DecodeString(field)
	if err != nil || len(decoded) > 16 {
		return "", invalid
	}
	// Padding rule: after the first NUL only NUL bytes may follow. The text
	// producer truncates at the first NUL, so this only matters for a hostile or
	// future core that emits the raw fixed-size comm field.
	end := len(decoded)
	for index, character := range decoded {
		if character != 0 {
			continue
		}
		end = index
		for _, padding := range decoded[index:] {
			if padding != 0 {
				return "", errors.New("core returned a titan exec comm with non-zero padding")
			}
		}
		break
	}
	return SanitizeComm(decoded[:end]), nil
}

// SanitizeComm renders a raw kernel task name for operator surfaces.
// PR_SET_NAME lets a process choose arbitrary bytes, so the parser accepts them
// unconditionally (§3.2 comm contract); this renderer replaces every invalid or
// non-printable rune with '?' so the value can never forge a line or a field
// separator, while valid printable UTF-8 stays unchanged. It always terminates
// and never grows the value beyond its raw byte length.
func SanitizeComm(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	var builder strings.Builder
	builder.Grow(len(raw))
	for len(raw) > 0 {
		character, size := utf8.DecodeRune(raw)
		switch {
		case character == utf8.RuneError && size == 1:
			builder.WriteByte('?')
		case strconv.IsPrint(character):
			builder.WriteRune(character)
		default:
			builder.WriteByte('?')
		}
		raw = raw[size:]
	}
	return builder.String()
}
