// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package exec

import (
	"fmt"
	"strings"
	"testing"
)

func validEventRecord() []string {
	return []string{
		"12345", "1700000000000000000", "64768", "33188", "4242", "7",
		"321", "321", "1000", "1000", "0", "0", "1", "1", "0", "62617368",
	}
}

func mmapAuditEventRecord() []string {
	return []string{
		"99", "1700000001000000000", "64768", "33261", "77", "0",
		"4194000", "4194000", "0", "0", "5", "0", "2", "1", "5", "",
	}
}

func joinEventRecord(record []string) string { return strings.Join(record, ":") }

func eventBatch(records ...[]string) string {
	parts := make([]string, 0, len(records))
	for _, record := range records {
		parts = append(parts, joinEventRecord(record))
	}
	return "0|" + strings.Join(parts, ",")
}

func eventRecordWith(mutate func(fields []string)) string {
	fields := validEventRecord()
	mutate(fields)
	return "0|" + joinEventRecord(fields)
}

func TestParseCoreTitanExecEventsAcceptsValidWire(t *testing.T) {
	t.Parallel()
	events, dropped, err := ParseCoreTitanExecEvents(eventBatch(validEventRecord(), mmapAuditEventRecord()))
	if err != nil || dropped != 0 || len(events) != 2 {
		t.Fatalf("valid wire rejected: events=%d dropped=%d err=%v", len(events), dropped, err)
	}
	first := events[0]
	if first.CgroupID != 12345 || first.TsNS != 1700000000000000000 || first.Dev != 64768 ||
		first.InodeMode != 33188 || first.Ino != 4242 || first.Generation != 7 ||
		first.PID != 321 || first.TGID != 321 || first.UID != 1000 || first.GID != 1000 ||
		first.Prot != 0 || first.FFlags != 0 || first.Hook != HookBprm ||
		first.Action != ActionAudit || first.Reason != 0 || first.Comm != "bash" {
		t.Fatalf("decoded record does not match the wire: %+v", first)
	}
	second := events[1]
	if second.Hook != HookMmap || second.Action != ActionAudit || second.Prot != 5 ||
		second.Reason != ReasonWX || second.Comm != "" {
		t.Fatalf("decoded mmap record does not match the wire: %+v", second)
	}
	if droppedOnly, dropped, err := ParseCoreTitanExecEvents("3|"); err != nil || len(droppedOnly) != 0 || dropped != 3 {
		t.Fatalf("loss-only batch rejected: events=%d dropped=%d err=%v", len(droppedOnly), dropped, err)
	}
	if events, dropped, err := ParseCoreTitanExecEvents("empty"); err != nil || len(events) != 0 || dropped != 0 {
		t.Fatalf("empty batch rejected: %v", err)
	}
}

func TestParseCoreTitanExecEventsAcceptsIdentityExceptions(t *testing.T) {
	t.Parallel()
	readFailure := validEventRecord()
	readFailure[2], readFailure[4], readFailure[14] = "0", "0", "7" // dev, ino, reason READ_FAILURE
	if _, dropped, err := ParseCoreTitanExecEvents("0|" + joinEventRecord(readFailure)); err != nil || dropped != 0 {
		t.Fatalf("read-failure audit identity exception rejected: %v", err)
	}
	anonymous := mmapAuditEventRecord()
	anonymous[2], anonymous[4] = "0", "0" // no file, no inode
	anonymous[14] = "6"                   // ANON_NO_JIT
	if _, _, err := ParseCoreTitanExecEvents("0|" + joinEventRecord(anonymous)); err != nil {
		t.Fatalf("anonymous executable mmap identity exception rejected: %v", err)
	}
}

func TestParseCoreTitanExecEventsAcceptsRawKernelComm(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		hex  string
		want string
	}{
		{"non-UTF8 bytes", "fffe4142", "??AB"},
		{"control byte", "410a42", "A?B"},
		{"trailing NUL padding", "41420000", "AB"},
		{"space is printable", "57656220436f6e74656e74", "Web Content"},
		{"printable UTF-8", "c3a4", "ä"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			record := validEventRecord()
			record[15] = testCase.hex
			events, dropped, err := ParseCoreTitanExecEvents("0|" + joinEventRecord(record))
			if err != nil || dropped != 0 || len(events) != 1 {
				t.Fatalf("raw kernel comm rejected: events=%d dropped=%d err=%v", len(events), dropped, err)
			}
			if got := events[0].Comm; got != testCase.want {
				t.Fatalf("comm sanitised to %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestParseCoreTitanExecEventsRejectsHostileBatches(t *testing.T) {
	t.Parallel()
	nineRecords := make([]string, 0, 9)
	for index := 0; index < 9; index++ {
		record := validEventRecord()
		record[6] = "100" + string(rune('0'+index))
		nineRecords = append(nineRecords, joinEventRecord(record))
	}
	hugeComm := strings.Repeat("61", 17)
	cases := []struct {
		name    string
		payload string
	}{
		{"empty payload", ""},
		{"oversized payload", strings.Repeat("A", MaxEventsPayloadBytes+1)},
		{"missing separator", "0"},
		{"empty dropped counter", "|" + joinEventRecord(validEventRecord())},
		{"non-decimal dropped counter", "x|" + joinEventRecord(validEventRecord())},
		{"negative dropped counter", "-1|" + joinEventRecord(validEventRecord())},
		{"leading-zero dropped counter", "01|" + joinEventRecord(validEventRecord())},
		{"empty batch with zero drops", "0|"},
		{"trailing whitespace", "empty "},
		{"embedded NUL", "empty\x00"},
		{"nine records", "0|" + strings.Join(nineRecords, ",")},
		{"fifteen fields", "0|" + joinEventRecord(validEventRecord()[:15])},
		{"seventeen fields", "0|" + joinEventRecord(append(validEventRecord(), "1"))},
		{"non-decimal field", eventRecordWith(func(fields []string) { fields[0] = "1x" })},
		{"leading-zero field", eventRecordWith(func(fields []string) { fields[2] = "064768" })},
		{"out-of-range dev", eventRecordWith(func(fields []string) { fields[2] = "4294967296" })},
		{"invalid hook", eventRecordWith(func(fields []string) { fields[12] = "3" })},
		{"invalid action", eventRecordWith(func(fields []string) { fields[13] = "3" })},
		{"reason out of range", eventRecordWith(func(fields []string) { fields[14] = fmt.Sprintf("%d", ReasonMax+1) })},
		{"zero pid", eventRecordWith(func(fields []string) { fields[6] = "0" })},
		{"zero timestamp", eventRecordWith(func(fields []string) { fields[1] = "0" })},
		{"mmap without protection", "0|" + joinEventRecord(func() []string {
			record := mmapAuditEventRecord()
			record[10] = "0"
			return record
		}())},
		{"deny without ground", eventRecordWith(func(fields []string) { fields[13] = "2"; fields[14] = "0" })},
		{"deny as read failure", eventRecordWith(func(fields []string) { fields[13] = "2"; fields[14] = "7" })},
		{"half-null identity", eventRecordWith(func(fields []string) { fields[2] = "0" })},
		{"null identity outside exceptions", eventRecordWith(func(fields []string) {
			fields[2], fields[4], fields[14] = "0", "0", "2"
		})},
		{"non-zero comm padding", eventRecordWith(func(fields []string) { fields[15] = "410042" })},
		{"odd comm hex", eventRecordWith(func(fields []string) { fields[15] = "abc" })},
		{"non-hex comm", eventRecordWith(func(fields []string) { fields[15] = "zz" })},
		{"oversized comm", eventRecordWith(func(fields []string) { fields[15] = hugeComm })},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			events, dropped, err := ParseCoreTitanExecEvents(testCase.payload)
			if err == nil {
				t.Fatalf("hostile batch accepted: %q", testCase.payload)
			}
			if events != nil || dropped != 0 {
				t.Fatalf("rejected batch returned partial state: events=%d dropped=%d", len(events), dropped)
			}
		})
	}
}

func TestParseCoreTitanExecEventsIsAllOrNothing(t *testing.T) {
	t.Parallel()
	valid := validEventRecord()
	invalid := validEventRecord()
	invalid[6] = "0" // pid zero
	payload := "7|" + joinEventRecord(valid) + "," + joinEventRecord(invalid)
	events, dropped, err := ParseCoreTitanExecEvents(payload)
	if err == nil || events != nil || dropped != 0 {
		t.Fatalf("mixed batch did not reject atomically: events=%d dropped=%d err=%v", len(events), dropped, err)
	}
}
