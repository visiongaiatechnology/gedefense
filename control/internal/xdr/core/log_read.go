// STATUS: DIAMANT VGT SUPREME
package core

// AP 5 (B2c) / AP5f3: logger-bound remainder of the incident-log MAC work.
//
// The cryptographic MAC primitives and the V1/V2 version dispatch now live in
// control/internal/secguard (mac_incident.go) and are wrapped in
// secguard_compat.go. What stays here is the part that is inseparable from the
// XDR incident logger: ReadRecent walks the live IncidentLogger's hash chain
// (its mutex, head checkpoint, storage cipher and trusted tail state) and
// returns []state.XDRIncident, so it cannot move to the Layer-1 package without
// dragging the XDR domain type along. Behaviour is unchanged.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
	"os"
)

// ReadRecent returns the most recent incidents from the log, oldest first.
//
// The logger could only write and verify. The engine's own incident list is in memory and
// starts empty, so after a restart the operator's forensic view reported zero incidents
// while the log on disk held every one of them - 220 records in the case that surfaced
// this. The evidence existed and there was no way to look at it.
//
// The whole file is walked because the records are variable length and the chain is
// sequential; the result is held in a ring of the requested size, so the memory cost is
// the answer rather than the file.
func (l *IncidentLogger) ReadRecent(limit int) ([]state.XDRIncident, error) {
	if l == nil || limit <= 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.integrityErr != nil {
		// A quarantined log is not read. Its contents are exactly what is in doubt.
		return nil, fmt.Errorf("incident log is quarantined: %w", l.integrityErr)
	}
	if err := secguard.RejectSymlink(l.path); err != nil {
		return nil, err
	}
	if err := verifyHeadCheckpointWithStorage(l.headPath, l.prevHash, l.crypto); err != nil {
		return nil, err
	}
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		if l.sequence != 0 || l.prevHash != "" {
			return nil, errors.New("incident log is missing despite non-empty trusted state")
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, statErr := f.Stat(); statErr != nil {
		return nil, statErr
	} else if !st.Mode().IsRegular() || st.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("incident log must not be group/world accessible")
	} else if st.Size() != l.expectedSize {
		return nil, errors.New("incident log size changed outside the trusted logger")
	}

	ring := make([]state.XDRIncident, 0, limit)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), 4<<20)
	var lineNo uint64
	last := ""
	for sc.Scan() {
		lineNo++
		record, legacy, decodeErr := decodeIncidentLine(l.path, sc.Bytes(), lineNo, l.crypto)
		if decodeErr != nil {
			// The chain was verified when the logger was constructed, so a line that
			// cannot be read here is a change since then. Refusing is the only honest
			// answer: returning the records that happen to parse would present a
			// truncated history as the whole one.
			return nil, fmt.Errorf("incident log line %d is malformed: %w", lineNo, decodeErr)
		}
		if legacy && l.crypto != nil {
			return nil, errors.New("plaintext incident record refused on runtime path")
		}
		if record.Version != incidentRecordVersion {
			return nil, fmt.Errorf("incident log line %d has unsupported version", lineNo)
		}
		if record.PrevHash != last {
			return nil, fmt.Errorf("incident log chain break at line %d", lineNo)
		}
		savedRecordHash := record.Incident.RecordHash
		payload, payloadErr := readIncidentPayload(&record)
		if payloadErr != nil {
			return nil, fmt.Errorf("incident log line %d cannot be canonicalized: %w", lineNo, payloadErr)
		}
		if err := verifyIncidentRecordMAC(record, l.key, last, payload); err != nil {
			return nil, fmt.Errorf("incident log authentication failed at line %d: %w", lineNo, err)
		}
		record.Incident.RecordHash = savedRecordHash
		last = record.Hash
		if len(ring) < limit {
			ring = append(ring, record.Incident)
			continue
		}
		copy(ring, ring[1:])
		ring[limit-1] = record.Incident
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if last != l.prevHash || lineNo != l.sequence {
		return nil, errors.New("incident log chain does not match trusted logger state")
	}
	return ring, nil
}

// readIncidentPayload canonicalizes one incident payload exactly as the chain
// MAC signed it (RecordHash excluded).
func readIncidentPayload(record *incidentRecord) ([]byte, error) {
	record.Incident.RecordHash = ""
	return json.Marshal(record.Incident)
}
