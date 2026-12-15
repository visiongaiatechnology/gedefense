// STATUS: DIAMANT VGT SUPREME
package main

// AP 5 (B2c) / AP5f3: incident-log MAC V2 and the legacy read path.
//
// The incident log is a hash chain: every record carries the previous record
// hash and an HMAC over the canonical incident payload. V1 keyed that chain with
// HMAC-SHA-256 over a subkey derived with the legacy HMAC-SHA-256 KDF. V2 keeps
// the chain layout (previous hash, head checkpoint, strict JSON, encryption and
// permissions) byte-identical but replaces the record MAC:
//
//	subkey_v2 = KMAC256(masterKey, custom="VGT-GEDEFENSE-KDF-V2\n",
//	                    data="incident-v2", L=64)
//	tag_v2    = HMAC-SHA-512(subkey_v2,
//	             "VGT-GEDEFENSE-INCIDENT-V2\0" || previous || 0x00 ||
//	             u32be(record_version) || u32be(mac_version) || payload)
//
// The record envelope carries the additive `mac_version` field (2 for new
// records). It is part of the signed input, so a version relabel cannot
// authenticate. V1 records (field absent/0/1) stay readable only while the
// GEDEFENSE_MAC_LEGACY_VERIFY window is open; new records are always V2. There
// is no rewrite of old lines: the migration happens by appending V2 records, and
// a mixed chain V1->V2 verifies because the dispatch is per record.
//
// This file also hosts the legacy V1 MAC helpers (kept byte-identical) and the
// recent-incident reader; control/xdr_log.go owns the chain/head/append logic.

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// incidentMACVersionLegacy is the legacy HMAC-SHA-256 record version. It is
	// also the value of records written before the mac_version field existed.
	incidentMACVersionLegacy = 1
	// incidentMACVersionV2 is the HMAC-SHA-512 record version written by this build.
	incidentMACVersionV2 = 2
	// incidentDomainLegacy is the immutable V1 MAC domain.
	incidentDomainLegacy = "VGT-GEDEFENSE-INCIDENT-V2\x00"
	// incidentMACDomainV2 is the versioned V2 MAC domain.
	incidentMACDomainV2 = "VGT-GEDEFENSE-INCIDENT-V2\x00"
	// incidentKDFDomainLegacy is the V1 HMAC-SHA-256 subkey derivation domain.
	incidentKDFDomainLegacy = "VGT-GEDEFENSE-KDF-V1\x00"
	// incidentKDFLabelV2 is the V2 KMAC256 derivation label.
	incidentKDFLabelV2 = "incident-v2"
	// incidentSubkeyV2Bytes is the HMAC-SHA-512 key width of the V2 subkey.
	incidentSubkeyV2Bytes = 64
)

// deriveHMACSubkey derives one V1 HMAC-SHA-256 subkey. It is retained because
// the behavior-profile MAC still derives its key through this immutable path.
func deriveHMACSubkey(master []byte, domain string) []byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(incidentKDFDomainLegacy))
	_, _ = mac.Write([]byte(domain))
	return mac.Sum(nil)
}

// incidentRecordMAC computes the V1 HMAC-SHA-256 record tag.
func incidentRecordMAC(key []byte, previous string, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(incidentDomainLegacy))
	_, _ = mac.Write([]byte(previous))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// deriveIncidentSubkeyV2 derives the 64-byte V2 HMAC key with KMAC256.
func deriveIncidentSubkeyV2(masterKey []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("incident MAC master key must be 32 bytes")
	}
	return pqc.KMAC256(masterKey, []byte(pqc.DomainKDF), []byte(incidentKDFLabelV2), incidentSubkeyV2Bytes)
}

// incidentRecordMACV2 computes the V2 HMAC-SHA-512 record tag over the exact
// canonical envelope version and payload.
func incidentRecordMACV2(subkey []byte, previous string, recordVersion, macVersion int, payload []byte) []byte {
	mac := hmac.New(sha512.New, subkey)
	_, _ = mac.Write([]byte(incidentMACDomainV2))
	_, _ = mac.Write([]byte(previous))
	_, _ = mac.Write([]byte{0})
	var versionBytes [8]byte
	binary.BigEndian.PutUint32(versionBytes[0:4], uint32(recordVersion))
	binary.BigEndian.PutUint32(versionBytes[4:8], uint32(macVersion))
	_, _ = mac.Write(versionBytes[:])
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// verifyIncidentRecordMAC dispatches on the record's additive mac_version. A
// missing/0/1 version means the legacy V1 MAC (only inside the dual-verify
// window); unknown versions and wrong tag widths are refused fail-closed.
func verifyIncidentRecordMAC(record incidentRecord, masterKey []byte, previous string, payload []byte) error {
	version := record.MACVersion
	if version == 0 {
		version = incidentMACVersionLegacy
	}
	switch version {
	case incidentMACVersionLegacy:
		if !macLegacyVerifyEnabled() {
			return ErrMACLegacyVerifyDisabled
		}
		if len(record.Hash) != sha256.Size*2 {
			return errors.New("incident record V1 hash length is invalid")
		}
		stored, err := hex.DecodeString(record.Hash)
		if err != nil {
			return errors.New("incident record V1 hash is malformed")
		}
		expected := incidentRecordMAC(masterKey, previous, payload)
		if !hmac.Equal(stored, expected) {
			return errors.New("incident record V1 authentication failed")
		}
		return nil
	case incidentMACVersionV2:
		if len(record.Hash) != sha512.Size*2 {
			return errors.New("incident record V2 hash length is invalid")
		}
		stored, err := hex.DecodeString(record.Hash)
		if err != nil {
			return errors.New("incident record V2 hash is malformed")
		}
		subkey, err := deriveIncidentSubkeyV2(masterKey)
		if err != nil {
			return err
		}
		defer clear(subkey)
		expected := incidentRecordMACV2(subkey, previous, record.Version, version, payload)
		if !hmac.Equal(stored, expected) {
			return errors.New("incident record V2 authentication failed")
		}
		return nil
	default:
		return errors.New("incident record MAC version is not supported")
	}
}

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
func (l *IncidentLogger) ReadRecent(limit int) ([]XDRIncident, error) {
	if l == nil || limit <= 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.integrityErr != nil {
		// A quarantined log is not read. Its contents are exactly what is in doubt.
		return nil, fmt.Errorf("incident log is quarantined: %w", l.integrityErr)
	}
	if err := rejectSymlink(l.path); err != nil {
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

	ring := make([]XDRIncident, 0, limit)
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
