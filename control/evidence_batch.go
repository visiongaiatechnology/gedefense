// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP E2: batch commit for the evidence ledger.
//
// A burst used to pay one ML-DSA-87 signature, one AES-GCM encryption, one file.Write, one
// fsync and one checkpoint write per record. AppendBatch computes the same sequential hash
// chain for every record but writes the whole window with exactly one Write, one Sync and one
// checkpoint. The on-disk format and the crash-recovery semantics are unchanged.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"
)

// RecordEvidenceBatch appends a whole evidence window through the ledger's single
// durable batch commit (one Write/fsync/checkpoint) and publishes the resulting
// evidence/XDR health exactly like RecordEvidence. It is the production entry
// point for burst producers that must not pay one ledger transaction per event.
func (s *State) RecordEvidenceBatch(records []EvidenceRecord) error {
	if s == nil || len(records) == 0 {
		return nil
	}
	s.mu.RLock()
	ledger := s.evidence
	s.mu.RUnlock()
	if ledger == nil {
		return nil
	}
	_, err := ledger.AppendBatch(records)
	line := s.applyEvidenceAppendResult(ledger, err)
	if line != "" {
		log.Print(line)
	}
	return err
}

// AppendBatch appends a whole flush window in one durable transaction. The returned slice
// mirrors the input order. On any error nothing has been written and no chain state advanced.
func (l *EvidenceLedger) AppendBatch(records []EvidenceRecord) ([]EvidenceRecord, error) {
	if len(records) == 0 {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.integrityErr != nil {
		return nil, fmt.Errorf("evidence ledger is quarantined: %w", l.integrityErr)
	}
	if err := l.verifyUnchangedLocked(); err != nil {
		l.integrityErr = err
		return nil, err
	}
	sequence := l.sequence
	head := l.headHash
	expectedSize := l.expectedSize
	maxBytes := l.effectiveMaxBytesLocked()
	var buffer bytes.Buffer
	prepared := make([]EvidenceRecord, 0, len(records))
	for index := range records {
		record := records[index]
		if record.ID == "" {
			record.ID = randomID()
		}
		if record.Time.IsZero() {
			record.Time = time.Now().UTC()
		}
		record.Version = evidenceRecordVersionV2
		sequence++
		record.Sequence = sequence
		record.Time = record.Time.UTC()
		record.PrevHash = head
		record.Hash = ""
		record.Signature = ""
		if err := validateEvidenceText(record); err != nil {
			return nil, err
		}
		canonical, err := evidenceCanonical(record)
		if err != nil {
			return nil, err
		}
		digest := evidenceHash(canonical)
		record.Hash = hex.EncodeToString(digest)
		signature, err := l.signEvidenceRecordV2(digest)
		if err != nil {
			return nil, err
		}
		record.Signature = signature
		line, err := json.Marshal(record)
		if err != nil {
			return nil, err
		}
		if l.crypto != nil {
			line, err = l.crypto.Encrypt(l.path, "evidence-record", record.Sequence, line)
			if err != nil {
				return nil, err
			}
		}
		nextSize := expectedSize + int64(len(line)+1)
		if nextSize > maxBytes {
			l.budgetExhausted = true
			return nil, errEvidenceBudgetExhausted
		}
		expectedSize = nextSize
		head = record.Hash
		buffer.Write(line)
		buffer.WriteByte('\n')
		prepared = append(prepared, record)
	}
	l.budgetExhausted = false
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|noFollowFlag, 0o600)
	if err != nil {
		return nil, err
	}
	writeErr := error(nil)
	if _, writeErr = file.Write(buffer.Bytes()); writeErr == nil {
		writeErr = file.Sync()
	}
	closeErr := file.Close()
	if writeErr != nil {
		return nil, writeErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	last := prepared[len(prepared)-1]
	if err := writeEvidenceCheckpoint(l.headPath, last.Sequence, last.Hash, l.ledgerEpoch, l.crypto); err != nil {
		l.integrityErr = fmt.Errorf("evidence checkpoint commit failed: %w", err)
		return nil, l.integrityErr
	}
	l.sequence = last.Sequence
	l.headHash = last.Hash
	l.expectedSize = expectedSize
	l.recent = append(l.recent, prepared...)
	if len(l.recent) > evidenceRecentLimit {
		l.recent = append([]EvidenceRecord(nil), l.recent[len(l.recent)-evidenceRecentLimit:]...)
	}
	return prepared, nil
}
