// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP E2: batch commit for the evidence ledger.
//
// AppendBatch (the durable multi-record chain commit) lives in the Layer-2a
// package control/internal/evidence. This file keeps only the State-receiver
// adapter: State publishes the resulting evidence/XDR health exactly like
// RecordEvidence, and owns the log line.

import "log"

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
