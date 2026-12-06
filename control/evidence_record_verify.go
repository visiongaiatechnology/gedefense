package main

// FIND-013 modular split: record signature verification kept separate from the
// ledger crypto file so every touched file stays under the VGT 500-line rule.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

func verifyEvidenceRecord(record EvidenceRecord, sequence uint64, previous string, publicKey ed25519.PublicKey) error {
	if (record.Version != evidenceRecordVersion && record.Version != evidenceRecordVersionV2) ||
		record.Sequence != sequence || record.ID == "" || record.Time.IsZero() {
		return errors.New("evidence record identity is invalid")
	}
	if record.PrevHash != previous {
		return errors.New("evidence chain predecessor mismatch")
	}
	if err := validateEvidenceText(record); err != nil {
		return err
	}
	canonical, err := evidenceCanonical(record)
	if err != nil {
		return err
	}
	expected := evidenceHash(canonical)
	providedHash, err := hex.DecodeString(record.Hash)
	if err != nil || len(providedHash) != sha256.Size || !bytes.Equal(providedHash, expected) {
		return errors.New("evidence content hash mismatch")
	}
	return verifyEvidenceRecordSignature(record, expected, publicKey)
}
