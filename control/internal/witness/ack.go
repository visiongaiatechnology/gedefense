// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: the authenticated monotonicity baseline. Moved from
// control/witness_engine.go.

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const (
	witnessAckSchema  = "vgt-gedefense-witness-ack-v1"
	witnessAckPurpose = "witness-ack"
)

// witnessAckState is the authenticated monotonicity baseline. It stores hashes,
// ids and counters only - never a token, path or key.
type witnessAckState struct {
	Schema           string     `json:"schema"`
	LastWitnessID    string     `json:"last_witness_id,omitempty"`
	LastWitnessSeq   uint64     `json:"last_witness_seq"`
	LastCheckpointID string     `json:"last_checkpoint_id,omitempty"`
	LastAcceptedAt   string     `json:"last_accepted_at,omitempty"`
	LastEpoch        uint64     `json:"last_ledger_epoch"`
	LastSequence     uint64     `json:"last_sequence"`
	LastHeadHash     string     `json:"last_head_hash,omitempty"`
	Equivocation     bool       `json:"equivocation,omitempty"`
	EquivocationAt   *time.Time `json:"equivocation_at,omitempty"`
	EquivocationKind string     `json:"equivocation_kind,omitempty"`
}

func loadWitnessAckState(path string, cipher *StorageCipher) (witnessAckState, error) {
	state := witnessAckState{Schema: witnessAckSchema}
	if path == "" || cipher == nil {
		return state, nil
	}
	if !filepath.IsAbs(path) {
		return state, errors.New("witness ack path must be absolute")
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	plaintext, _, err := cipher.Decrypt(path, witnessAckPurpose, raw, nil)
	if err != nil {
		return state, err
	}
	var decoded witnessAckState
	decoder := json.NewDecoder(bytes.NewReader(plaintext))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil || decoded.Schema != witnessAckSchema {
		return state, errors.New("witness ack document is malformed")
	}
	if decoded.LastWitnessSeq > witnessCheckpointMaxCounter || decoded.LastEpoch > witnessCheckpointMaxCounter || decoded.LastSequence > witnessCheckpointMaxCounter {
		return state, errors.New("witness ack counters exceed their JSON-safe bound")
	}
	if decoded.LastCheckpointID != "" && (len(decoded.LastCheckpointID) != 2*witnessCheckpointIDBytes || !validWitnessLowerHex(decoded.LastCheckpointID)) {
		return state, errors.New("witness ack checkpoint id is invalid")
	}
	if decoded.LastHeadHash != "" && !validWitnessDigest(decoded.LastHeadHash) {
		return state, errors.New("witness ack head hash is invalid")
	}
	return decoded, nil
}

func saveWitnessAckState(path string, cipher *StorageCipher, state witnessAckState) error {
	if path == "" || cipher == nil {
		return nil
	}
	if !filepath.IsAbs(path) {
		return errors.New("witness ack path must be absolute")
	}
	state.Schema = witnessAckSchema
	plaintext, err := json.Marshal(state)
	if err != nil {
		return err
	}
	sealed, err := cipher.Encrypt(path, witnessAckPurpose, 0, plaintext)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return atomicWriteFile(path, append(sealed, '\n'), 0o600)
}
