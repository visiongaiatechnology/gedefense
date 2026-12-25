// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: Mode B receipt import and the live-head binding. Moved from
// control/witness_export.go.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ------------------------------------------------------------------ ack store

// checkpointSealsHead reports whether a checkpoint still names the live head.
func (e *WitnessEngine) checkpointSealsHead(checkpoint WitnessCheckpoint) bool {
	if e.cfg.Ledger == nil {
		return false
	}
	view, err := e.cfg.Ledger.Checkpoint()
	if err != nil {
		return false
	}
	return checkpoint.LedgerEpoch == view.LedgerEpoch && checkpoint.Sequence == view.Sequence && checkpoint.HeadHash == view.HeadHash
}

// ImportReceipt accepts only a verified signed witness receipt bound to a local
// export. Any rejection is recorded as witness.import_rejected with a precise,
// bounded reason; an epoch/sequence regression additionally raises the rollback
// alarm.
func (e *WitnessEngine) ImportReceipt(_ context.Context, raw []byte) (WitnessReceipt, error) {
	e.opsMu.Lock()
	defer e.opsMu.Unlock()
	e.mu.Lock()
	settings := e.settings
	failClosed := e.failClosed
	export := e.lastExport
	ack := e.ack
	e.mu.Unlock()
	if !witnessModeActive(settings) {
		return WitnessReceipt{}, errWitnessDisabled
	}
	if failClosed != "" {
		return WitnessReceipt{}, errors.New(failClosed)
	}
	receipt, err := decodeImportedReceipt(raw)
	if err != nil {
		e.rejectImport("receipt is malformed", err)
		return WitnessReceipt{}, err
	}
	if settings.PinnedServerKeyFile == "" {
		err := errors.New("witness import requires a pinned receipt key")
		e.rejectImport("no pinned witness receipt key is configured", err)
		return WitnessReceipt{}, err
	}
	pinned, err := loadWitnessPinnedReceiptKey(settings.PinnedServerKeyFile)
	if err != nil {
		e.rejectImport("pinned witness receipt key is unavailable", err)
		return WitnessReceipt{}, errors.New("pinned witness receipt key is unavailable")
	}
	if err := VerifyWitnessReceipt(receipt, pinned); err != nil {
		e.rejectImport("receipt signature does not verify", err)
		return WitnessReceipt{}, errors.New("witness receipt signature does not verify")
	}
	if export == nil {
		err := errors.New("no local witness export is known")
		e.rejectImport("no local export exists; export a checkpoint before importing a receipt", err)
		return WitnessReceipt{}, err
	}
	if receipt.CheckpointID != export.CheckpointID {
		err := errors.New("receipt does not bind the local export")
		e.rejectImport("receipt checkpoint id does not match the local export", err)
		return WitnessReceipt{}, err
	}
	if acceptedAt, parseErr := time.Parse(time.RFC3339, receipt.AcceptedAt); parseErr != nil || acceptedAt.After(e.now().Add(witnessFutureSkew)) {
		err := errors.New("receipt timestamp is not plausible")
		e.rejectImport("receipt accepted_at is not plausible", err)
		return WitnessReceipt{}, err
	}
	if receipt.WitnessSeq <= ack.LastWitnessSeq {
		e.rejectImport("receipt sequence is not strictly monotonic (replay)", nil)
		return WitnessReceipt{}, errors.New("witness receipt sequence is not strictly monotonic")
	}
	if export.LedgerEpoch < ack.LastEpoch || (export.LedgerEpoch == ack.LastEpoch && export.Sequence < ack.LastSequence) {
		// An import that acknowledges an older epoch/sequence than the baseline is
		// not a receipt problem: it is evidence that the chain rolled back.
		e.flagEquivocation("rollback")
		e.rejectImport("import regressed the acknowledged ledger epoch or sequence", nil)
		return WitnessReceipt{}, errors.New("witness import regressed the ledger epoch or sequence")
	}
	previous := ack
	e.mu.Lock()
	e.ack.LastWitnessID = receipt.WitnessID
	e.ack.LastWitnessSeq = receipt.WitnessSeq
	e.ack.LastCheckpointID = receipt.CheckpointID
	e.ack.LastAcceptedAt = receipt.AcceptedAt
	e.ack.LastEpoch = export.LedgerEpoch
	e.ack.LastSequence = export.Sequence
	e.ack.LastHeadHash = export.HeadHash
	updated := e.ack
	path := e.cfg.AckPath
	storage := e.cfg.Storage
	e.mu.Unlock()
	if err := saveWitnessAckState(path, storage, updated); err != nil {
		e.mu.Lock()
		e.ack = previous
		e.mu.Unlock()
		e.rejectImport("acknowledgement baseline could not be persisted", err)
		return WitnessReceipt{}, errors.New("witness acknowledgement baseline could not be persisted")
	}
	e.mu.Lock()
	e.failures = 0
	e.degraded = false
	e.lastError = ""
	e.mu.Unlock()
	e.recordEvent("info", "witness.acked",
		"Imported witness receipt acknowledged the checkpoint (witness_sequence "+fmt.Sprint(receipt.WitnessSeq)+")")
	return receipt, nil
}

// rejectImport records the bounded rejection reason as evidence.
func (e *WitnessEngine) rejectImport(reason string, cause error) {
	e.setLastError("witness import rejected")
	e.recordEvent("warning", "witness.import_rejected", "Witness receipt import rejected: "+witnessBoundText(reason, witnessMaxReasonBytes))
	_ = cause
}
