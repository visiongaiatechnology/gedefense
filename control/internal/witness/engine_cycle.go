// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: the checkpoint/push worker, the authenticated
// acknowledgement baseline persistence and the bounded retry backoff of the
// witness engine (docs/POINT4-WITNESS.md §4, §5, §7).
//
// Welle 3D-2 (S4c): moved from control/witness_engine.go. The equivocation
// detector lives in equivocation.go and the ack document format in ack.go.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// PushNow is the operator-triggered push. It creates a checkpoint when the queue
// is empty, then pushes the oldest pending entry regardless of its backoff.
func (e *WitnessEngine) PushNow(ctx context.Context) (WitnessReceipt, error) {
	if !e.opsMu.TryLock() {
		return WitnessReceipt{}, errWitnessBusy
	}
	defer e.opsMu.Unlock()
	e.mu.Lock()
	mode := e.settings.Mode
	disabled := !witnessModeActive(e.settings)
	failClosed := e.failClosed
	transport := e.transport
	e.mu.Unlock()
	if disabled {
		return WitnessReceipt{}, errWitnessDisabled
	}
	if mode != witnessModeHTTP || transport == nil {
		return WitnessReceipt{}, errors.New("witness push requires http mode")
	}
	if failClosed != "" {
		return WitnessReceipt{}, errors.New(failClosed)
	}
	if e.outbox == nil {
		return WitnessReceipt{}, errors.New("witness outbox is unavailable")
	}
	if e.outbox.depth() == 0 {
		if _, err := e.checkpointLocked(ctx); err != nil {
			return WitnessReceipt{}, err
		}
	}
	entry, ok := e.outbox.pendingFirst()
	if !ok {
		return WitnessReceipt{}, errors.New("no pending witness checkpoint")
	}
	return e.pushEntry(ctx, entry)
}

// checkpointLocked builds, signs and queues one checkpoint. The caller holds
// opsMu.
func (e *WitnessEngine) checkpointLocked(ctx context.Context) (WitnessCheckpoint, error) {
	_ = ctx
	e.mu.Lock()
	settings := e.settings
	failClosed := e.failClosed
	e.mu.Unlock()
	if !witnessModeActive(settings) {
		return WitnessCheckpoint{}, errWitnessDisabled
	}
	if failClosed != "" {
		return WitnessCheckpoint{}, errors.New(failClosed)
	}
	if settings.Mode == witnessModeHTTP && e.outbox != nil && e.outbox.full() {
		e.markOutboxFull()
		return WitnessCheckpoint{}, errWitnessOutboxFull
	}
	if e.cfg.Ledger == nil {
		return WitnessCheckpoint{}, errors.New("witness ledger is unavailable")
	}
	view, err := e.cfg.Ledger.Checkpoint()
	if err != nil {
		e.setLastError("evidence ledger is quarantined")
		return WitnessCheckpoint{}, errors.New("evidence ledger is quarantined")
	}
	e.observeHead(witnessHead{epoch: view.LedgerEpoch, sequence: view.Sequence, headHash: view.HeadHash})
	policy := e.cfg.Settings.Get()
	policyDigest, err := PolicyDigest(policy)
	if err != nil {
		return WitnessCheckpoint{}, errors.New("policy digest could not be computed")
	}
	bootPosture, bootDigest := e.bootPosture()
	sensorState := e.sensorState()
	checkpointID, err := NewWitnessCheckpointID()
	if err != nil {
		return WitnessCheckpoint{}, errors.New("checkpoint id could not be generated")
	}
	checkpoint := WitnessCheckpoint{
		Schema: WitnessCheckpointSchema, Version: witnessCheckpointVersion, NodeID: e.nodeID,
		CheckpointID: checkpointID, CreatedAt: e.now().UTC().Format(time.RFC3339),
		LedgerEpoch: view.LedgerEpoch, Sequence: view.Sequence, HeadHash: view.HeadHash,
		Records: view.Records, SigningKeyFP: view.PublicKeyFingerprint, BootPosture: bootPosture,
		BootPostureDigest: bootDigest, QuoteKind: witnessQuoteKindNone,
		PolicyRevision: policy.Revision, PolicyDigest: policyDigest,
		SensorState: sensorState, Challenge: "",
	}
	signed, err := SignWitnessCheckpoint(checkpoint, e.cfg.Ledger.WitnessCheckpointSigner())
	if err != nil {
		e.setLastError("checkpoint could not be signed")
		return WitnessCheckpoint{}, errors.New("checkpoint could not be signed")
	}
	if settings.Mode == witnessModeHTTP && e.outbox != nil {
		if _, err := e.outbox.enqueue(signed); err != nil {
			if errors.Is(err, errWitnessOutboxFull) {
				e.markOutboxFull()
			}
			e.setLastError("checkpoint could not be queued")
			return WitnessCheckpoint{}, errors.New("checkpoint could not be queued")
		}
	}
	e.mu.Lock()
	e.lastCheckpoint = &signed
	e.mu.Unlock()
	// The creation record is written after the signed artifact exists, so the
	// evidence chain names the exact checkpoint id it can be correlated with.
	e.recordEvent("info", "witness.checkpoint.created",
		"Signed out-of-band witness checkpoint created for the authenticated ledger head (epoch "+fmt.Sprint(signed.LedgerEpoch)+", sequence "+fmt.Sprint(signed.Sequence)+")")
	return signed, nil
}

// pushPendingLocked drains a bounded number of due entries. One cycle never
// spins: a broken witness is retried on the next ticker, not in a loop.
func (e *WitnessEngine) pushPendingLocked(ctx context.Context) {
	e.mu.Lock()
	mode := e.settings.Mode
	transport := e.transport
	e.mu.Unlock()
	if mode != witnessModeHTTP || transport == nil || e.outbox == nil {
		return
	}
	for processed := 0; processed < 4; processed++ {
		entry, ok := e.outbox.nextDue(e.now())
		if !ok {
			return
		}
		if _, err := e.pushEntry(ctx, entry); err != nil {
			return
		}
	}
}

// pushEntry performs one challenge/checkpoint/receipt exchange for one entry.
func (e *WitnessEngine) pushEntry(ctx context.Context, entry witnessOutboxEntry) (WitnessReceipt, error) {
	e.mu.Lock()
	transport := e.transport
	settings := e.settings
	e.mu.Unlock()
	if transport == nil || e.outbox == nil {
		return WitnessReceipt{}, errors.New("witness transport is unavailable")
	}
	if e.cfg.Ledger == nil {
		return WitnessReceipt{}, errors.New("witness ledger is unavailable")
	}
	challenge, err := transport.Challenge(ctx)
	if err != nil {
		e.notePushFailure(entry, err)
		return WitnessReceipt{}, err
	}
	checkpoint := entry.Checkpoint
	checkpoint.Challenge = challenge
	signed, err := SignWitnessCheckpoint(checkpoint, e.cfg.Ledger.WitnessCheckpointSigner())
	if err != nil {
		e.notePushFailure(entry, &ClientError{Reason: "checkpoint could not be re-signed", Permanent: true})
		return WitnessReceipt{}, errors.New("checkpoint could not be re-signed")
	}
	if err := e.outbox.replaceCheckpoint(entry.LocalSeq, signed); err != nil {
		e.notePushFailure(entry, &ClientError{Reason: "outbox could not store the fresh signature", Permanent: true})
		return WitnessReceipt{}, errors.New("witness outbox write failed")
	}
	entry.Checkpoint = signed
	receipt, err := transport.Push(ctx, signed)
	if err != nil {
		e.notePushFailure(entry, err)
		return WitnessReceipt{}, err
	}
	if err := e.outbox.ack(entry.LocalSeq); err != nil {
		e.notePushFailure(entry, &ClientError{Reason: "outbox acknowledgement could not be persisted", Permanent: true})
		return WitnessReceipt{}, errors.New("witness outbox write failed")
	}
	e.recordAck(receipt, signed)
	e.mu.Lock()
	e.failures = 0
	e.degraded = false
	e.lastError = ""
	e.mu.Unlock()
	_ = settings
	e.recordEvent("info", "witness.acked",
		"Out-of-band witness acknowledged the checkpoint (witness_sequence "+fmt.Sprint(receipt.WitnessSeq)+")")
	return receipt, nil
}

// notePushFailure persists the attempt counter and the backoff. A permanent or
// authorization failure is not retried in a storm; network and 5xx failures use
// the bounded exponential backoff.
func (e *WitnessEngine) notePushFailure(entry witnessOutboxEntry, err error) {
	e.mu.Lock()
	settings := e.settings
	e.failures++
	failures := e.failures
	e.mu.Unlock()
	backoff := time.Duration(settings.RetryBackoffSeconds) * time.Second
	attempts := entry.Attempts + 1
	next := e.now().Add(backoff)
	if witnessPermanent(err) || witnessAuthFailure(err) {
		// A 4xx/pin/auth answer is an operator problem, not a transient one. Push
		// it far enough out that the queue cannot become a retry storm, but keep
		// the evidence: the entry stays pending and fail-closed.
		next = e.now().Add(backoff * 10)
	} else {
		for i := 1; i < attempts && i < 8; i++ {
			next = next.Add(backoff)
		}
	}
	if cap := e.now().Add(time.Hour); next.After(cap) {
		next = cap
	}
	if e.outbox != nil {
		if err := e.outbox.recordAttempt(entry.LocalSeq, attempts, next); err != nil {
			e.setLastError("witness outbox write failed")
		}
	}
	reason := "witness request failed"
	if witnessAuthFailure(err) {
		reason = "witness authorization or pin was rejected"
	} else if witnessPermanent(err) {
		reason = "witness request was permanently rejected"
	}
	e.mu.Lock()
	e.lastError = reason
	if failures >= settings.DegradeAfterFailures {
		e.degraded = true
	}
	e.mu.Unlock()
	e.recordEventOnce("push-failed", "warning", "witness.push.failed",
		"An out-of-band witness push failed and stays queued; the local evidence chain is unaffected")
}

// recordAck persists the monotonic acknowledgement baseline. The epoch, sequence
// and head are taken from the exact checkpoint the receipt binds, not from the
// newest checkpoint in memory: when a backlog is drained, the acknowledged head
// is the queued one.
func (e *WitnessEngine) recordAck(receipt WitnessReceipt, checkpoint WitnessCheckpoint) {
	e.mu.Lock()
	previous := e.ack
	e.ack.LastWitnessID = receipt.WitnessID
	e.ack.LastWitnessSeq = receipt.WitnessSeq
	e.ack.LastCheckpointID = receipt.CheckpointID
	e.ack.LastAcceptedAt = receipt.AcceptedAt
	e.ack.LastEpoch = checkpoint.LedgerEpoch
	e.ack.LastSequence = checkpoint.Sequence
	e.ack.LastHeadHash = checkpoint.HeadHash
	ack := e.ack
	path := e.cfg.AckPath
	storage := e.cfg.Storage
	e.mu.Unlock()
	if path != "" && storage != nil {
		if err := saveWitnessAckState(path, storage, ack); err != nil {
			e.setLastError("witness acknowledgement baseline could not be persisted")
			e.mu.Lock()
			e.ack = previous
			e.mu.Unlock()
			return
		}
	}
}
