// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// POINT 4 / P4-T2: the bounded status projection and the witness-originated
// event helpers. Moved from control/witness_api.go; the operator HTTP handlers
// stay in the root package (control/witness_api.go).

import (
	"strings"
)

// witnessUnavailableStatus is the honest projection when no engine is wired.
func witnessUnavailableStatus() WitnessStatus {
	return WitnessStatus{
		Enabled: false, Mode: witnessModeOff, Wired: false, Healthy: false,
		QuoteKind: witnessQuoteKindNone, KeyBinding: witnessKeyBinding,
	}
}

// UnavailableStatus is the exported honest projection the root handler serves
// when no engine is wired into the control plane.
func UnavailableStatus() WitnessStatus {
	return witnessUnavailableStatus()
}

// StatusView is the read-only, bounded §7 projection.
func (e *WitnessEngine) StatusView() WitnessStatus {
	e.mu.Lock()
	settings := e.settings
	status := WitnessStatus{
		Enabled: settings.Enabled, Mode: settings.Mode,
		QuoteKind: witnessQuoteKindNone, KeyBinding: witnessKeyBinding,
		Degraded: e.degraded, LastError: witnessBoundText(e.lastError, witnessMaxReasonBytes),
		Equivocation: e.equivocation, EquivocationKind: witnessBoundText(e.equivocationKind, 32),
	}
	if e.equivocationAt != nil {
		at := *e.equivocationAt
		status.EquivocationAt = &at
	}
	if e.lastCheckpoint != nil {
		status.Checkpoint = &WitnessCheckpointStatus{
			Epoch: e.lastCheckpoint.LedgerEpoch, Sequence: e.lastCheckpoint.Sequence,
			HeadHash: e.lastCheckpoint.HeadHash, ID: e.lastCheckpoint.CheckpointID,
			CreatedAt: e.lastCheckpoint.CreatedAt,
		}
	}
	if e.ack.LastWitnessSeq > 0 {
		status.LastAck = &WitnessAckStatus{WitnessSeq: e.ack.LastWitnessSeq, CheckpointID: e.ack.LastCheckpointID, At: e.ack.LastAcceptedAt}
	}
	if e.failClosed != "" {
		status.Degraded = true
		status.DegradedReason = witnessBoundText(e.failClosed, witnessMaxReasonBytes)
	}
	status.Wired = witnessModeActive(settings) && e.failClosed == "" && (settings.Mode != witnessModeHTTP || e.transport != nil)
	outbox := e.outbox
	transport := e.transport
	e.mu.Unlock()
	if outbox != nil {
		status.Outbox = WitnessOutboxStatus{Depth: outbox.depth(), Bytes: outbox.storedBytes(), Full: outbox.full()}
		if oldest := outbox.oldestAt(); !oldest.IsZero() {
			status.Outbox.OldestAt = &oldest
		}
	}
	if transport != nil {
		status.ChallengePending = transport.ChallengePending()
	}
	status.Healthy = status.Enabled && status.Wired && !status.Degraded
	return status
}

func (e *WitnessEngine) setLastError(reason string) {
	e.mu.Lock()
	e.lastError = witnessBoundText(reason, witnessMaxReasonBytes)
	e.mu.Unlock()
}

// recordEvent writes one event through the existing (ledger-backed) event path.
func (e *WitnessEngine) recordEvent(severity, kind, message string) {
	if e.cfg.State == nil {
		return
	}
	e.cfg.State.AddEvent(Event{Severity: severity, Kind: kind, Source: "witness", Message: message})
}

// recordEventOnce writes one event at most once per cooldown, so a recurring
// condition cannot flood the signed chain.
func (e *WitnessEngine) recordEventOnce(key, severity, kind, message string) {
	state := e.cfg.State
	if state == nil {
		return
	}
	now := e.now()
	e.mu.Lock()
	if last, seen := e.eventSeen[key]; seen && now.Sub(last) < witnessEventCooldown {
		e.mu.Unlock()
		return
	}
	e.eventSeen[key] = now
	e.mu.Unlock()
	state.AddEvent(Event{Severity: severity, Kind: kind, Source: "witness", Message: message})
}

// witnessBoundText truncates one operator-visible detail string. The status API
// is read-only and bounded; it is never a place for unbounded output.
func witnessBoundText(value string, max int) string {
	value = strings.TrimSpace(value)
	if len(value) <= max {
		return value
	}
	if max <= 1 {
		return value[:max]
	}
	return value[:max-1] + "…"
}

// BoundText is the exported form of the bounded status projection helper the
// root refusal writer uses.
func BoundText(value string, max int) string {
	return witnessBoundText(value, max)
}

// witnessNodeID turns the configured node name into the bounded checkpoint token
// §3 accepts, without ever borrowing content from the host.
func witnessNodeID(raw string) string {
	var builder strings.Builder
	for i := 0; i < len(raw) && builder.Len() < witnessCheckpointMaxNodeIDBytes; i++ {
		c := raw[i]
		alnum := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if alnum || c == '.' || c == '-' || c == '_' || c == ':' {
			builder.WriteByte(c)
		} else {
			builder.WriteByte('-')
		}
	}
	if builder.Len() == 0 {
		return "gedefense"
	}
	return builder.String()
}

// NodeID is the exported form of witnessNodeID for the root priority pusher.
func NodeID(raw string) string {
	return witnessNodeID(raw)
}
