// AP-9 / S09 — root residual of the semantic anti-poisoning guard.
//
// Welle 3D-6 (S4g): the pure guard types, limits, immutable-zone rules, global
// allow checks, regex-complexity budget inputs and GuardTUFProtectionUpdate
// moved unchanged into the Layer-3 package internal/feeds (tuf_guard.go and
// tuf_regex.go). This root file keeps only the bounded state-event builder and
// the two FeedManager methods that deliver a rejection to the optional state
// sink wired in main_wire.go. It contains no guard logic of its own.

package main

import "time"

// TUFBlockedStateEvent builds the state event for an anti-poisoning rejection.
// The message carries only the stable reason code: no URLs, keys or feed
// credentials are ever placed into an event.
func TUFBlockedStateEvent(reason, feedID string, at time.Time) Event {
	return Event{
		Severity: "high",
		Kind:     "feed.poisoning_blocked",
		Source:   "intelligence",
		Time:     at.UTC(),
		Target:   feedID,
		Message:  "Threat feed update blocked by the S09 anti-poisoning guard: " + reason,
	}
}

// SetTUFEventSink installs the state-event sink for anti-poisoning rejections.
// The status/server integration owner calls it once with state.AddEvent; a nil
// sink keeps the rejection logged and visible in the feed telemetry instead.
// This is the only wiring that cannot live in the S09 file set (server.go).
func (m *FeedManager) SetTUFEventSink(sink func(Event)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tufEventSink = sink
}

// emitTUFStateEventLocked delivers one rejection to the optional event sink.
// A defective sink must never take down the feed sync, so panics are contained.
func (m *FeedManager) emitTUFStateEventLocked(reason, feedID string, at time.Time) {
	sink := m.tufEventSink
	if sink == nil {
		return
	}
	event := TUFBlockedStateEvent(reason, feedID, at)
	defer func() {
		_ = recover()
	}()
	sink(event)
}
