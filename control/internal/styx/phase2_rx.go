// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

import (
	"errors"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// IngressRXTransition is the before/after projection of one STYX_INGRESS_STATUS
// answer. ApplyIngressStatus performs only the engine-state mutation under the
// engine mutex; the root bridge releases that mutex before it projects the
// additive beacon capability and emits the operator info events.
type IngressRXTransition struct {
	KnownBefore     bool
	AvailableBefore bool
	AnnouncedBefore bool
	Known           bool
	Available       bool
}

// ShouldAnnounce reports whether the root bridge must emit an info event. The
// first answer is always announced (verified baseline); later answers only on a
// real change, so the event stream never repeats the same capability fact on
// every five-second poll.
func (t IngressRXTransition) ShouldAnnounce() bool {
	return !t.AnnouncedBefore || t.KnownBefore != t.Known || t.AvailableBefore != t.Available
}

// ApplyIngressStatus projects one STYX_INGRESS_STATUS answer onto the engine.
// The transitions between "missing", "attached" and "not attached" are recorded
// as info events by the root bridge only: a missing RX capability must never
// degrade the platform.
//
// Lock order: this method releases the engine mutex before returning, so the
// caller can invoke the beacon setter without forming a lock cycle with
// applyStyxBeaconSettings (beacon lock -> engine read).
func (p *StyxPhase2Engine) ApplyIngressStatus(status coreipc.CoreStyxIngressStatus, statusErr error, now time.Time) IngressRXTransition {
	if p == nil {
		return IngressRXTransition{}
	}
	p.mu.Lock()
	knownBefore, availableBefore := p.rxCapabilityKnown, p.rxObservationAvailable
	announcedBefore := p.rxCapabilityAnnounced
	switch {
	case statusErr == nil:
		p.rxCapabilityKnown = true
		p.rxObservationAvailable = status.Attached
		p.rxAttached = status.Attached
		p.rxEvents = status.RxEvents
		p.rxReadFailures = status.ReadFailures
		p.rxStatusErr = ""
	case errors.Is(statusErr, coreipc.ErrStyxIngressUnavailable):
		p.rxCapabilityKnown = false
		p.rxObservationAvailable = false
		p.rxAttached = false
		p.rxStatusErr = BoundedText(statusErr)
	default:
		// Transient IPC/parse failure: the capability itself is still known from
		// an earlier poll, but this cycle cannot prove observation.
		p.rxObservationAvailable = false
		p.rxAttached = false
		p.rxStatusErr = BoundedText(statusErr)
	}
	p.rxStatusAt = now
	p.rxCapabilityAnnounced = true
	known, available := p.rxCapabilityKnown, p.rxObservationAvailable
	p.mu.Unlock()

	return IngressRXTransition{
		KnownBefore:     knownBefore,
		AvailableBefore: availableBefore,
		AnnouncedBefore: announcedBefore,
		Known:           known,
		Available:       available,
	}
}
