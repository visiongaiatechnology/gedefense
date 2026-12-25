// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package sensors

import (
	"errors"
	"fmt"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// DNSContinueEventCap mirrors maxDnsEventsPerResponse defensively so the
// analyser does not depend on a single parser constant.
const dnsContinueEventCap = 16

// DNSReport is the bounded, honest operator projection of the DNS capture and
// the tunnelling analysis (no route is added by AP-6).
type DNSReport struct {
	Version            string     `json:"version"`
	State              string     `json:"state"`           // active | degraded | disarmed | unavailable
	Capability         string     `json:"capability"`      // available | missing
	Observation        string     `json:"dns_observation"` // available | unavailable
	Reason             string     `json:"reason,omitempty"`
	Enabled            bool       `json:"enabled"`
	Attached           bool       `json:"attached"`
	Sendto             bool       `json:"sendto"`
	Sendmsg            bool       `json:"sendmsg"`
	Events             uint64     `json:"events"`
	Drops              uint64     `json:"drops"`
	ReadFailures       uint64     `json:"read_failures"`
	Queries            uint64     `json:"queries"`
	TrackedDomains     int        `json:"tracked_domains"`
	WindowObservations int        `json:"window_observations"`
	WindowEvictions    uint64     `json:"window_evictions"`
	Incidents          uint64     `json:"incidents"`
	Suppressed         uint64     `json:"suppressed"`
	SampledAt          *time.Time `json:"sampled_at,omitempty"`
}

func (t *DNSTunnelEngine) BindCore(core dnsCaptureCore) { t.bindCore(core) }
func (t *DNSTunnelEngine) CoreSnapshot() dnsCaptureCore { return t.coreSnapshot() }
func (t *DNSTunnelEngine) StatusDue(now time.Time) bool { return t.statusDue(now) }
func (t *DNSTunnelEngine) SetStatusError(errText string) { t.setStatusError(errText) }
func (t *DNSTunnelEngine) ClearDrainError()             { t.clearDrainError() }
func (t *DNSTunnelEngine) ArmDue() bool                 { return t.armDue() }
func (t *DNSTunnelEngine) MarkArmedRequested()          { t.markArmedRequested() }

// ApplyStatus folds one status answer (or capability error) into the engine
// and returns (wasKnown, wasSeen, nowKnown) for transition events.
func (t *DNSTunnelEngine) ApplyStatus(status coreipc.CoreDnsStatus, statusErr error, now time.Time, errText string) (bool, bool, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	wasKnown := t.capabilityKnown
	wasSeen := t.capabilitySeen
	switch {
	case statusErr == nil:
		t.status = status
		t.statusAt = now
		t.statusErr = ""
		t.capabilityKnown = true
	case errors.Is(statusErr, coreipc.ErrDnsUnavailable):
		t.capabilityKnown = false
		t.status = coreipc.CoreDnsStatus{}
		t.statusAt = time.Time{}
		t.statusErr = ""
		if t.armedRequested {
			t.armedRequested = false
		}
	default:
		t.statusErr = "status query failed: " + errText
	}
	t.capabilitySeen = true
	return wasKnown, wasSeen, t.capabilityKnown
}

// ClaimOverflow enforces the rate limit for ring-drop overflow events.
func (t *DNSTunnelEngine) ClaimOverflow(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.lastOverflow.IsZero() && now.Sub(t.lastOverflow) < dnsOverflowMinGap {
		return false
	}
	t.lastOverflow = now
	return true
}

// RecordIncident increments the incident counter after emitting an alert.
func (t *DNSTunnelEngine) RecordIncident() {
	t.mu.Lock()
	t.incidents++
	t.mu.Unlock()
}

// QueryObservedForPID reports whether the capture saw a DNS query from pid
// since the given cutoff timestamp.
func (t *DNSTunnelEngine) QueryObservedForPID(pid int, since time.Time) bool {
	if t == nil || pid <= 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.pidLastQuery == nil {
		return false
	}
	last, ok := t.pidLastQuery[pid]
	return ok && !last.Before(since)
}

// ObserveBatch ingests one batch, prunes the window and evaluates every domain.
func (t *DNSTunnelEngine) ObserveBatch(events []coreipc.CoreDnsEvent, dropped uint64, now time.Time, flowTTLSeconds int64) []dnsTunnelTrigger {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.observations == nil {
		t.observations = make([]dnsObservation, dnsMaxObservations)
	}
	if t.domains == nil {
		t.domains = make(map[string]*dnsDomainState)
	}
	if t.seen == nil {
		t.seen = make(map[string]time.Time)
	}
	if t.pidLastQuery == nil {
		t.pidLastQuery = make(map[int]time.Time)
	}
	bucket := now.Unix() / int64(dnsWindowBucketWidth/time.Second)
	accepted := 0
	for _, event := range events {
		if accepted >= dnsContinueEventCap {
			break
		}
		accepted++
		observation, ok := dnsObservationFromEvent(event, bucket)
		if !ok {
			continue
		}
		t.queries++
		if observation.pid > 0 {
			if len(t.pidLastQuery) >= 4096 {
				cutoff := now.Add(-time.Duration(flowTTLSeconds) * time.Second)
				for pid, seenAt := range t.pidLastQuery {
					if seenAt.Before(cutoff) {
						delete(t.pidLastQuery, pid)
					}
				}
				if len(t.pidLastQuery) >= 4096 {
					for pid := range t.pidLastQuery {
						delete(t.pidLastQuery, pid)
						break
					}
				}
			}
			t.pidLastQuery[observation.pid] = now
		}
		t.appendObservationLocked(observation)
		t.rememberHourDistinctLocked(observation, now)
	}
	t.droppedTotal += dropped
	t.pruneWindowLocked(bucket)
	return t.analyzeLocked(now, bucket)
}

// Report returns the bounded operator projection of the DNS capture and the
// tunnelling analysis.
func (t *DNSTunnelEngine) Report() DNSReport {
	report := DNSReport{
		Version:     "v6.3.0-ap6",
		State:       "unavailable",
		Capability:  "missing",
		Observation: "unavailable",
	}
	if t == nil {
		return report
	}
	t.mu.Lock()
	status := t.status
	statusErr := t.statusErr
	known := t.capabilityKnown
	sampled := t.statusAt
	report.Queries = t.queries
	report.TrackedDomains = len(t.domains)
	report.WindowObservations = t.observationCount
	report.WindowEvictions = t.windowEvictions
	report.Incidents = t.incidents
	report.Suppressed = t.suppressed
	t.mu.Unlock()
	report.Events = status.Events
	report.Drops = status.Drops
	report.ReadFailures = status.ReadFailures
	report.Enabled = status.Enabled
	report.Attached = status.Attached
	report.Sendto = status.AttachMask&1 != 0
	report.Sendmsg = status.AttachMask&2 != 0
	if known && !sampled.IsZero() {
		at := sampled
		report.SampledAt = &at
	}
	switch {
	case !known:
		report.State = "unavailable"
		report.Capability = "missing"
		report.Observation = "unavailable"
		report.Reason = "the privileged core does not advertise the DNS_CAPTURE_* command family"
		if statusErr != "" {
			report.State = "degraded"
			report.Reason = "dns capture " + statusErr
		}
		return report
	case statusErr != "":
		report.State = "degraded"
		report.Capability = "available"
		report.Observation = "unavailable"
		report.Reason = "dns capture " + statusErr
	case !status.Enabled:
		report.State = "disarmed"
		report.Capability = "available"
		report.Observation = "unavailable"
		report.Reason = "DNS capture is armed off (DNS_SET 0)"
	case !status.Attached:
		report.State = "degraded"
		report.Capability = "available"
		report.Observation = "unavailable"
		report.Reason = "DNS capture is armed but no sys_enter_sendto/sys_enter_sendmsg tracepoint is attached"
	default:
		report.State = "active"
		report.Capability = "available"
		report.Observation = "available"
		if !report.Sendto || !report.Sendmsg {
			report.Reason = "only one of the two DNS tracepoints is attached; visibility is partial"
		}
	}
	if status.ReadFailures > 0 && report.Reason == "" {
		report.Reason = fmt.Sprintf("%d kernel-side DNS read failure(s) reported by the capture", status.ReadFailures)
	}
	report.Reason = dnsBoundedText(report.Reason, dnsReportReasonBytes)
	return report
}
