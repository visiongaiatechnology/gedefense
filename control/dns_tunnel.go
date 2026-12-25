// STATUS: DIAMANT VGT SUPREME
package main

import (
	"errors"
	"time"
)

func (e *XDREngine) pollDnsTunnel(runtime RuntimeSettings, now time.Time, retryAfter time.Time) time.Time {
	if e == nil || e.dnsTunnel == nil || !runtime.XDREnabled || now.Before(retryAfter) {
		return retryAfter
	}
	if e.core != nil {
		e.dnsTunnel.BindCore(e.core)
	}
	core := e.dnsTunnel.CoreSnapshot()
	if core == nil {
		e.consumeDnsStatus(CoreDnsStatus{}, ErrDnsUnavailable, now)
		return now.Add(dnsCaptureRetryInterval)
	}
	if e.dnsTunnel.StatusDue(now) {
		status, statusErr := core.DnsStatus()
		e.consumeDnsStatus(status, statusErr, now)
		if statusErr == nil {
			if status.Enabled {
				e.dnsTunnel.MarkArmedRequested()
			} else if e.dnsTunnel.ArmDue() {
				if err := core.DnsSet(true); err != nil {
					e.dnsTunnel.SetStatusError(boundedStyxText(err))
				} else {
					e.dnsTunnel.MarkArmedRequested()
				}
			}
		}
	}
	events, dropped, drainErr := core.DnsEvents()
	if drainErr != nil {
		if errors.Is(drainErr, ErrDnsUnavailable) {
			e.consumeDnsStatus(CoreDnsStatus{}, ErrDnsUnavailable, now)
		} else {
			e.dnsTunnel.SetStatusError(boundedStyxText(drainErr))
		}
		return now.Add(dnsCaptureRetryInterval)
	}
	e.dnsTunnel.ClearDrainError()
	e.consumeDnsEvents(events, dropped, now)
	return now.Add(dnsCaptureDrainInterval)
}

func (e *XDREngine) consumeDnsStatus(status CoreDnsStatus, statusErr error, now time.Time) {
	if e == nil || e.dnsTunnel == nil {
		return
	}
	errText := ""
	if statusErr != nil && !errors.Is(statusErr, ErrDnsUnavailable) {
		errText = boundedStyxText(statusErr)
	}
	wasKnown, wasSeen, known := e.dnsTunnel.ApplyStatus(status, statusErr, now, errText)
	if e.styxBeacon != nil {
		e.styxBeacon.SetDNSObservationAvailable(e.DNSObservationAvailable())
	}
	if e.state == nil {
		return
	}
	switch {
	case !known && (wasKnown || !wasSeen):
		e.state.AddEvent(Event{Time: now, Severity: "info", Kind: "xdr.dns_capture_capability_missing", Source: "kernel",
			Message: "The privileged core does not advertise the DNS_CAPTURE_* command family; DNS query visibility is unavailable (capability fact, not an XDR degradation)"})
	case known && !wasKnown:
		e.state.AddEvent(Event{Time: now, Severity: "info", Kind: "xdr.dns_capture_capability_available", Source: "kernel",
			Message: "Bounded DNS query capture (UDP/53 sendto/sendmsg) is available; query observations feed the multi-signal tunnelling analysis (observe-only)"})
	}
}

func (e *XDREngine) consumeDnsEvents(events []CoreDnsEvent, dropped uint64, now time.Time) {
	if e == nil || e.dnsTunnel == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	triggers := e.dnsTunnel.ObserveBatch(events, dropped, now, FlowTTLSeconds)
	if dropped > 0 {
		e.reportDnsOverflow(dropped, now)
	}
	for _, trigger := range triggers {
		e.recordDnsTunnelIncident(trigger, now)
	}
}

func (e *XDREngine) DNSObservationAvailable() bool {
	return e.dnsReportLockedProjection().Observation == "available"
}

func (e *XDREngine) DNSQueryObservedForPID(pid int, since time.Time) bool {
	if e == nil || e.dnsTunnel == nil {
		return false
	}
	return e.dnsTunnel.QueryObservedForPID(pid, since)
}

func (e *XDREngine) DNSReport() DNSReport {
	return e.dnsReportLockedProjection()
}
