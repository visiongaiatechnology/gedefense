// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func DescribeL7Coverage(coverage string) string {
	switch coverage {
	case "OFFLINE":
		return "L7 service is not healthy"
	case "INLINE_DEGRADED":
		return "inline L7 listener is degraded"
	case "NO_TRAFFIC_WARNING":
		return "L7 service is alive but no HTTP or TLS inspection traffic has traversed it for more than five minutes"
	case "TLS_NOT_IN_PATH":
		return "HTTP inspection traffic is active, but TLS inspection is enabled and no ClientHello telemetry has reached the TLS sensor"
	case "READY_NOT_ATTACHED":
		return "L7 engine is healthy; no inline listener or producer is attached, so the engine is available but not in the traffic path"
	case "HEALTHY_AWAITING_TRAFFIC":
		return "L7 service is healthy and awaiting its first verified inspection"
	case "TRAFFIC_ACTIVE":
		return "verified application-layer inspection traffic is active"
	default:
		return "L7 subsystem disabled"
	}
}

func (s *L7Service) publishStatus(healthy bool) {
	if s.state == nil {
		return
	}
	s.lastErrMu.RLock()
	lastErr := s.lastErr
	s.lastErrMu.RUnlock()
	s.tlsLastErrMu.RLock()
	tlsLastErr := s.tlsLastErr
	s.tlsLastErrMu.RUnlock()
	var last *time.Time
	if raw := s.lastUnix.Load(); raw > 0 {
		t := time.Unix(0, raw).UTC()
		last = &t
	}
	var tlsLast *time.Time
	if raw := s.tlsLastUnix.Load(); raw > 0 {
		t := time.Unix(0, raw).UTC()
		tlsLast = &t
	}
	fpVersion, fpSource, fpSignatures, fpProfiles := s.engine.TLSFingerprintStatus()
	uptime := int64(time.Since(s.startedAt).Seconds())
	snapshot := s.snapshot()
	desired := s.cfg
	if snapshot != nil {
		desired = snapshot.cfg
	}
	s.state.UpdateL7Status(func(status *state.L7Status) {
		status.Enabled = s.cfg.Enabled
		status.Mode = desired.Mode
		status.Healthy = healthy
		status.Socket = s.cfg.Socket
		status.RequestsTotal = s.requests.Load()
		status.FindingsTotal = s.findings.Load()
		status.BlockedTotal = s.blocked.Load()
		status.RateLimitedTotal = s.rateLimited.Load()
		status.RejectedTotal = s.rejected.Load()
		status.ActiveConnections = s.active.Load()
		status.LastInspection = last
		status.LastError = lastErr
		status.TLSEnabled = desired.TLSEnabled
		status.TLSHandshakesTotal = s.tlsHandshakes.Load()
		status.TLSFindingsTotal = s.tlsFindings.Load()
		status.TLSLastHandshake = tlsLast
		// An enabled TLS inspector without a configured server scope used to
		// silently accept every SNI. The degraded policy state is published here
		// so the deactivation is visible instead of implicit (FIND-022).
		tlsStatusErr := tlsLastErr
		if problem := tlsAllowedDomainsPolicyProblem(desired); problem != "" {
			if tlsStatusErr != "" {
				tlsStatusErr = problem + "; last TLS error: " + tlsStatusErr
			} else {
				tlsStatusErr = problem
			}
		}
		status.TLSLastError = tlsStatusErr
		status.TLSFingerprintVersion = fpVersion
		status.TLSFingerprintSource = fpSource
		status.TLSFingerprintSignatures = fpSignatures
		status.TLSFingerprintProfiles = fpProfiles
		// The requirement is decided before the verdict, because the verdict consults
		// it: TLS silence is only a finding when coverage was asked for.
		status.CoverageRequired = l7CoverageRequired(s.cfg.CoverageRequired, s.cfg.Enabled,
			s.cfg.InlineEnabled || status.RequestsTotal+status.InlineRequestsTotal > 0 || status.TLSHandshakesTotal > 0)
		status.Coverage = EvaluateL7Coverage(*status, uptime)
		status.TrafficPathVerified = status.Coverage == "TRAFFIC_ACTIVE"
		status.TLSPathVerified = !status.TLSEnabled || status.TLSHandshakesTotal > 0
		// Attachment and producer presence are published separately from coverage, so
		// the interface can show engine health, path attachment and verified traffic as
		// three independent facts instead of one collapsed verdict.
		status.RequestsSeen = status.RequestsTotal + status.InlineRequestsTotal
		status.ProducerAttached = status.RequestsTotal > 0
		status.TrafficPathAttached = status.InlineEnabled || status.RequestsSeen > 0 || status.TLSHandshakesTotal > 0
		if status.LastInspection != nil {
			status.LastRequestAt = status.LastInspection
		}
		if status.ProducerAttached && status.LastInspection != nil {
			status.LastProducerSeen = status.LastInspection
		}
		status.CoverageReason = DescribeL7Coverage(status.Coverage)
		// The web surface is discovered here rather than at startup, so a server that
		// is installed after the service started is still seen on the next pass.
		status.WebSurface = DiscoverWebSurface()
		// MISWIRED is the state that matters most to an operator: this host serves web
		// traffic, L7 is enabled, and none of that traffic is reaching it. It is derived
		// from two observations and never asserted from configuration alone.
		status.Miswired = status.Enabled && status.WebSurface.ExpectsHTTP && !status.TrafficPathAttached
		status.WebSurfaceNote = DescribeWebSurface(status.WebSurface, status.TrafficPathAttached)
		if status.Miswired && status.Coverage != "OFFLINE" {
			status.CoverageReason = status.WebSurfaceNote
		}
	})

	// Whether the traffic path is mandatory is a separate question from whether the
	// engine is enabled. Treating `enabled` as `required` meant an operator who turned
	// the engine on before wiring a producer into it got a permanently degraded
	// platform for a deployment that was simply not finished yet.
	s.state.SetSensorCoverage(DeriveL7SensorCoverage(s.state.SnapshotL7(), healthy))
}

// deriveL7SensorCoverage turns the L7 status into the Kinetic sensor entry.
//
// It is a pure function of the status, and it is called from two places: here, when the
// inspection service publishes, and from State.Snapshot, when the coverage is read.
//
// The second caller is the point. This entry was written only by the publisher, which runs
// on the inspection service's own events. The inline edge changes the L7 verdict without
// ever calling it - the edge has no access to this service - so the sensor entry recorded
// the verdict from the moment it was last written and kept it. A host was found serving
// coverage "HEALTHY_AWAITING_TRAFFIC" from the L7 status while the Kinetic summary beside
// it still read "inline L7 listener is degraded", and Kinetic reported the whole platform
// degraded on the strength of a sentence that had stopped being true.
// inlineDegradedReason names the listener's own report beside the verdict that it is
// degraded. Both are facts, and an operator needs both to decide what to do about it.
func inlineDegradedReason(status state.L7Status) string {
	if detail := strings.TrimSpace(status.InlineLastError); detail != "" {
		return status.CoverageReason + ": " + detail
	}
	return status.CoverageReason
}

func DeriveL7SensorCoverage(status state.L7Status, healthy bool) SensorCoverage {
	coverageStatus := CoverageOnline
	coverageReason := "verified L7 inspection traffic active"
	selfTest := "pass"
	if !status.Enabled {
		coverageStatus, coverageReason, selfTest = CoverageDisabled, "L7 disabled by configuration", "disabled"
	} else if !healthy {
		coverageStatus, coverageReason, selfTest = CoverageOffline, "L7 service is offline", "failed"
	} else {
		switch {
		case status.Coverage == "INLINE_DEGRADED":
			// The verdict names the condition; the service also records what it reported.
			//
			// Keeping only the verdict left an operator with a degradation, no cause and no
			// trace: the error text is held for the lifetime of the process and the
			// transition is not logged, so "inline L7 listener is degraded" could describe
			// a transient accept error, a socket that would not bind, or a listener that
			// had genuinely stopped. Appending it changes no verdict and no gate - it stops
			// the panel from withholding the one fact that explains the sentence.
			coverageStatus, coverageReason, selfTest = CoverageDegraded, inlineDegradedReason(status), "failed"
		case status.Coverage == "READY_NOT_ATTACHED" && !status.CoverageRequired:
			// The engine is healthy and nothing is attached. Reporting this as
			// not_applicable is what allows the sidebar and Kinetic to agree: the
			// platform is nominal, and the L7 layer is available rather than failing.
			coverageStatus = CoverageNotApplicable
			coverageReason = "L7 engine is healthy; no traffic path is attached and coverage is not required"
			selfTest = "ready-not-attached"
		case status.Coverage == "HEALTHY_AWAITING_TRAFFIC" || status.Coverage == "NO_TRAFFIC_WARNING" || status.Coverage == "TLS_NOT_IN_PATH" || status.Coverage == "READY_NOT_ATTACHED":
			// Coverage is required, so silence from an attached path is a real fault.
			//
			// "Awaiting traffic" is included deliberately, and it does not mean the engine
			// is unwell. An operator who declared L7 mandatory has declared that no
			// verified request through the path is a gap, and the release gate refuses the
			// promotion from Canary to Enforce on exactly that condition (release_test.go,
			// which proves the fixture derives a mandatory gap so that a later change to
			// this branch cannot make it pass for the wrong reason).
			//
			// An attempt was made to treat a freshly attached path as nominal, on the
			// grounds that the traffic counters live in memory and a restart resets them.
			// It was reverted: it removed the gate. The contradiction an operator reported
			// was never this verdict. It was the sentence printed beside it, which belonged
			// to the ingress producer, and an inspected-request count that ignored the
			// inline listener.
			coverageStatus, coverageReason, selfTest = CoverageDegraded, status.CoverageReason, "awaiting-traffic"
		}
	}
	cov := SensorCoverage{Name: "l7_application", Layer: LayerApplicationL7, Status: coverageStatus, Required: status.CoverageRequired, SelfTest: selfTest, CoverageReason: coverageReason}
	// The timestamps are taken from the status rather than from the clock, so that a
	// derivation performed while reading reports the same observation as one performed
	// while publishing. Reading a snapshot must not look like a fresh measurement.
	if coverageStatus == CoverageOnline {
		observed := status.LastInspection
		if observed == nil {
			observed = status.LastRequestAt
		}
		cov.LastOK = observed
	} else if coverageStatus == CoverageOffline || coverageStatus == CoverageDegraded {
		cov.LastError = coverageReason
	}
	return cov
}

// l7CoverageRequired decides whether an idle L7 engine degrades the platform.
//
// Enabling the engine and wiring it into the traffic path are two decisions, and the
// earlier code treated them as one: `Required: cfg.Enabled` made every enabled engine
// mandatory, so an operator who turned L7 on before attaching a producer received a
// permanently degraded platform for a deployment that was simply not finished.
//
//	auto     - mandatory once something is actually attached
//	required - always mandatory
//	optional - never mandatory
//
// An unrecognised mode falls back to auto, which is the conservative reading: it
// degrades only when a path exists and has gone silent.
func l7CoverageRequired(mode string, enabled, attached bool) bool {
	if !enabled {
		return false
	}
	switch mode {
	case "required":
		return true
	case "optional":
		return false
	default:
		return attached
	}
}
func (s *L7Service) Errors() <-chan error { return s.errors }

func (s *L7Service) Shutdown(ctx context.Context) error {
	if !s.cfg.Enabled || s.server == nil {
		return nil
	}
	err := s.server.Shutdown(ctx)
	removeErr := os.Remove(s.cfg.Socket)
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return errors.Join(err, removeErr)
	}
	return err
}
