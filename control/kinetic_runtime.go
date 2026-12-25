// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
)

const (
	kineticPollInterval      = 100 * time.Millisecond
	kineticHealthInterval    = 1 * time.Second
	kineticSweepInterval     = 5 * time.Second
	kineticOfflineAfterFails = 5
	// Each IPC response carries at most twelve events. Sixteen batches per
	// 100 ms poll give the drain ~1,920 events/s of headroom, which is well above
	// the per-second aggregate rate emitted by a sustained flood after the
	// kernel-side batching change.
	kineticMaxDrainBatches = 16
	// kineticDrainDegradeAfterFails is deliberately separate from kineticOfflineAfterFails.
	// The health probe measures the enforcement path; the drain measures sample transport.
	// One failed drain says nothing about whether the XDP hook is still there, so it takes a
	// sustained transport failure before the observation itself is called degraded.
	kineticDrainDegradeAfterFails = 5
	// AP E1: the strike cache flushes at most one consolidated event per window.
	kineticStrikeFlushInterval = 10 * time.Second
)

// startKineticRuntime closes the production path that previously existed only
// in tests: kernel RingBuf -> authenticated Core IPC -> KineticEngine -> safe
// response -> signed policy/evidence. The runtime is deliberately started only
// after the dashboard listener has been created, so startup failures remain
// observable through the normal service lifecycle.
func (s *APIServer) startKineticRuntime() {
	enabled := s.cfg.Kinetic.Enabled
	if s.settings != nil {
		enabled = s.settings.Get().Kinetic.Enabled
	}
	s.setKineticRuntimeEnabled(enabled)
}

func (s *APIServer) setKineticRuntimeEnabled(enabled bool) {
	s.kineticRuntimeMu.Lock()
	defer s.kineticRuntimeMu.Unlock()
	if !enabled {
		if s.kineticCancel != nil {
			s.kineticCancel()
			s.kineticCancel = nil
		}
		s.setKineticSensorState(CoverageDisabled, "disabled", "Kinetic Defense disabled by configuration")
		return
	}
	if s.kineticCancel != nil {
		return
	}
	if s.kinetic == nil {
		s.setKineticSensorState(CoverageOffline, "failed", "Kinetic Defense engine unavailable")
		return
	}
	if s.core == nil {
		s.setKineticSensorState(CoverageOffline, "failed", "Rust Core client unavailable")
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.kineticCancel = cancel
	go s.runKineticRuntime(ctx)
}

func (s *APIServer) runKineticRuntime(ctx context.Context) {
	poll := time.NewTicker(kineticPollInterval)
	healthTick := time.NewTicker(kineticHealthInterval)
	sweep := time.NewTicker(kineticSweepInterval)
	strikeFlush := time.NewTicker(kineticStrikeFlushInterval)
	defer poll.Stop()
	defer healthTick.Stop()
	defer sweep.Stop()
	defer strikeFlush.Stop()

	eventFailures := 0
	healthFailures := 0
	var lastHealth *CoreIngressHealth

	// Ask for the enforcement path's own counters before the first tick. The startup self-check runs
	// immediately after the server is ready and treats "the sensor has not been verified yet" as a
	// blocking module; without this first probe a restart could be reported as unhealthy merely
	// because the sensor was one second younger than the checklist.
	s.probeIngressHealth(&eventFailures, &healthFailures, &lastHealth)

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-poll.C:
			var pollErr error
			for batch := 0; batch < kineticMaxDrainBatches; batch++ {
				events, err := s.core.IngressEvents()
				if err != nil {
					pollErr = err
					break
				}
				for _, raw := range events {
					generated := s.kinetic.IngestPacket(IngressPacket{
						Family: raw.Family, Protocol: raw.Protocol, TCPFlags: raw.TCPFlags, AttemptCount: uint32(raw.AttemptCount),
						SrcIP: raw.Source, DstIP: raw.Destination, SrcPort: raw.SrcPort, DstPort: raw.DstPort,
						Packets: raw.Packets, SYNCount: raw.SYNCount, ACKCount: raw.ACKCount, Bytes: raw.Bytes,
						WindowEpoch: raw.WindowEpoch, Timestamp: now.UTC(),
					})
					s.handleKineticDecisions(generated)
				}
				if len(events) == 0 {
					break
				}
			}
			if pollErr != nil {
				eventFailures++
				status, selfTest, reason := evaluateKineticSensorHealth(eventFailures, healthFailures, lastHealth, lastHealth)
				s.setKineticSensorState(status, selfTest, fmt.Sprintf("%s; event drain: %v", reason, pollErr))
				continue
			}
			eventFailures = 0
		case <-healthTick.C:
			s.probeIngressHealth(&eventFailures, &healthFailures, &lastHealth)
		case now := <-strikeFlush.C:
			if s.kinetic != nil {
				s.kinetic.FlushKineticStrikeSummary(now.UTC())
			}
		case now := <-sweep.C:
			// The Kinetic runtime owns only detector bucket ageing here. Temporary
			// network-policy expiry is owned by the single central expiry worker in
			// main.go. Having two independent expiry consumers raced State.Expired(),
			// which could make policy persistence/evidence nondeterministic.
			s.kinetic.Sweep(now.UTC())
		}
	}
}

// probeIngressHealth asks the core for the enforcement path's own counters and republishes the
// verdict. It runs once before the ticker loop, so the startup self-check sees a verified sensor on
// its first pass instead of reporting a sensor that is merely a second younger than the checklist.
func (s *APIServer) probeIngressHealth(eventFailures, healthFailures *int, lastHealth **CoreIngressHealth) {
	current, err := s.core.IngressHealth()
	if err != nil {
		(*healthFailures)++
		status, selfTest, reason := evaluateKineticSensorHealth(*eventFailures, *healthFailures, *lastHealth, nil)
		s.setKineticSensorState(status, selfTest, fmt.Sprintf("%s; health query: %v", reason, err))
		return
	}
	*healthFailures = 0
	s.state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
		t.KernelEventsEmitted = current.EventsEmitted
		t.KernelRingDrops = current.RingDrops
		t.KernelTrackInsertFailures = current.TrackInsertFailures
		t.IngressMode = current.Mode
	})
	status, selfTest, reason := evaluateKineticSensorHealth(*eventFailures, *healthFailures, *lastHealth, &current)
	s.setKineticSensorState(status, selfTest, reason)
	copyHealth := current
	*lastHealth = &copyHealth
}

// evaluateKineticSensorHealth keeps the two facts a sensor reports apart.
//
// The health probe is asked of the core and reads the XDP program's own counters: it answers
// "is the enforcement path present". A failed event drain answers "did this batch of samples
// arrive intact". Treating the second as the first is what disarmed the host: one rejected
// kernel sample made the platform declare a mandatory sensor degraded, and the release gate
// then removed the entire kernel blocklist on the strength of it - repeatedly, because the
// rejected samples recur, and for twenty hours because the fall-back was a latch.
//
// The verdict is therefore driven by the enforcement path alone. Sample-transport failures are
// named and counted, and only a sustained run of them degrades the observation - and even then
// they never touch enforcement, which the release gate governs by the enforcement path.
//
// Ring-buffer and tracking-map pressure is telemetry loss, not an enforcement verdict. Under a
// packet flood the XDP program can legitimately report increased ring_drops while the kernel
// blocklist continues to drop packets. Degrading the mandatory sensor on that pressure makes the
// release gate pause automatic decisions during exactly the burst the data plane is surviving.
// The pressure is therefore published in the reason and the existing kernel counters, while the
// sensor remains online as long as the enforcement-path health probes answer.
func evaluateKineticSensorHealth(eventFailures, healthFailures int, previous, current *CoreIngressHealth) (SensorCoverageStatus, string, string) {
	if healthFailures >= kineticOfflineAfterFails {
		return CoverageOffline, "failed", fmt.Sprintf("kernel ingress enforcement path is unavailable (health_failures=%d)", healthFailures)
	}
	if healthFailures > 0 {
		return CoverageDegraded, "degraded", fmt.Sprintf("kernel ingress enforcement path is unstable (health_failures=%d)", healthFailures)
	}
	if current == nil {
		return CoverageOffline, "unverified", "kernel ingress health has not been verified"
	}
	pressureNote := ""
	if previous != nil && (current.RingDrops > previous.RingDrops || current.TrackInsertFailures > previous.TrackInsertFailures) {
		pressureNote = fmt.Sprintf(
			"; kernel ingress telemetry pressure observed (ring_drops=%d tracking_insert_failures=%d), enforcement path unaffected",
			current.RingDrops, current.TrackInsertFailures,
		)
	}
	if eventFailures >= kineticDrainDegradeAfterFails {
		return CoverageDegraded, "degraded", fmt.Sprintf(
			"kernel ingress sample transport failed %d times consecutively while the enforcement path stayed verified (events emitted=%d)",
			eventFailures, current.EventsEmitted,
		)
	}
	sampleNote := ""
	if eventFailures > 0 {
		sampleNote = fmt.Sprintf("; %d recovered sample drain failure(s), enforcement path unaffected", eventFailures)
	}
	if current.EventsEmitted == 0 {
		return CoverageOnline, "pass", "kernel ingress program and bounded health maps verified; no ingress events emitted yet" + sampleNote + pressureNote
	}
	// The hook is named in the reason. A pass on native XDP and a pass on TC ingress are
	// not the same statement about a host, and reporting both as "verified kernel ingress
	// producer" hid which one the operator actually has.
	return CoverageOnline, "pass", fmt.Sprintf("verified kernel ingress producer via %s (%d events emitted)%s%s", describeIngressMode(current.Mode), current.EventsEmitted, sampleNote, pressureNote)
}

// describeIngressMode turns the mode token into something an operator can read, and
// states plainly when the core did not report one rather than implying native XDP.
func describeIngressMode(mode string) string {
	switch mode {
	case "NATIVE_XDP":
		return "native XDP in the driver path"
	case "GENERIC_XDP":
		return "generic XDP (the driver has no native hook)"
	case "TC_INGRESS":
		return "TC ingress (no XDP was available, enforcement is at the traffic-control layer)"
	case "":
		return "an unreported hook (the core did not state its enforcement mode)"
	default:
		return mode
	}
}

func (s *APIServer) setKineticSensorState(status SensorCoverageStatus, selfTest, reason string) {
	now := time.Now().UTC()
	coverage := SensorCoverage{
		Name: "xdp_ingress", Layer: LayerIngressNetwork, Status: status, Required: true,
		SelfTest: selfTest, CoverageReason: reason,
	}
	if status == CoverageOnline {
		coverage.LastOK = &now
	} else {
		coverage.LastError = reason
	}
	s.state.SetSensorCoverage(coverage)

	globalNetworkMode, _ := s.state.Modes()
	kinetic := KineticRuntimeSettings{Enabled: s.cfg.Kinetic.Enabled, EnforcementMode: s.cfg.Kinetic.EnforcementMode}
	if s.settings != nil {
		kinetic = s.settings.Get().Kinetic
	}
	s.state.UpdateKineticTelemetry(func(t *KineticTelemetry) {
		if t.Layers == nil {
			t.Layers = make(map[DefenseLayer]DefenseLayerState)
		}
		mode := EnforcementObserve
		if globalNetworkMode == "enforce" {
			switch kinetic.EnforcementMode {
			case "contain":
				mode = EnforcementContain
			case "block":
				mode = EnforcementBlock
			}
		}
		healthy := status == CoverageOnline
		t.Layers[LayerIngressNetwork] = DefenseLayerState{
			Layer: LayerIngressNetwork, DetectionEnabled: kinetic.Enabled,
			DetectionHealthy: healthy, EnforcementMode: mode,
			EnforcementHealthy: healthy || mode == EnforcementObserve,
			Coverage:           status, ModeReason: reason,
		}
	})
	if status != CoverageOnline && s.release != nil {
		// Do not wait for the slower periodic release evaluator while an enforced
		// Kinetic sensor is known to be degraded/offline. Evaluate immediately so
		// AutoDegrade can clear active response state before more decisions arrive.
		s.release.Evaluate()
	}
}

func (s *APIServer) handleKineticDecisions(events []KineticEvent) {
	if len(events) == 0 || s.kineticResponse == nil {
		return
	}
	// Several rules can fire for the same packet aggregate. Execute at most one
	// response per target per ingestion batch to avoid artificial reputation/TTL
	// escalation caused by correlated signals from the same observation.
	strongest := make(map[string]KineticEvent)
	for _, event := range events {
		if event.Action != "contain" && event.Action != "block" {
			continue
		}
		target := kineticEventTarget(event)
		if target == "" {
			continue
		}
		current, exists := strongest[target]
		if !exists || event.Score > current.Score || (event.Score == current.Score && event.Confidence > current.Confidence) {
			strongest[target] = event
		}
	}

	now := time.Now().UTC()
	pending := make([]pendingKineticBlock, 0, len(strongest))
	for target, event := range strongest {
		banTTL := s.cfg.Kinetic.BanTTLSeconds
		if s.settings != nil && s.settings.Get().Kinetic.BanTTLSeconds > 0 {
			banTTL = s.settings.Get().Kinetic.BanTTLSeconds
		}
		ttl := time.Duration(banTTL) * time.Second
		decision := NetworkDecision{
			Target: target, RuleIDs: []string{event.RuleID}, Score: event.Score,
			Confidence: event.Confidence, ContributorCount: kineticContributorCount(event), SuggestedAction: event.Action, BaseTTL: ttl,
			Reason: event.Decision, EvidenceRoot: event.EvidenceID, Timestamp: event.Time,
		}
		entry, err := s.kineticResponse.ExecuteDecision(decision)
		if err != nil {
			if errors.Is(err, ErrAlreadyEnforced) {
				continue
			}
			severity := "low"
			kind := "kinetic.response_suppressed"
			expectedSuppression := errors.Is(err, ErrAllowlistProtected) || errors.Is(err, ErrBroadSectorProtected) ||
				errors.Is(err, ErrSubnetEvidenceLow) || errors.Is(err, ErrRateLimitThrottled) || errors.Is(err, ErrEmergencyStopActive) || errors.Is(err, ErrResponseNotReady) || errors.Is(err, ErrAutoContainDisabled)
			expectedSuppression = expectedSuppression || errors.Is(err, ErrSuppressedByTestMode)
			// GF-004: a host self-IP target is refused on purpose. It is an
			// expected safety suppression (low severity, counted as suppressed),
			// never a failed response or a rollback trigger.
			expectedSuppression = expectedSuppression || errors.Is(err, ErrSelfBanPrevented)
			if expectedSuppression {
				s.kineticResponse.RecordSuppressed()
			} else {
				severity = "high"
				kind = "kinetic.response_failed"
				s.kineticResponse.RecordFailure()
			}
			s.state.AddEvent(Event{Time: event.Time, Severity: severity, Kind: kind, Source: "kinetic_response_engine", Message: fmt.Sprintf("%s: %v", event.RuleID, err), Target: target})
			if errors.Is(err, ErrKernelStateDivergent) && s.release != nil {
				_ = s.release.FailSafe("kinetic kernel apply compensation failed")
			}
			continue
		}
		pending = append(pending, pendingKineticBlock{event: event, decision: decision, entry: entry})
	}
	s.commitKineticBlockBatch(pending, now)
}

// kineticPersistPolicyForTest lets tests count signed-policy persists without a real store.
var kineticPersistPolicyForTest func(policy policyPersistence, cfg Config, state *State) error

// persistKineticPolicyBatch is the one persist call per applied-tick batch.
func persistKineticPolicyBatch(policy policyPersistence, cfg Config, state *State) error {
	if kineticPersistPolicyForTest != nil {
		return kineticPersistPolicyForTest(policy, cfg, state)
	}
	return persistPolicy(policy, cfg, state)
}

// pendingKineticBlock is one kernel block that awaits the shared batch commit.
type pendingKineticBlock struct {
	event    KineticEvent
	decision NetworkDecision
	entry    BlockEntry
}

// commitKineticBlockBatch persists the signed policy once for the whole tick and then
// commits/announces the applied blocks as one batch record. Per-entry rollback stays
// fail-closed: a persistence failure rolls back every applied entry before returning.
func (s *APIServer) commitKineticBlockBatch(pending []pendingKineticBlock, now time.Time) {
	if len(pending) == 0 || s.kineticResponse == nil {
		return
	}
	if err := persistKineticPolicyBatch(s.policy, s.cfg, s.state); err != nil {
		for _, item := range pending {
			rollbackErr := s.kineticResponse.RollbackApplied(item.entry)
			s.kineticResponse.RecordApplyRollback(item.decision, item.entry, err, rollbackErr)
			if rollbackErr != nil && s.release != nil {
				_ = s.release.FailSafe("kinetic block policy rollback failed")
			}
		}
		s.state.AddEvent(Event{Time: now, Severity: "critical", Kind: "kinetic.policy_persist_failed", Source: "kinetic_runtime",
			Message: fmt.Sprintf("signed policy persistence failed for %d blocked target(s): %v", len(pending), err)})
		return
	}
	committed := make([]pendingKineticBlock, 0, len(pending))
	for _, item := range pending {
		// AP-E-01: commit the in-memory containment without one ledger
		// signature/fsync per target. The whole tick writes one aggregate
		// record below, so a 5.000-IP botnet burst costs O(1) evidence
		// transactions instead of 5.000.
		if _, ok := s.kineticResponse.CommitAppliedState(item.decision, item.entry); !ok {
			continue
		}
		committed = append(committed, item)
	}
	if len(committed) == 0 {
		return
	}
	targets := make([]string, 0, 8)
	seen := make(map[string]struct{}, len(committed))
	for _, item := range committed {
		if len(targets) >= 8 {
			break
		}
		if _, exists := seen[item.entry.Target]; exists {
			continue
		}
		seen[item.entry.Target] = struct{}{}
		targets = append(targets, item.entry.Target)
	}
	batchRecord := EvidenceRecord{
		ID:       randomID(),
		Time:     now,
		Severity: "high",
		Kind:     "kinetic_containment_batch",
		Source:   "kinetic_response_engine",
		Message: fmt.Sprintf("Contained %d target(s) in one batch: %s%s",
			len(committed), strings.Join(targets, ","), kineticBatchOverflowSuffix(len(committed), len(targets))),
		Target: "kinetic-ingress-batch",
	}
	if err := s.state.RecordEvidenceBatch([]EvidenceRecord{batchRecord}); err != nil {
		s.kineticResponse.RecordFailure()
		s.state.AddEvent(Event{Time: now, Severity: "critical", Kind: "kinetic.evidence_commit_failed", Source: "kinetic_response_engine",
			Message: fmt.Sprintf("batched containment evidence commit failed for %d target(s): %v", len(committed), err), Target: "kinetic-ingress-batch"})
		if s.release != nil {
			_ = s.release.FailSafe("kinetic containment evidence commit failed")
		}
		return
	}
	s.state.AddEvent(Event{Time: now, Severity: "high", Kind: "kinetic.block_batch", Source: "kinetic_response_engine",
		Message: fmt.Sprintf("kinetic ingress block batch applied: count=%d targets=%s", len(committed), strings.Join(targets, ",")), Target: "ingress"})
	if s.kineticXDR != nil {
		xdrBlocks := make([]kinetic.XDRBatchBlock, 0, len(committed))
		for _, item := range committed {
			xdrBlocks = append(xdrBlocks, kinetic.XDRBatchBlock{RuleID: item.event.RuleID, Target: item.entry.Target})
		}
		s.kineticXDR.RecordBlockBatchContext(xdrBlocks, now)
	}
}

// kineticBatchOverflowSuffix keeps the aggregate evidence message bounded while
// still naming that the visible target list is only a sample.
func kineticBatchOverflowSuffix(count, shown int) string {
	if count <= shown {
		return ""
	}
	return fmt.Sprintf(" (showing %d of %d)", shown, count)
}
func kineticContributorCount(event KineticEvent) int {
	if event.Metadata == nil {
		return 0
	}
	v, ok := event.Metadata["active_sources"]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case int:
		return n
	case int32:
		return int(n)
	case int64:
		return int(n)
	case uint:
		return int(n)
	case uint32:
		return int(n)
	case uint64:
		if n > uint64(^uint(0)>>1) {
			return 0
		}
		return int(n)
	case float64:
		if n < 0 || n != float64(int(n)) {
			return 0
		}
		return int(n)
	default:
		return 0
	}
}

func kineticEventTarget(event KineticEvent) string {
	switch event.RuleID {
	case "NET.INGRESS.SUBNET_V4", "NET.INGRESS.SUBNET_V6":
		return event.Subnet
	case "NET.INGRESS.WIDE_V4":
		return "" // campaign correlation only; broad automatic blocks are forbidden.
	default:
		return event.SourceIP
	}
}
