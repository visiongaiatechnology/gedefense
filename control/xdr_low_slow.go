// STATUS: DIAMANT VGT SUPREME
package main

// S21 low-and-slow credential/honey-read correlation.
//
// The kernel openat probe emits observe-only events (kernel-probe kind 5) for
// common user-space credential and honey filename families. Two opens inside
// the short window arm the bounded egress taint in the kernel; the control
// plane correlates the same events per PID and, when the egress telemetry is
// available, also observes small loopback beacon flows. Three staged opens
// (or two opens followed by a small loopback beacon) produce one bounded XDR
// incident.
//
// The detector is intentionally conservative:
//   - the kernel taint is keyed by TGID and expires after 120 s;
//   - a single open by a legitimate tool never taints or alerts;
//   - at least three opens of at least two distinct pattern families are
//     required for the read-only path;
//   - per-PID state is pruned and bounded; each PID fires at most once per
//     cooldown window.
//
// It does not block file reads itself: fixed-inode credential protection stays
// the CRED_GUARD LSM policy. Containment for the low-and-slow case is the
// short-lived kernel egress taint, visible in the incident outcome.

import (
	"fmt"
	"sync"
	"time"
)

const (
	lowSlowOpenWindow       = 60 * time.Second
	lowSlowCooldown         = 5 * time.Minute
	lowSlowMinOpens         = 3
	lowSlowMinPatterns      = 2
	lowSlowMinFlows         = 1
	lowSlowMaxBeaconBytes   = 4096
	lowSlowMaxBeaconPackets = 8
	lowSlowMaxPIDs          = 1024
	lowSlowRuleID           = "XDR.S21.LOWSLOW_BEACON"
	lowSlowEventKind        = "xdr.low_slow_exfiltration"
)

type lowSlowOpenState struct {
	times    []time.Time
	patterns map[string]struct{}
	uid      uint32
	comm     string
	flows    int
}

type lowSlowHit struct {
	PID      int
	UID      uint32
	Comm     string
	Opens    int
	Patterns int
	Flows    int
}

// lowSlowDetector is embedded in XDREngine; its zero value is usable.
type lowSlowDetector struct {
	mu         sync.Mutex
	opens      map[int]*lowSlowOpenState
	lastFired  map[int]time.Time
	pruneAfter time.Time
}

func (d *lowSlowDetector) stateLocked(pid int, now time.Time) *lowSlowOpenState {
	if d.opens == nil {
		d.opens = make(map[int]*lowSlowOpenState)
	}
	if d.lastFired == nil {
		d.lastFired = make(map[int]time.Time)
	}
	if d.pruneAfter.IsZero() || now.Sub(d.pruneAfter) > lowSlowOpenWindow {
		cutoff := now.Add(-lowSlowOpenWindow)
		for key, entry := range d.opens {
			if len(entry.times) == 0 || !entry.times[len(entry.times)-1].After(cutoff) {
				delete(d.opens, key)
			}
		}
		for key, at := range d.lastFired {
			if now.Sub(at) > lowSlowCooldown {
				delete(d.lastFired, key)
			}
		}
		if len(d.opens) > lowSlowMaxPIDs {
			// Bounded fallback: a flood of distinct PIDs must not grow the map.
			for key := range d.opens {
				delete(d.opens, key)
				if len(d.opens) <= lowSlowMaxPIDs/2 {
					break
				}
			}
		}
		d.pruneAfter = now
	}
	state := d.opens[pid]
	if state == nil {
		state = &lowSlowOpenState{patterns: make(map[string]struct{})}
		d.opens[pid] = state
	}
	return state
}

func (d *lowSlowDetector) inCooldownLocked(pid int, now time.Time) bool {
	if at, ok := d.lastFired[pid]; ok && now.Sub(at) < lowSlowCooldown {
		return true
	}
	return false
}

func (d *lowSlowDetector) hitLocked(pid int, state *lowSlowOpenState, now time.Time) *lowSlowHit {
	if d.inCooldownLocked(pid, now) {
		return nil
	}
	if len(state.patterns) < lowSlowMinPatterns {
		return nil
	}
	stagedReads := len(state.times) >= lowSlowMinOpens
	readPlusBeacon := len(state.times) >= 2 && state.flows >= lowSlowMinFlows
	if !stagedReads && !readPlusBeacon {
		return nil
	}
	d.lastFired[pid] = now
	return &lowSlowHit{
		PID: pid, UID: state.uid, Comm: state.comm,
		Opens: len(state.times), Patterns: len(state.patterns), Flows: state.flows,
	}
}

// observeOpen consumes one kernel-probe kind 5 event. It returns a hit at most
// once per cooldown window.
func (d *lowSlowDetector) observeOpen(ev CoreKernelProbeEvent, now time.Time) *lowSlowHit {
	if d == nil || ev.PID <= 4 || now.IsZero() {
		return nil
	}
	pattern := ev.Detail
	if pattern == "" {
		pattern = fmt.Sprintf("code:%d", ev.DetailCode)
	}
	cutoff := now.Add(-lowSlowOpenWindow)
	d.mu.Lock()
	defer d.mu.Unlock()
	state := d.stateLocked(ev.PID, now)
	kept := state.times[:0]
	for _, at := range state.times {
		if at.After(cutoff) {
			kept = append(kept, at)
		}
	}
	state.times = append(kept, now)
	state.patterns[pattern] = struct{}{}
	if state.comm == "" {
		state.comm = ev.Comm
	}
	if state.uid == 0 {
		state.uid = ev.UID
	}
	// Two opens plus one small loopback beacon is the primary correlation.
	if len(state.times) >= 2 && len(state.patterns) >= 2 && state.flows >= lowSlowMinFlows {
		return d.hitLocked(ev.PID, state, now)
	}
	// Styx can be disabled; the repeated-read signal still stands on its own
	// after three staged opens from at least two pattern families.
	return d.hitLocked(ev.PID, state, now)
}

// observeFlows records small loopback TCP beacons from the kernel flow
// telemetry. It is optional enrichment: the repeated-open path also fires when
// Styx flow logging is off.
func (d *lowSlowDetector) observeFlows(events []CoreStyxFlowEvent, now time.Time) *lowSlowHit {
	if d == nil || now.IsZero() || len(events) == 0 {
		return nil
	}
	cutoff := now.Add(-lowSlowOpenWindow)
	d.mu.Lock()
	defer d.mu.Unlock()
	var hit *lowSlowHit
	for _, event := range events {
		if event.PID <= 4 || event.DstIP == nil || !event.DstIP.IsLoopback() {
			continue
		}
		if event.TxBytes > lowSlowMaxBeaconBytes || event.Packets > lowSlowMaxBeaconPackets {
			continue
		}
		state := d.opens[event.PID]
		if state == nil {
			continue
		}
		if len(state.times) == 0 || !state.times[len(state.times)-1].After(cutoff) {
			continue
		}
		state.flows++
		if hit == nil && len(state.times) >= 2 && len(state.patterns) >= 2 && state.flows >= lowSlowMinFlows {
			hit = d.hitLocked(event.PID, state, now)
		}
	}
	if hit != nil {
		return hit
	}
	return nil
}

func (e *XDREngine) recordLowSlowHit(hit lowSlowHit, now time.Time) {
	if e == nil || e.state == nil || hit.PID <= 0 {
		return
	}
	summary := fmt.Sprintf(
		"Low-and-slow credential/honey read pattern: pid=%d uid=%d comm=%s opens=%d patterns=%d small_loopback_beacons=%d",
		hit.PID, hit.UID, hit.Comm, hit.Opens, hit.Patterns, hit.Flows,
	)
	outcome := "repeated staged credential/honey opens observed; kernel low-slow egress taint armed (120s)"
	if hit.Flows > 0 {
		outcome = "repeated staged credential/honey opens followed by small loopback beacons; kernel low-slow egress taint armed (120s)"
	}
	node := AttackStoryNode{
		NodeID:     fmt.Sprintf("low-slow-%d-%d", hit.PID, now.UnixNano()),
		Timestamp:  now,
		Sensor:     "kernel-probe",
		Category:   "credential",
		EventType:  "LOW_SLOW_BEACON",
		EntityID:   fmt.Sprintf("pid:%d", hit.PID),
		Actor:      fmt.Sprintf("uid:%d", hit.UID),
		Severity:   "critical",
		Confidence: 90,
		CausalEdge: EdgePrivilegeEscalated,
		EventUUID:  randomID(),
		Metadata: map[string]string{
			"comm":     hit.Comm,
			"opens":    fmt.Sprintf("%d", hit.Opens),
			"patterns": fmt.Sprintf("%d", hit.Patterns),
			"flows":    fmt.Sprintf("%d", hit.Flows),
		},
	}
	node.Digest = node.ComputeNodeDigest()
	_ = e.state.RecordEvidence(EvidenceRecord{
		Severity: "critical", Kind: lowSlowEventKind, Source: "kernel",
		Message: summary, Target: fmt.Sprintf("pid:%d", hit.PID), Time: now,
	})
	e.appendIncident(XDRIncident{
		ID: randomID(), Time: now, Severity: "critical", Score: 150,
		PID: hit.PID, UID: hit.UID, Process: hit.Comm,
		RuleIDs: []string{lowSlowRuleID}, Categories: []string{"credential", "network", "exfiltration"},
		Summary: summary, Decision: "alert", Action: "egress-drop", Outcome: outcome,
		ExecutionChainID: node.NodeID, AttackStory: []AttackStoryNode{node}, EvidenceRoot: node.Digest,
	})
	e.state.AddEvent(Event{
		Time: now, Severity: "critical", Kind: lowSlowEventKind, Source: "kernel",
		Message: summary + "; " + outcome, Target: fmt.Sprintf("pid:%d", hit.PID),
	})
}
