// STATUS: DIAMANT VGT SUPREME
package main

// POINT 1 / P1-T5: the bounded kernel-decision -> XDR bridge (§7.4) and the
// honest ingestion bookkeeping that feeds GET /api/v1/titan/exec/{status,events}.
// The §3.3 event text wire parser and raw comm sanitizer moved into
// control/internal/titan/exec/events.go in Wave 4 / Titan S3.
//
// The kernel has already decided and enforced before any of this runs: a DENY
// record means the execve or the executable mmap was refused inside the LSM hook.
// Nothing here opens a second enforcement route - an event becomes mandatory
// evidence first, then a normal XDR incident whose CellCgroupID lets the existing
// CellGuard/response scanners act exactly as on every other incident.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// titanExecEventHistoryLimit bounds the read-only event history behind the
	// API. The kernel wire is stateless, so this is the only replay an operator
	// gets; it is deliberately small and contains kernel facts only.
	titanExecEventHistoryLimit = 64

	// titanExecDedupeBucketNS collapses identical kernel decisions inside one
	// second. The wire has no start_ticks, so pid+identity+hook+action+time bucket
	// is the strongest stable fingerprint available (§7.4).
	titanExecDedupeBucketNS = uint64(time.Second)

	// Cadences of the poll inside the existing 100 ms XDR tick (§7.4). A healthy
	// drain runs every 100 ms so a TITAN exec deny reaches the XDR decision window
	// with single-digit-to-low-hundred-millisecond TTFA; every failure or
	// capability fact backs off; the kernel health counters are sampled every ten
	// seconds.
	titanExecDrainInterval        = 100 * time.Millisecond
	titanExecDrainBackoff         = 10 * time.Second
	titanExecHealthInterval       = 10 * time.Second
	titanExecOverflowEventSpacing = time.Minute

	// titanExecCapabilityAvailable is the negotiation result the drain records when
	// the core proved the TITAN_EXEC_* command family. "unknown" and "missing" are
	// shared with the syncer status vocabulary (internal/titan/exec/status.go).
	titanExecCapabilityAvailable = "available"

	// titanExecSensorCause is the single degradation cause of this ingestion path.
	// A transient failure is journaled, a repeated one degrades XDR, and the next
	// clean poll clears it again (§8 "bei Wiederholung degraded nur für dieses Modul").
	titanExecSensorCause = "titan_exec_sensor"

	// titanExecPathMaxBytes bounds the /proc/<pid>/exe enrichment. The path is
	// evidence decoration only; the policy identity stays (dev, ino).
	titanExecPathMaxBytes = 512
)

// titanExecEventCounters is the bounded ingestion projection reported by the API.
// It counts observations, not policy state: EventsTotal counts every decoded
// record (including duplicates collapsed by the incident dedupe) and Incidents
// counts evidence-backed incidents.
type titanExecEventCounters struct {
	EventsTotal uint64
	Denies      uint64
	Audits      uint64
	Dropped     uint64
	ParseErrors uint64
	Incidents   uint64
}

// ------------------------------------------------------- event -> XDR bridge

// titanExecRuleID is the §7.4 rule vocabulary: deny records name the hook they
// enforced, audit records are observations only.
func titanExecRuleID(event CoreTitanExecEvent) string {
	if event.Action == titanExecActionAudit {
		return "TITAN.EXEC_AUDIT"
	}
	if event.Hook == titanExecHookMmap {
		return "TITAN.MMAP_DENIED"
	}
	return "TITAN.EXEC_DENIED"
}

func titanExecDecision(event CoreTitanExecEvent) string {
	if event.Action == titanExecActionDeny {
		return "deny-exec"
	}
	return "audit"
}

// titanExecEventFingerprint is the dedupe key of §7.4. The wire carries no
// start_ticks, so the time bucket is the only stable disambiguator between two
// identical decisions of the same pid in the same second.
func titanExecEventFingerprint(event CoreTitanExecEvent) string {
	return fmt.Sprintf("titan-exec:%d:%d:%d:%d:%d:%d", event.PID, event.Dev, event.Ino,
		event.Hook, event.Action, event.TsNS/titanExecDedupeBucketNS)
}

func titanExecIdentityTarget(event CoreTitanExecEvent) string {
	if event.Dev == 0 && event.Ino == 0 {
		// Null identity is legitimate (§3.2) but must never be reported as a
		// specific object; the summary names the reason instead.
		return ""
	}
	return fmt.Sprintf("dev:%d:ino:%d", event.Dev, event.Ino)
}

// titanExecProcessPath enriches one decision with the executable behind the pid.
// It is best-effort and bounded: /proc/<pid>/exe is a symlink read once, and
// every failure, overlong target or non-absolute result becomes "unknown". The
// path is never used as identity or for a decision.
func titanExecProcessPath(pid uint32) string {
	if pid == 0 {
		return "unknown"
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "unknown"
	}
	target = strings.TrimSuffix(target, " (deleted)")
	if target == "" || len(target) > titanExecPathMaxBytes || !filepath.IsAbs(target) ||
		strings.ContainsAny(target, "\x00\r\n\t") {
		return "unknown"
	}
	return target
}

func titanExecEventSummary(event CoreTitanExecEvent, path string) string {
	identity := "anonymous"
	if event.Dev != 0 || event.Ino != 0 {
		identity = fmt.Sprintf("dev=%d ino=%d", event.Dev, event.Ino)
	}
	return fmt.Sprintf("Titan exec gate %s on %s: pid=%d tgid=%d uid=%d gid=%d cgroup=%d reason=%s identity=%s comm=%q path=%s",
		titanExecActionName(event.Action), titanExecHookName(event.Hook), event.PID, event.TGID,
		event.UID, event.GID, event.CgroupID, titanExecReasonName(event.Reason), identity, event.Comm, path)
}

// recordCoreTitanExecEvent turns one kernel decision into XDR evidence and an
// incident. Evidence is written before any response decision (§7.4, §1.5); the
// incident then goes through the existing appendIncident path. There is no new
// response route: for a deny the kernel already blocked, so the existing
// respond() decision can only ever add a documented, evidence-backed action.
func (e *XDREngine) recordCoreTitanExecEvent(event CoreTitanExecEvent) {
	if e == nil || e.state == nil {
		return
	}
	if !e.claimFingerprint(titanExecEventFingerprint(event)) {
		return
	}
	path := titanExecProcessPath(event.PID)
	executable := ""
	if path != "unknown" {
		executable = path
	}
	severity := "high"
	score := 220
	evidenceKind := "titan.exec.denied"
	action := "deny"
	outcome := "blocked by kernel BPF-LSM before " + titanExecHookVerb(event.Hook) +
		" (kernel-side enforcement; no additional XDR response)"
	if event.Action == titanExecActionAudit {
		evidenceKind = "titan.exec.audited"
		score = 180
		action = "none"
		outcome = "audited, not blocked (kernel audit-only decision; no XDR response)"
	}
	summary := titanExecEventSummary(event, path)
	incident := XDRIncident{
		ID: randomID(), Time: time.Now().UTC(), Severity: severity, Score: score, ResponseScore: score,
		PID: int(event.PID), UID: event.UID, Process: event.Comm, Executable: executable,
		CellCgroupID: event.CgroupID, RuleIDs: []string{titanExecRuleID(event)},
		Categories: []string{"execution"}, Summary: summary,
		Decision: titanExecDecision(event), Action: action, Outcome: outcome,
	}
	if err := e.state.RecordEvidence(EvidenceRecord{
		Severity: severity, Kind: evidenceKind, Source: "titan-exec", Message: summary,
		Target: titanExecIdentityTarget(event),
	}); err != nil { // No evidence, no response (§1.5); the incident is still journalized and
		// says exactly why nothing was done.
		incident.Action, incident.Outcome = "none", "mandatory evidence commit failed; active response disabled"
	} else if event.Action == titanExecActionDeny {
		if degraded, _ := e.degradedState(); !degraded {
			if _, xdrMode := e.state.Modes(); xdrMode != "observe" {
				// The kernel already blocked. The existing respond() decision is
				// consulted so a future response rule can never bypass this gate,
				// but "deny-exec" is not a response decision: the outcome keeps the
				// kernel fact and never claims a second freeze.
				if responseAction, responseOutcome := e.respond(incident); responseAction != "none" {
					incident.Action = "deny+" + responseAction
					incident.Outcome = incident.Outcome + "; " + responseOutcome
				}
			}
		}
	}
	e.titanExecMu.Lock()
	e.titanExecStats.Incidents++
	e.titanExecMu.Unlock()
	e.appendIncident(incident)
}

// recordTitanExecBatch projects one drained batch: counters and bounded history
// first, then evidence-backed incidents, then the visibility loss. A non-empty
// dropped delta is reported and degraded only after it repeats - never silently
// accepted (§7.4 "kein stilles OK").
func (e *XDREngine) recordTitanExecBatch(events []CoreTitanExecEvent, dropped uint64, now time.Time) bool {
	if e == nil || e.state == nil {
		return dropped == 0
	}
	e.titanExecMu.Lock()
	e.titanExecStats.EventsTotal += uint64(len(events))
	for _, event := range events {
		if event.Action == titanExecActionDeny {
			e.titanExecStats.Denies++
		} else {
			e.titanExecStats.Audits++
		}
	}
	if len(events) > 0 {
		e.titanExecHistory = append(e.titanExecHistory, events...)
		if over := len(e.titanExecHistory) - titanExecEventHistoryLimit; over > 0 {
			e.titanExecHistory = append([]CoreTitanExecEvent(nil), e.titanExecHistory[over:]...)
		}
	}
	e.titanExecMu.Unlock()
	for _, event := range events {
		e.recordCoreTitanExecEvent(event)
	}
	if dropped == 0 {
		return true
	}
	e.titanExecMu.Lock()
	e.titanExecStats.Dropped += dropped
	report := e.titanExecLastOverflowEvent.IsZero() ||
		now.Sub(e.titanExecLastOverflowEvent) >= titanExecOverflowEventSpacing
	if report {
		e.titanExecLastOverflowEvent = now
	}
	e.titanExecMu.Unlock()
	if report {
		e.state.AddEvent(Event{Severity: "high", Kind: "xdr.titan_exec_overflow", Source: "titan-exec",
			Message: fmt.Sprintf("The kernel Titan exec gate reported %d dropped decision events; XDR visibility is reduced and does not claim that no exec/mmap decision was made", dropped)})
	}
	if effectiveTitanExecFabricSettings(e.runtimeSettings()).Enabled {
		e.noteTitanExecSensorFailure(fmt.Sprintf("kernel titan exec ring reported %d dropped decision events", dropped))
	}
	return false
}
