// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Welle 4 / W4-I3b: kernel-mitigation guard state machine, types and the first
// half of the API (constants, MitigationCore, Status, Plan, auxiliary adoption,
// Apply/ApplyAutomatic), moved 1:1 from control/mitigation_guard.go. The second
// half (apply/fail/finish, Rollback, watcher, probes, emit, Close, default
// probes) is the sibling mitigation_guard_lifecycle.go (controlled split). The
// guard keeps its single sync.Mutex; the event sink is the narrow
// state.EventSink port and advisory configuration is internal/config directly.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// The mitigation guard closes an entry point and proves that closing it did not break the host.
//
// Closing a door costs something: disabling unprivileged user namespaces stops rootless containers,
// bubblewrap sandboxes and anything else that expects to create one. A monitoring plane that flips a
// kernel switch and walks away is therefore not a mitigation, it is a second incident. This guard makes
// the change a bounded experiment with an owner:
//
//	measure -> snapshot the health -> apply -> watch -> revert if the host regresses
//
// Three properties are deliberate and each one is a design decision, not an implementation detail:
//
//  1. **Reversible.** The previous value is captured before the write and restored by the same
//     compare-set primitive, so a revert is as verified as the apply.
//  2. **Bounded.** The watch window is short and finite. A guard that keeps a host in a broken state
//     for hours because it is "still observing" is worse than no guard.
//  3. **Manipulation-evident, not just tamper-loud.** The applied value is re-asserted on every tick.
//     If something outside GeDefense changes it, the guard puts it back and records the drift. If it
//     cannot be re-asserted, the guard reverts to the safe value and says so - it never pretends the
//     door is closed while it is open.
//
// The guard writes nothing into a report path: every transition is an event on the platform's own
// stream, which the evidence ledger signs.

// errMitigationProbeUnavailable marks a probe that cannot observe the host from this process
// (typically a permission boundary on a runtime socket). It is not a regression: treating it as one
// would revert a valid mitigation because the monitor cannot look, not because the host broke.
var errMitigationProbeUnavailable = errors.New("mitigation probe cannot observe the host")

const (
	mitigationStateIdle      = "idle"
	mitigationStateApplying  = "applying"
	mitigationStateWatching  = "watching"
	mitigationStateStable    = "held"
	mitigationStateReverted  = "reverted"
	mitigationStateFailed    = "failed"
	mitigationStateTampered  = "reasserted"
	mitigationStateDisabled  = "disabled"
	mitigationStateRefused   = "refused"
	mitigationMinWatchSecond = 30

	// mitigationPreviousMeasured marks a pre-mitigation sysctl value that the guard
	// read from the kernel immediately before it changed the value.
	mitigationPreviousMeasured = "measured"
	// mitigationPreviousUnattributed marks a record whose pre-mitigation value cannot
	// be attributed: the guard adopted a value that was already in force (missing
	// state record, restore after restart) and no trustworthy "before" measurement
	// exists. Restore/rollback policy: such a record is asserted but never reverted
	// to a guessed value - writing an invented previous value would be an
	// unattributable privileged change (FIND-029).
	mitigationPreviousUnattributed = "unattributed"
)

// MitigationStateDisabled exports the "disabled" state marker for the root
// handlers; the package-internal constant keeps its historical name.
const MitigationStateDisabled = mitigationStateDisabled

// MitigationCore (the guard's narrow privileged surface: the same SysctlGet /
// SysctlCompareSet pair the transactional applier uses) is declared in ports.go
// together with the other engine ports.

// MitigationProbe is one answer to "is the host still doing its job". A probe must be cheap, read-only
// and independent of the change being made: a probe that the mitigation itself breaks cannot be used
// to prove the mitigation safe.
type MitigationProbe struct {
	Name  string
	Check func(context.Context) error
}

type MitigationTransition struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Detail string    `json:"detail"`
}

type MitigationStatus struct {
	State    string `json:"state"`
	Enabled  bool   `json:"enabled"`
	Control  string `json:"control,omitempty"`
	Key      string `json:"key,omitempty"`
	Desired  string `json:"desired,omitempty"`
	Previous string `json:"previous,omitempty"`
	// PreviousSource records whether Previous is a measured pre-mitigation value
	// ("measured") or an unattributed adoption ("unattributed"). Rollback requires a
	// measured value; for an unattributed record it refuses to write a guess and says
	// so instead of reporting a revert that never happened (FIND-029).
	PreviousSource string                 `json:"previous_source,omitempty"`
	Current        string                 `json:"current,omitempty"`
	Reason         string                 `json:"reason,omitempty"`
	AppliedAt      *time.Time             `json:"applied_at,omitempty"`
	StableAt       *time.Time             `json:"stable_at,omitempty"`
	WatchUntil     *time.Time             `json:"watch_until,omitempty"`
	Failures       int                    `json:"probing_failures"`
	Drift          int                    `json:"drift_corrections"`
	Warnings       []string               `json:"warnings,omitempty"`
	Auxiliary      []AuxiliaryMitigation  `json:"auxiliary,omitempty"`
	Transitions    []MitigationTransition `json:"transitions,omitempty"`
}

// AuxiliaryMitigation is a second catalogue control the guard actively re-asserts while it is in
// force. It is not a replacement for the single probation-managed primary record; it closes the
// "both CVEs are active but only one is held by the guard" gap without inventing a second rollback
// state machine for controls that have no host probe of their own.
type AuxiliaryMitigation struct {
	Control   string `json:"control"`
	Key       string `json:"key"`
	Desired   string `json:"desired"`
	Previous  string `json:"previous,omitempty"`
	Current   string `json:"current,omitempty"`
	AdoptedAt string `json:"adopted_at,omitempty"`
}

type mitigationRecord struct {
	status    MitigationStatus
	watchFrom time.Time
	// stable marks the end of the probation window: from here the guard still re-asserts the value
	// (tamper detection) but no longer auto-reverts on a probe failure, because the host has proven it
	// tolerates the change.
	stable bool
}

// MitigationGuard applies one catalogue mitigation and watches the host while it is in force.
type MitigationGuard struct {
	mu        sync.Mutex
	core      MitigationCore
	exposure  *KernelExposureCache
	cfg       config.AdvisoryConfig
	events    state.EventSink
	probes    []MitigationProbe
	now       func() time.Time
	record    *mitigationRecord
	auxiliary []AuxiliaryMitigation
	cancel    context.CancelFunc
	watch     time.Duration
	interval  time.Duration
	// StatePath overrides where the applied mitigation is recorded (tests use a temp dir).
	StatePath string
	// stateMACKey is the HMAC-SHA256 subkey derived from the runtime settings key. It
	// authenticates the persisted mitigation record; a missing key makes a restore fail
	// closed (F-19 / G-STATE-05).
	stateMACKey []byte
}

func NewMitigationGuard(core MitigationCore, exposure *KernelExposureCache, cfg config.AdvisoryConfig, events state.EventSink, probes []MitigationProbe) *MitigationGuard {
	watch := time.Duration(cfg.MitigationWatchSeconds) * time.Second
	if watch < mitigationMinWatchSecond*time.Second {
		watch = 2 * time.Minute
	}
	interval := time.Duration(cfg.MitigationIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = 10 * time.Second
	}
	return &MitigationGuard{
		core: core, exposure: exposure, cfg: cfg, events: events, probes: probes,
		now:      func() time.Time { return time.Now().UTC() },
		watch:    watch,
		interval: interval,
	}
}

// Status reports the current mitigation, including the value the kernel actually holds right now -
// the stored state is never trusted over a fresh read.
func (g *MitigationGuard) Status() MitigationStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.record == nil {
		status := MitigationStatus{State: mitigationStateIdle, Enabled: g.cfg.AutoMitigate}
		status.Auxiliary = append([]AuxiliaryMitigation(nil), g.auxiliary...)
		if g.core != nil {
			for i := range status.Auxiliary {
				if current, err := g.core.SysctlGet(status.Auxiliary[i].Key); err == nil {
					status.Auxiliary[i].Current = current
				}
			}
		}
		return status
	}
	status := g.record.status
	status.Enabled = g.cfg.AutoMitigate
	if g.core != nil && status.Key != "" {
		if current, err := g.core.SysctlGet(status.Key); err == nil {
			status.Current = current
			if status.State == mitigationStateStable || status.State == mitigationStateWatching {
				if current != status.Desired {
					// Report the truth even before the next tick corrects it.
					status.State = mitigationStateTampered
				}
			}
		}
	}
	status.Auxiliary = append([]AuxiliaryMitigation(nil), g.auxiliary...)
	if g.core != nil {
		for i := range status.Auxiliary {
			if current, err := g.core.SysctlGet(status.Auxiliary[i].Key); err == nil {
				status.Auxiliary[i].Current = current
			}
		}
	}
	return status
}

// noteProbeUnobserved makes the visibility limit explicit instead of silently discarding it. It is
// deliberately not a failure: a control-plane process that cannot read a root-owned socket must not
// roll back a valid mitigation. The warning is surfaced in the status/evidence stream.
func (g *MitigationGuard) noteProbeUnobserved(name string, probeErr error) {
	message := fmt.Sprintf("health probe %q returned UNOBSERVED (permission/visibility limit: %v); it was not treated as a host regression", name, probeErr)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.record == nil {
		return
	}
	for _, existing := range g.record.status.Warnings {
		if existing == message {
			return
		}
	}
	g.record.status.Warnings = append(g.record.status.Warnings, message)
	g.record.status.Transitions = append(g.record.status.Transitions, MitigationTransition{At: g.now(), Kind: "probe-unobserved", Detail: message})
	go g.emit("warning", "kernel.mitigation_probe_unobserved", message)
}

// Plan answers what the guard would do without doing it. It is the dry-run an operator uses before
// allowing an automatic change to a production host.
type MitigationPlan struct {
	Applicable bool   `json:"applicable"`
	Reason     string `json:"reason"`
	Control    string `json:"control,omitempty"`
	Key        string `json:"key,omitempty"`
	Current    string `json:"current,omitempty"`
	Desired    string `json:"desired,omitempty"`
	AlreadyIn  bool   `json:"already_in_force"`
	Probes     int    `json:"probes"`
}

func (g *MitigationGuard) Plan() MitigationPlan {
	plan := MitigationPlan{Probes: len(g.probes)}
	target, reason := g.targetLocked()
	if target == nil {
		plan.Reason = reason
		return plan
	}
	plan.Control = target.control
	plan.Key = target.key
	plan.Desired = target.desired
	plan.Applicable = true
	plan.Reason = reason
	if g.core == nil {
		plan.Applicable = false
		plan.Reason = "the privileged core is unavailable"
		return plan
	}
	if current, err := g.core.SysctlGet(plan.Key); err == nil {
		plan.Current = current
		plan.AlreadyIn = current == plan.Desired
	} else {
		plan.Applicable = false
		plan.Reason = "the current value could not be read: " + err.Error()
	}
	return plan
}

type mitigationTarget struct {
	control string
	key     string
	desired string
}

// targetLocked decides whether an automatic mitigation is justified right now. The decision is
// conservative on purpose: only an advisory that is known to affect this build or cannot be excluded,
// only an entry point that is actually reachable, and only a control the catalogue names.
func (g *MitigationGuard) targetLocked() (*mitigationTarget, string) {
	if !g.cfg.Enabled {
		return nil, "kernel advisories are disabled"
	}
	if g.exposure == nil {
		return nil, "no kernel exposure measurement is attached"
	}
	exposure := g.exposure.Current()
	if exposure.Verdict == KernelVerdictUnaffected {
		return nil, "no advisory applies to this kernel build"
	}
	for _, match := range exposure.Advisories {
		if match.Verdict == KernelVerdictUnaffected || match.Reachability == 0 {
			continue
		}
		// Every present door of the advisory is considered, not just the first one: an entry point
		// without a managed switch must not hide the one that has it.
		for _, entryPoint := range match.EntryPoints {
			present := false
			for _, precondition := range exposure.Preconditions {
				if precondition.ID == entryPoint && precondition.Present {
					present = true
					break
				}
			}
			if !present {
				continue
			}
			if target, ok := mitigationTargetFor(entryPoint); ok {
				return &target, fmt.Sprintf("%s needs the %s entry point and this build is %s", match.ID, entryPoint, match.Verdict)
			}
		}
	}
	return nil, "no reachable entry point has a managed control"
}

// mitigationTargetFor maps a door to the managed control that closes it. Only doors with a real switch
// appear here; a mitigation that exists only as advice must not be executed as if it were a control.
func mitigationTargetFor(entryPoint string) (mitigationTarget, bool) {
	switch entryPoint {
	case "user-namespace":
		return mitigationTarget{control: "kernel.userns", key: "kernel.unprivileged_userns_clone", desired: "0"}, true
	case "mptcp-enabled":
		return mitigationTarget{control: "network.mptcp", key: "net.mptcp.enabled", desired: "0"}, true
	}
	return mitigationTarget{}, false
}

// AdoptAuxiliaryTargets closes every other reachable, catalogue-managed entry point while the
// guard is already holding the primary mitigation. It runs at startup (the two CVE-2026-98432 /
// CVE-2026-99999 controls are independent) and the watcher re-asserts the values on every tick.
// An auxiliary control has no probation state of its own: it is a sysctl switch, not a privileged
// host mutation, and the primary record remains the rollback authority.
func (g *MitigationGuard) AdoptAuxiliaryTargets(reason string) error {
	g.mu.Lock()
	if !g.cfg.Enabled || g.exposure == nil || g.core == nil {
		g.mu.Unlock()
		return nil
	}
	exposure := g.exposure.Current()
	primaryKey := ""
	if g.record != nil {
		primaryKey = g.record.status.Key
	}
	g.mu.Unlock()

	adopted := false
	for _, match := range exposure.Advisories {
		if match.Verdict == KernelVerdictUnaffected || match.Reachability == 0 {
			continue
		}
		for _, entryPoint := range match.EntryPoints {
			target, ok := mitigationTargetFor(entryPoint)
			if !ok || target.key == primaryKey {
				continue
			}
			// Adopt every catalogued auxiliary control for a reachable advisory, even when
			// its precondition is already closed: the point is that the guard, not a static
			// sysctl.d file, keeps holding the value across drift and restarts.
			g.mu.Lock()
			before := len(g.auxiliary)
			err := g.adoptAuxiliaryTargetLocked(target, reason)
			after := len(g.auxiliary)
			g.mu.Unlock()
			if err != nil {
				// A missing/unsupported auxiliary sysctl is not a reason to fail the
				// primary mitigation; log the visibility limit and continue.
				log.Printf("kernel mitigation: auxiliary %s not adoptable: %v", target.key, err)
				continue
			}
			if after > before {
				adopted = true
			}
		}
	}
	if adopted {
		g.startWatcher()
	}
	return nil
}

// adoptAuxiliaryTargetLocked adds one target to the guard-held auxiliary set. The caller holds
// g.mu; the privileged read/write is bounded to the same compare-set path as the primary control.
func (g *MitigationGuard) adoptAuxiliaryTargetLocked(target mitigationTarget, reason string) error {
	for _, existing := range g.auxiliary {
		if existing.Key == target.key {
			return nil
		}
	}
	current, err := g.core.SysctlGet(target.key)
	if err != nil {
		return fmt.Errorf("auxiliary mitigation %s could not be read: %w", target.key, err)
	}
	if current != target.desired {
		if err := g.core.SysctlCompareSet(target.key, current, target.desired); err != nil {
			return fmt.Errorf("auxiliary mitigation %s was refused: %w", target.key, err)
		}
	}
	got, err := g.core.SysctlGet(target.key)
	if err != nil || got != target.desired {
		return fmt.Errorf("auxiliary mitigation %s did not verify (got %q, err %v)", target.key, got, err)
	}
	adopted := AuxiliaryMitigation{
		Control: target.control, Key: target.key, Desired: target.desired,
		Previous: current, Current: got, AdoptedAt: g.now().Format(time.RFC3339),
	}
	g.auxiliary = append(g.auxiliary, adopted)
	go g.emit("info", "kernel.mitigation_auxiliary_adopted", fmt.Sprintf(
		"Auxiliary managed control %s=%s is now held and re-asserted by the mitigation guard (was %s; %s)",
		target.key, target.desired, current, reason))
	return nil
}

// assertAuxiliary re-asserts every guard-held auxiliary value outside the primary probation window.
func (g *MitigationGuard) assertAuxiliary() {
	g.mu.Lock()
	aux := append([]AuxiliaryMitigation(nil), g.auxiliary...)
	g.mu.Unlock()
	for i := range aux {
		current, err := g.core.SysctlGet(aux[i].Key)
		if err != nil {
			g.emit("warning", "kernel.mitigation_auxiliary_unreadable", fmt.Sprintf(
				"Auxiliary managed control %s could not be read: %v", aux[i].Key, err))
			continue
		}
		if current != aux[i].Desired {
			if err := g.core.SysctlCompareSet(aux[i].Key, current, aux[i].Desired); err != nil {
				g.emit("high", "kernel.mitigation_auxiliary_drift_failed", fmt.Sprintf(
					"Auxiliary managed control %s drifted to %q and could not be re-asserted: %v", aux[i].Key, current, err))
				continue
			}
			g.emit("high", "kernel.mitigation_auxiliary_drift", fmt.Sprintf(
				"Auxiliary managed control %s was changed outside GeDefense to %q and has been re-asserted to %s",
				aux[i].Key, current, aux[i].Desired))
		}
		g.mu.Lock()
		for j := range g.auxiliary {
			if g.auxiliary[j].Key == aux[i].Key {
				g.auxiliary[j].Current = aux[i].Desired
			}
		}
		g.mu.Unlock()
	}
}

// Apply is the operator's explicit intervention. It changes the value even when the automatic path is
// off, because that is the difference between the platform deciding by itself and an operator deciding:
// the switch only governs autonomy, never the operator's own authority. The probation watch, the
// verification and the rollback still apply, so a manual intervention is as guarded as an automatic one.
func (g *MitigationGuard) Apply(reason string) (MitigationStatus, error) {
	return g.apply(reason, false)
}

// ApplyAutomatic closes the door without an operator in the loop. This is the path that requires
// advisories.auto_mitigate, and it is what the startup goroutine calls.
func (g *MitigationGuard) ApplyAutomatic(reason string) (MitigationStatus, error) {
	return g.apply(reason, true)
}
