// STATUS: DIAMANT VGT SUPREME
package integrity

import (
	"fmt"
	"sort"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// Integrity Fabric administration.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 21.
//
// Scope decision: enablement, bounds, intervals and response wiring are
// administrable. Two things are deliberately NOT administrable because exposing
// them would let a configuration change destroy the evidence the fabric exists
// to produce:
//
//   - The evidence ledger cannot be switched off. Operator mutations require a
//     healthy, signed ledger, and that gate is an invariant (plan section 43).
//   - There is no "create a baseline automatically" switch. Blessing whatever
//     happens to be on disk at startup is how an integrity system certifies a
//     compromised host.
//
// Welle 4 / W4-I1: the policy projection moved 1:1 from control/integrity_fabric.go.
// The evidence ledger is reached through the engine-local EvidencePolicyApplier
// port; *EvidenceLedger in the root composition satisfies it.

// ------------------------------------------------------------ FIM policy

func (e *FIMEngine) policySnapshot() settings.FIMPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	policy := e.policy
	if policy.MaxFiles <= 0 {
		policy = settings.DefaultIntegrityFabricSettings(settings.Config{}).FIM.Policy()
	}
	return policy
}

// ApplyPolicy republishes the administrable FIM bounds. Roots and the baseline
// path remain restart-class because the stored baseline is bound to them: a
// different root set would silently invalidate the baseline that anchors every
// comparison.
func (e *FIMEngine) ApplyPolicy(next settings.FIMFabricSettings) error {
	if e == nil {
		return nil
	}
	if len(next.Roots) > 0 && !EqualStringSlices(next.Roots, e.Roots()) {
		return fmt.Errorf("FIM protected roots are restart-class: the stored baseline is bound to the current root set")
	}
	e.mu.Lock()
	e.policy = next.Policy()
	e.mu.Unlock()
	return nil
}

// Enabled reports whether periodic and on-demand scanning participates.
func (e *FIMEngine) Enabled() bool {
	if e == nil {
		return false
	}
	return e.policySnapshot().Enabled
}

// Roots returns the protected root set the engine was constructed with.
func (e *FIMEngine) Roots() []string {
	if e == nil {
		return nil
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return append([]string(nil), e.roots...)
}

// EqualStringSlices reports whether a and b contain the same strings regardless
// of order. The policy projection uses it to detect a restart-class root change.
func EqualStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	sorted := append([]string(nil), a...)
	sort.Strings(sorted)
	other := append([]string(nil), b...)
	sort.Strings(other)
	for i := range sorted {
		if sorted[i] != other[i] {
			return false
		}
	}
	return true
}

// ------------------------------------------------------- Chronos policy

func (c *ChronosScanner) policySnapshot() settings.ChronosPolicy {
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	policy := c.policy
	if policy.MaxFiles <= 0 {
		policy = settings.DefaultIntegrityFabricSettings(settings.Config{}).Chronos.Policy()
	}
	return policy
}

// ApplyPolicy republishes the administrable Chronos bounds. Roots and the
// checkpoint path remain restart-class because the resumable checkpoint is
// bound to the root set it was produced from.
func (c *ChronosScanner) ApplyPolicy(next settings.ChronosFabricSettings) error {
	if c == nil {
		return nil
	}
	if len(next.Roots) > 0 && !EqualStringSlices(next.Roots, c.Roots()) {
		return fmt.Errorf("Chronos roots are restart-class: the resumable checkpoint is bound to the current root set")
	}
	c.policyMu.Lock()
	c.policy = next.Policy()
	c.policyMu.Unlock()
	return nil
}

// Enabled reports whether periodic checkpointing participates.
func (c *ChronosScanner) Enabled() bool {
	if c == nil {
		return false
	}
	return c.policySnapshot().Enabled
}

// Roots returns the root set the scanner was constructed with.
func (c *ChronosScanner) Roots() []string {
	if c == nil {
		return nil
	}
	c.policyMu.RLock()
	defer c.policyMu.RUnlock()
	return append([]string(nil), c.roots...)
}

// ------------------------------------------------------ Packages policy

func (p *PackageIntegrityScanner) policySnapshot() settings.PackagePolicy {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.policy
}

// ApplyPolicy republishes the administrable package verification schedule. The
// database and filesystem roots are bootstrap values: the scanner jails every
// read against them and re-rooting a running scan would be a policy change
// disguised as a setting.
func (p *PackageIntegrityScanner) ApplyPolicy(next settings.PackageFabricSettings) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	p.policy = next.Policy()
	p.mu.Unlock()
	return nil
}

// Enabled reports whether periodic package verification participates.
func (p *PackageIntegrityScanner) Enabled() bool {
	if p == nil {
		return false
	}
	return p.policySnapshot().Enabled
}

// ------------------------------------------------- integrity distribution

// ApplyIntegrityPolicies projects the Integrity namespace onto the engines that
// consume it from one choke point, so a revision can never reach one integrity
// engine and not the others. The evidence parameter is the engine-local
// EvidencePolicyApplier port; *EvidenceLedger in the root composition satisfies
// it and keeps its historical typed-nil tolerance.
func ApplyIntegrityPolicies(next settings.IntegrityFabricSettings, fim *FIMEngine, chronos *ChronosScanner, packages *PackageIntegrityScanner, evidence EvidencePolicyApplier) error {
	if fim != nil {
		// Keep baseline-bound roots active until restart; hot budgets still apply.
		next.FIM.Roots = fim.Roots()
		if err := fim.ApplyPolicy(next.FIM); err != nil {
			return fmt.Errorf("apply FIM policy: %w", err)
		}
	}
	if chronos != nil {
		next.Chronos.Roots = chronos.Roots()
		if err := chronos.ApplyPolicy(next.Chronos); err != nil {
			return fmt.Errorf("apply Chronos policy: %w", err)
		}
	}
	if packages != nil {
		if err := packages.ApplyPolicy(next.Packages); err != nil {
			return fmt.Errorf("apply package integrity policy: %w", err)
		}
	}
	if evidence != nil {
		if err := evidence.ApplyPolicy(next.Evidence); err != nil {
			return fmt.Errorf("apply evidence policy: %w", err)
		}
	}
	return nil
}
