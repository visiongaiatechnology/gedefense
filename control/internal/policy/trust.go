// STATUS: GOLD
package policy

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
)

const defaultMaxStateBytes int64 = 64 << 20

// defaultTrustView seeds the store. The root adapter maps the persisted Policy
// Trust namespace (RequireSigned, MinimumGeneration, MaxStateBytes) onto this
// projection; VerifyIntervalSeconds is owned by the settings scheduler.
func defaultTrustView(requireSigned bool) contracts.PolicyTrustView {
	return contracts.PolicyTrustView{
		RequireSigned:     requireSigned,
		MinimumGeneration: BootstrapPolicyGenerationFloor,
		MaxStateBytes:     defaultMaxStateBytes,
	}
}

// ApplyTrust republishes the administrable policy trust requirements. A raised
// generation floor takes effect on the next load, so it can be used to pin a
// known-good policy revision against a replayed older document. The floor is
// monotonic: administrative settings and persisted anchors can raise it, never
// lower it (F-07 / CHAIN-003).
func (p *Store) ApplyTrust(trust contracts.PolicyTrustView) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if trust.MinimumGeneration < BootstrapPolicyGenerationFloor {
		trust.MinimumGeneration = BootstrapPolicyGenerationFloor
	}
	if trust.MinimumGeneration < p.floor {
		trust.MinimumGeneration = p.floor
	}
	p.raiseFloorLocked(trust.MinimumGeneration)
	p.trust = trust
	// Published under the write lock: a reader observes either the previous or
	// the new revision, never a torn mixture of fields.
	p.trustViews.Store(p, trust)
	return nil
}

// Trust returns the active policy trust projection.
func (p *Store) Trust() contracts.PolicyTrustView {
	if p == nil {
		return contracts.PolicyTrustView{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.trust
}

// RequireSigned reports whether an unsigned or wrongly signed document must be
// refused. The compiled-in bootstrap value seeds the first revision and the
// Fabric namespace is authoritative afterwards.
//
// The getter must not take p.mu: Load calls it while holding the write lock. It
// reads the published snapshot instead, and falls back to the immutable
// constructor value only before a published revision exists.
func (p *Store) RequireSigned() bool {
	if p == nil {
		return true
	}
	if view, ok := p.trustViews.Load(p); ok {
		if trust, valid := view.(contracts.PolicyTrustView); valid {
			return trust.RequireSigned
		}
	}
	// NewStore seeds trust.RequireSigned from this immutable field, so the
	// fallback is the exact constructor value rather than a wider default.
	return p.cfg.RequireSigned
}

// MaxStateBytes returns the active bounded read limit for policy state files.
func (p *Store) MaxStateBytes() int64 {
	if p == nil {
		return defaultMaxStateBytes
	}
	if view, ok := p.trustViews.Load(p); ok {
		if trust, valid := view.(contracts.PolicyTrustView); valid {
			if trust.MaxStateBytes > 0 {
				return trust.MaxStateBytes
			}
			return defaultMaxStateBytes
		}
	}
	return defaultMaxStateBytes
}
