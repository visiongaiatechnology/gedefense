package testmode

import (
	"sync"
	"sync/atomic"
	"time"
)

// StatusView is the honest operator-facing status of the test mode. Its JSON
// shape is the /api/v1/test-mode and /api/v1/status test_mode contract.
type StatusView struct {
	Active               bool       `json:"active"`
	Enabled              bool       `json:"enabled"`
	AllowedCIDRs         []string   `json:"allowed_cidrs"`
	ExpiresAt            string     `json:"expires_at,omitempty"`
	SuppressKineticBans  bool       `json:"suppress_kinetic_bans"`
	SuppressXDRIPBans    bool       `json:"suppress_xdr_ip_bans"`
	Reason               string     `json:"reason,omitempty"`
	SuppressedBansTotal  uint64     `json:"suppressed_bans_total"`
	LastSuppressedTarget string     `json:"last_suppressed_target,omitempty"`
	LastSuppressedRuleID string     `json:"last_suppressed_rule_id,omitempty"`
	LastSuppressedSource string     `json:"last_suppressed_source,omitempty"`
	LastSuppressedAt     *time.Time `json:"last_suppressed_at,omitempty"`
}

// SuppressionSnapshot is a consistent copy of the runtime suppression counter
// and the last-suppression metadata. It contains no pointers into RuntimeState.
type SuppressionSnapshot struct {
	SuppressedTotal uint64
	LastTarget      string
	LastAt          time.Time
	LastRuleID      string
	LastSource      string
}

// RuntimeState holds the suppression counter and last-suppression metadata.
// The atomic counter is independent from the State mutex; the small metadata
// mutex is never held while taking the State lock. The zero value is ready to
// use and the type must not be copied after first use.
type RuntimeState struct {
	suppressed         atomic.Uint64
	mu                 sync.Mutex
	lastTarget         string
	lastAt             time.Time
	lastRuleID         string
	lastSource         string
	lastExpiryNotified string
}

// Snapshot returns the suppression counter and the last-suppression metadata.
// The atomic counter is loaded independently of the metadata lock. A nil
// receiver returns the zero snapshot.
func (r *RuntimeState) Snapshot() SuppressionSnapshot {
	if r == nil {
		return SuppressionSnapshot{}
	}
	total := r.suppressed.Load()
	r.mu.Lock()
	snap := SuppressionSnapshot{
		SuppressedTotal: total,
		LastTarget:      r.lastTarget,
		LastAt:          r.lastAt,
		LastRuleID:      r.lastRuleID,
		LastSource:      r.lastSource,
	}
	r.mu.Unlock()
	return snap
}

// NoteSuppression increments the suppressed-ban counter and records the last
// suppression metadata, returning the new total. A nil receiver is a no-op
// that returns zero.
func (r *RuntimeState) NoteSuppression(target, source, ruleID string, now time.Time) uint64 {
	if r == nil {
		return 0
	}
	total := r.suppressed.Add(1)
	r.mu.Lock()
	r.lastTarget = target
	r.lastAt = now.UTC()
	r.lastRuleID = ruleID
	r.lastSource = source
	r.mu.Unlock()
	return total
}

// ResetExpiryNotice forgets the expires_at value that was announced as expired
// so the next expiry reconciliation starts from a clean notice state.
func (r *RuntimeState) ResetExpiryNotice() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.lastExpiryNotified = ""
	r.mu.Unlock()
}

// MarkExpiryNotified records expiresAt as announced and reports whether this
// call was the first to do so. It keeps MODE.TEST_MODE_EXPIRED exactly-once per
// expires_at value even when reconciliation runs concurrently. A nil receiver
// never claims the notice.
func (r *RuntimeState) MarkExpiryNotified(expiresAt string) bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastExpiryNotified == expiresAt {
		return false
	}
	r.lastExpiryNotified = expiresAt
	return true
}

// BuildStatus projects settings and runtime suppression metadata into the
// operator-facing status view. Both settings and runtime may be nil. The
// returned AllowedCIDRs slice is always non-nil so JSON renders [] instead of
// null, matching the historical API contract.
func BuildStatus(settings *Settings, runtime *RuntimeState, now time.Time) StatusView {
	view := StatusView{AllowedCIDRs: []string{}}
	snap := runtime.Snapshot()
	view.SuppressedBansTotal = snap.SuppressedTotal
	if snap.LastTarget != "" {
		view.LastSuppressedTarget = snap.LastTarget
		view.LastSuppressedRuleID = snap.LastRuleID
		view.LastSuppressedSource = snap.LastSource
	}
	if !snap.LastAt.IsZero() {
		at := snap.LastAt.UTC()
		view.LastSuppressedAt = &at
	}
	if settings != nil {
		view.Enabled = settings.Enabled
		view.AllowedCIDRs = append([]string{}, settings.AllowedCIDRs...)
		view.ExpiresAt = settings.ExpiresAt
		view.SuppressKineticBans = settings.SuppressKineticBans
		view.SuppressXDRIPBans = settings.SuppressXDRIPBans
		view.Reason = settings.Reason
		if exp, err := ParseExpiry(settings); err == nil {
			view.Active = settings.Enabled && now.UTC().Before(exp)
		}
	}
	return view
}
