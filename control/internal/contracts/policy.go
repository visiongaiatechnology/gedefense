// STATUS: GOLD
//
// Wave 2B shared policy vocabulary (Layer 1, stdlib-only).
//
// These are the only data shapes that cross the Layer-2b policy boundary:
//   - PolicyBlock is the neutral block entry embedded in every signed policy
//     envelope. The root composition keeps the historical BlockEntry name as a
//     type alias, so state projections and policy snapshots share one struct
//     with identical field names and JSON tags (no copy, no drift).
//   - PolicyTrustView is the narrow projection of the administrable Policy
//     Trust namespace that the policy store actually enforces (signature
//     requirement, anti-rollback floor, state read bound). The settings layer
//     remains the owner of PolicyTrustFabricSettings; the root adapter maps the
//     three required values, so internal/policy never imports internal/settings
//     and no settings type is duplicated.
package contracts

import "time"

// PolicyBlock is one persisted/enforced block inside a signed policy snapshot.
// Field names and JSON tags are wire-stable: they are identical to the
// historical main.BlockEntry (aliased in control/policy_compat.go).
type PolicyBlock struct {
	ID        string    `json:"id"`
	Target    string    `json:"target"`
	Reason    string    `json:"reason"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Enforced  bool      `json:"enforced"`
}

// PolicyTrustView is the policy store's minimal view of the persisted Policy
// Trust settings namespace. VerifyIntervalSeconds is deliberately absent: it is
// consumed by the settings/verification scheduler, never by the store.
type PolicyTrustView struct {
	RequireSigned     bool
	MinimumGeneration uint64
	MaxStateBytes     int64
}
