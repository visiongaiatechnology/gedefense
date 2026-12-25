// STATUS: DIAMANT VGT SUPREME
//
// Wave 2C: pure block TTL helpers (Layer 2c).
//
// Moved from control/state_persist.go. Both helpers are pure time logic; the
// root facade control/state_compat.go keeps the historical package-main names
// (the State.blockExpiryDeadline method reads s.blockDeadlines and delegates).
package state

import "time"

// BlockExpiryDeadline returns the monotonic deadline when the entry still
// carries one, otherwise the serialized wall-clock ExpiresAt.
//
// The state keeps the monotonic TTL origin of in-memory block entries next to
// the serializable wall-clock ExpiresAt, so a forward wall-clock step cannot
// expire a security block early (F-26 / G-STATE-06). Entries restored from disk
// fall back to the wall clock because the monotonic reading is not serializable.
func BlockExpiryDeadline(deadline time.Time, hasDeadline bool, fallback time.Time) time.Time {
	if hasDeadline && !deadline.IsZero() {
		return deadline
	}
	return fallback
}

// BlockExpired evaluates expiry against the monotonic reading when the deadline
// carries one, otherwise against the wall clock.
func BlockExpired(deadline, wallNow, monoNow time.Time) bool {
	if deadline.Round(0) != deadline {
		return !deadline.After(monoNow)
	}
	return !deadline.After(wallNow)
}
