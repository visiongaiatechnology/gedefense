// STATUS: DIAMANT VGT SUPREME
//
// Wave 2C: evidence identifier minting (Layer 2c).
//
// Moved verbatim from control/state.go. The root facade control/state_compat.go
// keeps the historical package-main name randomID as a thin wrapper.
package state

import (
	"crypto/rand"
	"encoding/hex"
	"log"
)

// RandomID returns the identifier carried by evidence records: block entries,
// incidents, quarantine objects, transactions and cases.
//
// A failure of the system random source is fatal on purpose. The previous clock
// fallback made every subsequent identifier predictable, and an identifier an
// attacker can pre-compute is exactly what is needed to collide or forge audit
// records. There is no safe degraded mode for a value that must be unguessable,
// so the process stops instead of continuing with weak identifiers.
//
// The width is eight bytes because the identifier format is a contract: the
// CS-, TX- and QV- prefixes are validated at exactly nineteen characters.
//
// Entropy boundary: eight bytes is 64 bits. That is ample for correlation - the
// chance of a collision stays negligible far beyond any realistic number of
// records - and it is NOT adequate for a value an attacker could profit from
// guessing. These identifiers are not secrets and must never become one: no
// endpoint may authorise an action on an identifier alone, and no identifier may
// be accepted as a capability. Authorisation is carried by the bearer token
// compared in constant time in tokenEqual. A future feature that needs an
// unguessable handle must mint its own value from crypto/rand with at least 128
// bits rather than reuse this function.
func RandomID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		log.Fatalf("system random source unavailable, refusing to mint evidence identifiers: %v", err)
	}
	return hex.EncodeToString(b)
}
