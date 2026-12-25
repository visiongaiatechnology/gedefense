// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): the bounded, single-use witness nonce cache. Moved
// byte-identically from control/witness.go.

import (
	"errors"
	"sync"
	"time"
)

// witnessChallengeCache enforces single use and a client-side TTL for witness
// nonces. It is bounded, so a hostile witness cannot grow it without limit.
type witnessChallengeCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	issued  map[string]time.Time
	claimed map[string]struct{}
	order   []string
}

func newWitnessChallengeCache(ttl time.Duration) *witnessChallengeCache {
	if ttl <= 0 {
		ttl = 120 * time.Second
	}
	return &witnessChallengeCache{ttl: ttl, issued: make(map[string]time.Time), claimed: make(map[string]struct{})}
}

func validWitnessChallengeFormat(challenge string) error {
	if challenge == "" {
		return errors.New("witness challenge is empty")
	}
	if len(challenge)%2 != 0 || len(challenge)/2 > witnessChallengeMaxHexBytes {
		return errors.New("witness challenge is not bounded hex")
	}
	if !validWitnessLowerHex(challenge) {
		return errors.New("witness challenge is not lowercase hex")
	}
	return nil
}

// issue records a freshly received nonce. A nonce already in the cache is a
// replay from the witness and is refused.
func (c *witnessChallengeCache) issue(challenge string, now time.Time) error {
	if err := validWitnessChallengeFormat(challenge); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	if _, seen := c.issued[challenge]; seen {
		return errors.New("witness returned a nonce it already issued")
	}
	c.issued[challenge] = now
	c.order = append(c.order, challenge)
	if len(c.order) > witnessChallengeCacheSize {
		oldest := c.order[0]
		c.order = c.order[1:]
		delete(c.issued, oldest)
		delete(c.claimed, oldest)
	}
	return nil
}

// claim consumes a nonce for exactly one checkpoint push. An unknown, expired or
// already used nonce is refused.
func (c *witnessChallengeCache) claim(challenge string, now time.Time) error {
	if err := validWitnessChallengeFormat(challenge); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	issuedAt, ok := c.issued[challenge]
	if !ok {
		return errors.New("checkpoint challenge was not requested through this client")
	}
	if now.Sub(issuedAt) > c.ttl {
		delete(c.issued, challenge)
		return errors.New("checkpoint challenge has expired")
	}
	if _, used := c.claimed[challenge]; used {
		return errors.New("checkpoint challenge was already used")
	}
	c.claimed[challenge] = struct{}{}
	return nil
}

func (c *witnessChallengeCache) pending(now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(now)
	return len(c.issued) > 0
}

func (c *witnessChallengeCache) prune(now time.Time) {
	for challenge, issuedAt := range c.issued {
		if now.Sub(issuedAt) > c.ttl {
			delete(c.issued, challenge)
			delete(c.claimed, challenge)
		}
	}
}
