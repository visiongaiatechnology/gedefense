// AP-9 / S09 — root residual of the high-water register: last-known-good
// snapshot/restore helpers for a failed activation commit.
//
// Welle 3D-6 (S4g): the persistent anti-rollback high-water register, its HMAC
// authentication and its bounded atomic persistence moved unchanged into the
// Layer-3 package internal/feeds (tuf_epoch.go), which now writes through
// internal/secguard.AtomicWriteFile. This root file keeps only the FeedManager
// rollback projection (the in-memory Last-Known-Good clone/snapshot/restore)
// that must never be published on a failed commit.

package main

import "time"

// cloneFeedGenerationStateForRollback copies the mutable last-known-good
// projection so a failed high-water commit can restore exactly the previous
// generation instead of publishing an unauthenticated advancement.
func cloneFeedGenerationStateForRollback(state *FeedGenerationState) *FeedGenerationState {
	if state == nil {
		return nil
	}
	cloned := *state
	cloned.LastGoodItems = append([]string(nil), state.LastGoodItems...)
	return &cloned
}

// snapshotLastKnownGoodLocked deep-copies every feed's mutable LKG fields. The
// caller holds m.mu.
func (m *FeedManager) snapshotLastKnownGoodLocked() map[string]*FeedGenerationState {
	snapshot := make(map[string]*FeedGenerationState, len(m.feedStates))
	for id, state := range m.feedStates {
		snapshot[id] = cloneFeedGenerationStateForRollback(state)
	}
	return snapshot
}

// restoreLastKnownGoodLocked restores the pre-sync LKG projection. The caller
// holds m.mu. A feed that did not exist before the sync is reset to its empty
// generation instead of keeping a promotion that was part of the failed commit.
func (m *FeedManager) restoreLastKnownGoodLocked(snapshot map[string]*FeedGenerationState) {
	if snapshot == nil {
		return
	}
	for id, state := range m.feedStates {
		previous, known := snapshot[id]
		if !known || previous == nil {
			state.LastGoodItems = nil
			state.LastGoodCount = 0
			state.LastGoodGen = 0
			state.LastGoodAt = time.Time{}
			state.LastError = ""
			state.ConsecutiveFails = 0
			state.Status = ""
			state.LastGoodFingerprint = ""
			state.ManifestVersion = 0
			state.ManifestValidUntil = time.Time{}
			state.ManifestVerified = false
			state.ManifestAuthenticity = ""
			continue
		}
		state.LastGoodItems = append([]string(nil), previous.LastGoodItems...)
		state.LastGoodCount = previous.LastGoodCount
		state.LastGoodGen = previous.LastGoodGen
		state.LastGoodAt = previous.LastGoodAt
		state.LastError = previous.LastError
		state.ConsecutiveFails = previous.ConsecutiveFails
		state.Status = previous.Status
		state.LastGoodFingerprint = previous.LastGoodFingerprint
		state.ManifestVersion = previous.ManifestVersion
		state.ManifestValidUntil = previous.ManifestValidUntil
		state.ManifestVerified = previous.ManifestVerified
		state.ManifestAuthenticity = previous.ManifestAuthenticity
	}
}
