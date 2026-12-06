package main

// FIND-006 atomic session rotation on the live registry entry. Split out of
// sessions.go to keep the touched registry file under the VGT 500-line rule.

import "errors"

// errSessionNotLive reports a rotation attempt for a session id that is no longer the
// current live id of a registered session (logged out, revoked, expired or already
// rotated). It must never be retried against a detached snapshot: that was the
// session-resurrection path of FIND-006.
var errSessionNotLive = errors.New("session is not live")

// rotateByID atomically rotates the live session whose *current* id is exactly id.
// The lookup, liveness check and re-registration happen under one registry lock, so a
// concurrent logout/revoke-all cannot be undone by a captured pre-revocation snapshot
// and two concurrent explicit rotations cannot multiply registry entries: the first
// rotation moves the current id, the second caller's old id is only a grace alias and
// is rejected instead of rotating again.
func (r *sessionRegistry) rotateByID(id string) (*gatewaySession, error) {
	if id == "" {
		return nil, errSessionNotLive
	}
	now := r.now()
	nextID, err := randomSessionID()
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	session, ok := r.sessions[id]
	if !ok || session.id != id {
		// A stale grace alias is not a live rotation source. It is deliberately not
		// deleted here: concurrent in-flight requests may still legitimately present
		// the old cookie until the grace window ends.
		return nil, errSessionNotLive
	}
	if !now.Before(session.expires) || now.Sub(session.lastSeen) > r.idle || now.Sub(session.created) > r.absolute {
		r.deleteLocked(session)
		return nil, errSessionNotLive
	}
	// Rotation keeps one live session (two registry slots at most), so it never grows
	// the live-session count; the defensive capacity check keeps a corrupted snapshot
	// from exceeding the configured slot cap.
	if len(r.sessions)+1 > 2*r.maxEntries {
		return nil, errSessionCapacity
	}
	if previous := session.previousID; previous != "" {
		delete(r.sessions, previous)
	}
	session.previousID = session.id
	session.previousValidUntil = now.Add(sessionRotationGrace)
	delete(r.sessions, session.id)
	session.id = nextID
	session.rotatedAt = now
	session.lastSeen = now
	r.sessions[nextID] = session
	r.sessions[session.previousID] = session
	snapshot := *session
	return &snapshot, nil
}

// rotate is retained for the registry unit tests and legacy callers: it re-resolves
// the session by its current id under the registry lock (never trusting the passed
// pointer as a live authority) and mirrors the result back into it.
func (r *sessionRegistry) rotate(session *gatewaySession) (*gatewaySession, error) {
	if session == nil {
		return nil, errSessionNotLive
	}
	rotated, err := r.rotateByID(session.id)
	if err != nil {
		return nil, err
	}
	*session = *rotated
	return rotated, nil
}
