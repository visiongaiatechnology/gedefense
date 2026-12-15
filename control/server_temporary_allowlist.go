// STATUS: DIAMANT VGT SUPREME
package main

// TTL-bounded temporary management-allowlist entries for measurement harnesses.
//
// A normal management allowlist entry is deliberately hard to remove while the
// platform is enforcing. A WAF benchmark needs the opposite: add an exact host
// IP (/32 or /128) for a few minutes, then remove it without changing the
// release phase. This file grants only that narrow operation:
//   - only exact host IPs (/32 or /128) are accepted (never wider CIDRs),
//   - temporary entries, expiry timestamps, generation, and provenance metadata
//     are persisted alongside runtime settings and reconciled on startup before
//     serving HTTP (expired entries are purged immediately; unexpired entries
//     resume with generation-bound timers),
//   - manual, settings, or temporary removal cancels the generation-bound timer
//     so a stale timer can never delete a re-added permanent entry,
//   - rollback errors fail closed.

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	temporaryAllowlistMinTTLSeconds = 30
	temporaryAllowlistMaxTTLSeconds = 3600
)

var (
	errTemporaryAllowlistNotFound  = errors.New("target is not a temporary allowlist entry")
	errTemporaryAllowlistReconcile = errors.New("temporary allowlist reconciliation failed")
)

type temporaryAllowlistEntry struct {
	Target     string
	AddedAt    time.Time
	ExpiresAt  time.Time
	Reason     string
	Provenance string
	Generation uint64
	timer      *time.Timer
}

type temporaryAllowlistRequest struct {
	Target     string `json:"target"`
	TTLSeconds int    `json:"ttl_seconds"`
	Reason     string `json:"reason"`
}

type temporaryAllowlistResponse struct {
	Target    string    `json:"target"`
	Temporary bool      `json:"temporary"`
	Added     bool      `json:"added"`
	Present   bool      `json:"present"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// temporaryAllowlistTarget validates and normalizes an exact host target (/32
// for IPv4, /128 for IPv6). Wider CIDRs such as /24 are rejected fail-closed.
func temporaryAllowlistTarget(raw string) (string, error) {
	normalized, err := normalizeTarget(raw)
	if err != nil {
		return "", err
	}
	ip, ipNet, err := net.ParseCIDR(normalized)
	if err != nil || ip == nil || ipNet == nil {
		return "", fmt.Errorf("invalid temporary allowlist target")
	}
	ones, bits := ipNet.Mask.Size()
	if bits == 0 || ones != bits {
		return "", fmt.Errorf("temporary allowlist requires an exact host IP (/32 or /128)")
	}
	return normalized, nil
}

func temporaryAllowlistProvenance(r *http.Request) string {
	role := "unknown"
	reqID := ""
	if r != nil {
		role = RoleFromRequest(r).String()
		reqID = strings.TrimSpace(r.Header.Get("X-VGT-Request-ID"))
		if len(reqID) > 64 {
			reqID = reqID[:64]
		}
	}
	if reqID == "" {
		return "api:temporary_allowlist;role=" + role
	}
	return "api:temporary_allowlist;role=" + role + ";request_id=" + reqID
}

func (s *APIServer) nextTemporaryAllowlistGenLocked() uint64 {
	s.temporaryAllowlistGen++
	if s.temporaryAllowlistGen == 0 {
		s.temporaryAllowlistGen++
	}
	return s.temporaryAllowlistGen
}

func (s *APIServer) snapshotPersistedTemporaryAllowlistLocked() []persistedTemporaryAllowlistEntry {
	out := make([]persistedTemporaryAllowlistEntry, 0, len(s.temporaryAllowlist))
	for _, entry := range s.temporaryAllowlist {
		out = append(out, persistedTemporaryAllowlistEntry{
			Target:     entry.Target,
			AddedAt:    entry.AddedAt.UTC(),
			ExpiresAt:  entry.ExpiresAt.UTC(),
			Reason:     entry.Reason,
			Provenance: entry.Provenance,
			Generation: entry.Generation,
		})
	}
	return out
}

func (s *APIServer) syncAllowlistConsumers(updated RuntimeSettings, coreConnected bool) {
	if s.state != nil {
		s.state.SetSettings(updated)
		s.state.SetAllowlistReady(coreConnected)
	}
	if s.kinetic != nil {
		s.kinetic.UpdateAllowlist(updated.ManagementAllowlist)
	}
	if s.kineticResponse != nil {
		s.kineticResponse.UpdateAllowlist(updated.ManagementAllowlist)
	}
}

func (s *APIServer) scheduleTemporaryAllowlistTimer(target string, generation uint64, delay time.Duration) *time.Timer {
	if delay < time.Millisecond {
		delay = time.Millisecond
	}
	return time.AfterFunc(delay, func() {
		if _, err := s.removeTemporaryAllowlistTarget(target, true, generation); err != nil {
			log.Printf("temporary allowlist expiry for %s failed: %v", target, err)
		}
	})
}

func (s *APIServer) stopTemporaryAllowlistTimers() {
	if s == nil {
		return
	}
	s.temporaryAllowlistMu.Lock()
	defer s.temporaryAllowlistMu.Unlock()
	for target, entry := range s.temporaryAllowlist {
		if entry.timer != nil {
			entry.timer.Stop()
			entry.timer = nil
			s.temporaryAllowlist[target] = entry
		}
	}
}

// reconcileTemporaryAllowlistStartup loads persisted temporary allowlist state
// before serving HTTP: expired entries are purged from settings/kernel/engines,
// and unexpired entries are restored with generation-bound expiry timers.
func (s *APIServer) reconcileTemporaryAllowlistStartup() {
	if s == nil || s.settings == nil {
		return
	}
	s.temporaryAllowlistOpMu.Lock()
	defer s.temporaryAllowlistOpMu.Unlock()

	persisted, err := s.settings.LoadTemporaryAllowlist()
	if err != nil {
		log.Printf("temporary allowlist startup reconciliation failed: %v", err)
		if s.state != nil {
			s.state.SetAllowlistReady(false)
			s.state.AddEvent(Event{
				Severity: "critical", Kind: "allowlist.temporary_reconcile_failed", Source: "control",
				Message: "Persisted temporary allowlist state failed authentication; refusing automatic reconciliation",
			})
		}
		return
	}
	if len(persisted) == 0 {
		return
	}

	current := s.settings.Get()
	presentInSettings := make(map[string]struct{}, len(current.ManagementAllowlist))
	for _, target := range current.ManagementAllowlist {
		presentInSettings[target] = struct{}{}
	}

	now := time.Now().UTC()
	var coreConnected bool
	if s.state != nil {
		coreConnected = s.state.Snapshot().CoreConnected
	}

	s.temporaryAllowlistMu.Lock()
	if s.temporaryAllowlist == nil {
		s.temporaryAllowlist = make(map[string]temporaryAllowlistEntry)
	}
	for _, item := range s.temporaryAllowlist {
		if item.timer != nil {
			item.timer.Stop()
		}
	}
	s.temporaryAllowlist = make(map[string]temporaryAllowlistEntry)
	s.temporaryAllowlistMu.Unlock()

	dirty := false
	purgedAny := false
	restored := make([]persistedTemporaryAllowlistEntry, 0, len(persisted))

	for _, entry := range persisted {
		if entry.Generation > s.temporaryAllowlistGen {
			s.temporaryAllowlistGen = entry.Generation
		}
		if _, ok := presentInSettings[entry.Target]; !ok {
			dirty = true
			continue
		}
		if !entry.ExpiresAt.After(now) {
			dirty = true
			if coreConnected && s.core != nil {
				if err := s.core.AllowDelete(entry.Target); err != nil {
					if s.state != nil {
						s.state.SetAllowlistReady(false)
					}
					log.Printf("temporary allowlist startup kernel purge failed for %s: %v", entry.Target, err)
					restored = append(restored, entry)
					continue
				}
			}
			updated, _, removeErr := s.settings.RemoveAllowlist(entry.Target)
			if removeErr != nil {
				if !errors.Is(removeErr, os.ErrNotExist) {
					if coreConnected && s.core != nil {
						if rbErr := s.core.AllowAdd(entry.Target); rbErr != nil && s.state != nil {
							s.state.SetAllowlistReady(false)
						}
					}
					log.Printf("temporary allowlist startup settings purge failed for %s: %v", entry.Target, removeErr)
					restored = append(restored, entry)
				}
				continue
			}
			purgedAny = true
			s.syncAllowlistConsumers(updated, coreConnected)
			if s.state != nil {
				s.state.AddEvent(Event{
					Severity: "info", Kind: "allowlist.temporary_expired", Source: "operator",
					Message: "Expired temporary measurement allowlist entry purged during startup reconciliation",
					Target:  entry.Target,
				})
			}
			continue
		}

		s.temporaryAllowlistMu.Lock()
		gen := s.nextTemporaryAllowlistGenLocked()
		delay := entry.ExpiresAt.Sub(now)
		timer := s.scheduleTemporaryAllowlistTimer(entry.Target, gen, delay)
		s.temporaryAllowlist[entry.Target] = temporaryAllowlistEntry{
			Target:     entry.Target,
			AddedAt:    entry.AddedAt.UTC(),
			ExpiresAt:  entry.ExpiresAt.UTC(),
			Reason:     entry.Reason,
			Provenance: entry.Provenance,
			Generation: gen,
			timer:      timer,
		}
		s.temporaryAllowlistMu.Unlock()
		entry.Generation = gen
		restored = append(restored, entry)
		dirty = true
	}

	if dirty {
		if err := s.settings.SaveTemporaryAllowlist(restored); err != nil {
			log.Printf("temporary allowlist startup state save failed: %v", err)
			if s.state != nil {
				s.state.SetAllowlistReady(false)
			}
		}
	}
	if purgedAny && s.release != nil {
		s.release.Evaluate()
	}
}

// invalidateTemporaryAllowlistTarget cancels any pending timer and removes the
// temporary-allowlist record when a target is manually added/removed/restored
// via permanent allowlist endpoints.
func (s *APIServer) invalidateTemporaryAllowlistTarget(target string) {
	if s == nil || s.settings == nil {
		return
	}
	s.temporaryAllowlistOpMu.Lock()
	defer s.temporaryAllowlistOpMu.Unlock()

	s.temporaryAllowlistMu.Lock()
	entry, ok := s.temporaryAllowlist[target]
	if !ok {
		s.temporaryAllowlistMu.Unlock()
		return
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}
	delete(s.temporaryAllowlist, target)
	s.nextTemporaryAllowlistGenLocked()
	remaining := s.snapshotPersistedTemporaryAllowlistLocked()
	s.temporaryAllowlistMu.Unlock()

	if err := s.settings.SaveTemporaryAllowlist(remaining); err != nil {
		log.Printf("temporary allowlist state cleanup for %s failed: %v", target, err)
	}
}

// reconcileTemporaryAllowlistAgainstSettings cancels timers and removes
// temporary metadata for any targets removed by a settings update or rollback.
func (s *APIServer) reconcileTemporaryAllowlistAgainstSettings(allowlist []string) {
	if s == nil || s.settings == nil {
		return
	}
	present := make(map[string]struct{}, len(allowlist))
	for _, target := range allowlist {
		present[target] = struct{}{}
	}
	s.temporaryAllowlistOpMu.Lock()
	defer s.temporaryAllowlistOpMu.Unlock()

	s.temporaryAllowlistMu.Lock()
	if len(s.temporaryAllowlist) == 0 {
		s.temporaryAllowlistMu.Unlock()
		return
	}
	changed := false
	for target, entry := range s.temporaryAllowlist {
		if _, ok := present[target]; ok {
			continue
		}
		if entry.timer != nil {
			entry.timer.Stop()
		}
		delete(s.temporaryAllowlist, target)
		changed = true
	}
	if !changed {
		s.temporaryAllowlistMu.Unlock()
		return
	}
	s.nextTemporaryAllowlistGenLocked()
	remaining := s.snapshotPersistedTemporaryAllowlistLocked()
	s.temporaryAllowlistMu.Unlock()

	if err := s.settings.SaveTemporaryAllowlist(remaining); err != nil {
		log.Printf("temporary allowlist reconciliation after settings change failed: %v", err)
	}
}

func (s *APIServer) addTemporaryAllowlist(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.settings == nil {
		apiError(w, http.StatusServiceUnavailable, "runtime settings unavailable", nil)
		return
	}
	var in temporaryAllowlistRequest
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid temporary allowlist request", err)
		return
	}
	target, err := temporaryAllowlistTarget(in.Target)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid temporary allowlist target", err)
		return
	}
	ttl := in.TTLSeconds
	if ttl < temporaryAllowlistMinTTLSeconds || ttl > temporaryAllowlistMaxTTLSeconds {
		apiError(w, http.StatusBadRequest, "temporary allowlist TTL is outside the accepted range", nil)
		return
	}
	reason := strings.TrimSpace(in.Reason)
	if len(reason) > 200 || strings.ContainsAny(reason, "\x00\r\n") {
		apiError(w, http.StatusBadRequest, "temporary allowlist reason is invalid", nil)
		return
	}

	s.temporaryAllowlistOpMu.Lock()
	defer s.temporaryAllowlistOpMu.Unlock()

	now := time.Now().UTC()
	s.temporaryAllowlistMu.Lock()
	if s.temporaryAllowlist == nil {
		s.temporaryAllowlist = make(map[string]temporaryAllowlistEntry)
	}
	if existing, ok := s.temporaryAllowlist[target]; ok && existing.ExpiresAt.After(now) {
		s.temporaryAllowlistMu.Unlock()
		writeJSON(w, http.StatusOK, temporaryAllowlistResponse{Target: target, Temporary: true, Added: false, Present: true, ExpiresAt: existing.ExpiresAt})
		return
	}
	s.temporaryAllowlistMu.Unlock()

	current := s.settings.Get()
	for _, existing := range current.ManagementAllowlist {
		if existing == target {
			writeJSON(w, http.StatusOK, temporaryAllowlistResponse{Target: target, Temporary: false, Added: false, Present: true})
			return
		}
	}

	var coreConnected bool
	if s.state != nil {
		coreConnected = s.state.Snapshot().CoreConnected
	}
	if coreConnected && s.core != nil {
		if err := s.core.AllowAdd(target); err != nil {
			if s.state != nil {
				s.state.SetAllowlistReady(false)
			}
			apiError(w, http.StatusServiceUnavailable, "kernel temporary allowlist update failed", err)
			return
		}
	}
	updated, _, err := s.settings.AddAllowlist(target)
	if err != nil {
		if coreConnected && s.core != nil {
			if rbErr := s.core.AllowDelete(target); rbErr != nil {
				if s.state != nil {
					s.state.SetAllowlistReady(false)
				}
				apiError(w, http.StatusServiceUnavailable, "temporary allowlist transaction reconciliation failed", errors.Join(err, rbErr))
				return
			}
		}
		apiError(w, http.StatusBadRequest, "temporary allowlist update rejected", err)
		return
	}

	expires := now.Add(time.Duration(ttl) * time.Second)
	provenance := temporaryAllowlistProvenance(r)

	s.temporaryAllowlistMu.Lock()
	gen := s.nextTemporaryAllowlistGenLocked()
	candidateEntries := s.snapshotPersistedTemporaryAllowlistLocked()
	candidateEntries = append(candidateEntries, persistedTemporaryAllowlistEntry{
		Target:     target,
		AddedAt:    now,
		ExpiresAt:  expires,
		Reason:     reason,
		Provenance: provenance,
		Generation: gen,
	})
	s.temporaryAllowlistMu.Unlock()

	if saveErr := s.settings.SaveTemporaryAllowlist(candidateEntries); saveErr != nil {
		var rollbackErr error
		if _, _, rmErr := s.settings.RemoveAllowlist(target); rmErr != nil {
			rollbackErr = errors.Join(rollbackErr, rmErr)
		}
		if coreConnected && s.core != nil {
			if coreRbErr := s.core.AllowDelete(target); coreRbErr != nil {
				rollbackErr = errors.Join(rollbackErr, coreRbErr)
			}
		}
		if rollbackErr != nil && s.state != nil {
			s.state.SetAllowlistReady(false)
		}
		apiError(w, http.StatusServiceUnavailable, "temporary allowlist persistence failed", errors.Join(saveErr, rollbackErr))
		return
	}

	s.syncAllowlistConsumers(updated, coreConnected)
	s.temporaryAllowlistMu.Lock()
	if prev, ok := s.temporaryAllowlist[target]; ok && prev.timer != nil {
		prev.timer.Stop()
	}
	timer := s.scheduleTemporaryAllowlistTimer(target, gen, time.Duration(ttl)*time.Second)
	s.temporaryAllowlist[target] = temporaryAllowlistEntry{
		Target:     target,
		AddedAt:    now,
		ExpiresAt:  expires,
		Reason:     reason,
		Provenance: provenance,
		Generation: gen,
		timer:      timer,
	}
	s.temporaryAllowlistMu.Unlock()

	if s.state != nil {
		s.state.AddEvent(Event{Severity: "high", Kind: "allowlist.temporary_added", Source: "operator",
			Message: fmt.Sprintf("Temporary measurement allowlist entry added for %s until %s", target, expires.Format(time.RFC3339)),
			Target:  target})
	}
	if s.release != nil {
		s.release.Evaluate()
	}
	writeJSON(w, http.StatusCreated, temporaryAllowlistResponse{Target: target, Temporary: true, Added: true, Present: true, ExpiresAt: expires})
}

func (s *APIServer) removeTemporaryAllowlist(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.settings == nil {
		apiError(w, http.StatusServiceUnavailable, "runtime settings unavailable", nil)
		return
	}
	var in temporaryAllowlistRequest
	if err := decodeStrictJSON(w, r, 8<<10, &in); err != nil {
		apiError(w, http.StatusBadRequest, "invalid temporary allowlist request", err)
		return
	}
	target, err := temporaryAllowlistTarget(in.Target)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid temporary allowlist target", err)
		return
	}
	result, err := s.removeTemporaryAllowlistTarget(target, false, 0)
	if err != nil {
		status := http.StatusConflict
		switch {
		case errors.Is(err, errTemporaryAllowlistNotFound):
			status = http.StatusNotFound
		case errors.Is(err, errTemporaryAllowlistReconcile):
			status = http.StatusServiceUnavailable
		}
		apiError(w, status, "temporary allowlist removal rejected", err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *APIServer) removeTemporaryAllowlistTarget(target string, background bool, expectedGen uint64) (temporaryAllowlistResponse, error) {
	s.temporaryAllowlistOpMu.Lock()
	defer s.temporaryAllowlistOpMu.Unlock()

	s.temporaryAllowlistMu.Lock()
	entry, ok := s.temporaryAllowlist[target]
	if !ok {
		s.temporaryAllowlistMu.Unlock()
		if expectedGen != 0 {
			return temporaryAllowlistResponse{}, nil
		}
		return temporaryAllowlistResponse{}, errTemporaryAllowlistNotFound
	}
	if expectedGen != 0 && entry.Generation != expectedGen {
		s.temporaryAllowlistMu.Unlock()
		return temporaryAllowlistResponse{}, nil
	}
	if entry.timer != nil {
		entry.timer.Stop()
	}
	s.temporaryAllowlistMu.Unlock()

	current := s.settings.Get()
	found := false
	for _, existing := range current.ManagementAllowlist {
		if existing == target {
			found = true
			break
		}
	}
	if !found {
		s.temporaryAllowlistMu.Lock()
		delete(s.temporaryAllowlist, target)
		remaining := s.snapshotPersistedTemporaryAllowlistLocked()
		s.temporaryAllowlistMu.Unlock()
		if err := s.settings.SaveTemporaryAllowlist(remaining); err != nil {
			return temporaryAllowlistResponse{}, fmt.Errorf("%w: %v", errTemporaryAllowlistReconcile, err)
		}
		return temporaryAllowlistResponse{Target: target, Temporary: true, Present: false, ExpiresAt: entry.ExpiresAt}, nil
	}

	var coreConnected bool
	if s.state != nil {
		coreConnected = s.state.Snapshot().CoreConnected
	}
	if coreConnected && s.core != nil {
		if err := s.core.AllowDelete(target); err != nil {
			if s.state != nil {
				s.state.SetAllowlistReady(false)
			}
			return temporaryAllowlistResponse{}, fmt.Errorf("%w: kernel temporary allowlist removal failed: %v", errTemporaryAllowlistReconcile, err)
		}
	}
	updated, _, err := s.settings.RemoveAllowlist(target)
	if err != nil {
		if coreConnected && s.core != nil {
			if rbErr := s.core.AllowAdd(target); rbErr != nil {
				if s.state != nil {
					s.state.SetAllowlistReady(false)
				}
				return temporaryAllowlistResponse{}, fmt.Errorf("%w: %v", errTemporaryAllowlistReconcile, errors.Join(err, rbErr))
			}
		}
		return temporaryAllowlistResponse{}, fmt.Errorf("temporary allowlist removal rejected: %w", err)
	}
	s.syncAllowlistConsumers(updated, coreConnected)

	s.temporaryAllowlistMu.Lock()
	if cur, curOK := s.temporaryAllowlist[target]; curOK && (expectedGen == 0 || cur.Generation == expectedGen) {
		if cur.timer != nil {
			cur.timer.Stop()
		}
		delete(s.temporaryAllowlist, target)
	}
	remaining := s.snapshotPersistedTemporaryAllowlistLocked()
	s.temporaryAllowlistMu.Unlock()

	if saveErr := s.settings.SaveTemporaryAllowlist(remaining); saveErr != nil {
		if !background {
			return temporaryAllowlistResponse{}, fmt.Errorf("%w: %v", errTemporaryAllowlistReconcile, saveErr)
		}
		log.Printf("temporary allowlist persistence after expiry of %s failed: %v", target, saveErr)
	}

	if s.state != nil {
		if !background {
			s.state.AddEvent(Event{Severity: "high", Kind: "allowlist.temporary_removed", Source: "operator",
				Message: "Temporary measurement allowlist entry removed", Target: target})
		} else {
			s.state.AddEvent(Event{Severity: "info", Kind: "allowlist.temporary_expired", Source: "operator",
				Message: "Temporary measurement allowlist entry expired and was removed", Target: target})
		}
	}
	if s.release != nil {
		s.release.Evaluate()
	}
	return temporaryAllowlistResponse{Target: target, Temporary: true, Present: false, ExpiresAt: entry.ExpiresAt}, nil
}
