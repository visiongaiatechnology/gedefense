package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// crossViewToleratedPathPrefixes are installation-managed executable roots.
var crossViewToleratedPathPrefixes = []string{
	"/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
	"/opt/", "/usr/libexec/",
}

// crossViewSuspiciousExecRoots are the writable drop roots a raw tap must not
// execute from (BPFDoor class).
var crossViewSuspiciousExecRoots = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/var/run/user/",
}

// crossViewCore is the subset of the privileged client the AP-3 contract needs.
type crossViewCore interface {
	CrossViewStatus() (CoreCrossViewStatus, error)
	CrossViewReport() (string, error)
	CrossViewEvents() ([]CoreCrossViewEvent, uint64, error)
}

// crossViewProcessPath resolves the executable behind a pid, keeping the kernel's
// " (deleted)" marker because it is part of the evidence. Failures are bounded
// and become "unknown" (never a guess).
func crossViewProcessPath(pid uint32) string {
	if pid == 0 || pid > 4_194_304 {
		return "unknown"
	}
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "unknown"
	}
	if target == "" || len(target) > crossViewPathMaxBytes || !filepath.IsAbs(target) ||
		strings.ContainsAny(target, "\x00\r\n\t") {
		return "unknown"
	}
	return target
}

func crossViewPathUnderAny(path string, prefixes []string) bool {
	if path == "" || path == "unknown" {
		return false
	}
	for _, prefix := range prefixes {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// crossViewTapOwnerPath resolves the executable behind a tap record. The kernel
// hook fires in the calling thread, so a short-lived thread id can already be
// gone by the time the control plane drains; tap records therefore carry the
// emitting tgid in the wire `ino` field as a fallback identity.
func crossViewTapOwnerPath(event CoreCrossViewEvent) string {
	if path := crossViewProcessPath(uint32(event.PID)); path != "unknown" {
		return path
	}
	if event.Ino > 0 && event.Ino <= 0xffffffff {
		if path := crossViewProcessPath(uint32(event.Ino)); path != "unknown" {
			return path
		}
	}
	return "unknown"
}

// crossViewRecordCooldownTTL is the suppression window of one cross-view
// condition identity. The verifier re-emits every still-present contradiction on
// each scan with a fresh TsNS, so the old (ts,domain,kind,pid,ino) key suppressed
// nothing that persisted: a long-lived process with a (deleted) library mapping
// produced a new XDR.LIBRARY_CROSSVIEW incident every 20 s. Twenty minutes keeps
// exactly one incident per condition and still re-reports a condition the
// operator never fixed.
const crossViewRecordCooldownTTL = 20 * time.Minute

// Library mismatches are split into their two maintenance classes so neither can
// suppress the other:
//
//   - LIB_DELETED: the kernel already marks the mapping deleted. After a package
//     update or a library rotation this is expected; it is a maintenance hint
//     with a long cooldown.
//   - LIB_FOREIGN: a mapped system library the package database does not own.
//     This is the real cross-view contradiction and keeps its own, shorter
//     cooldown so it is re-reported sooner.
//
// A new ino (new mapping) is a new key in both classes and is never suppressed.
const (
	crossViewLibraryDeletedCooldownTTL = 20 * time.Minute
	crossViewLibraryForeignCooldownTTL = 15 * time.Minute
)

// claimCrossViewRecord dedupes one verifier record by its stable condition
// identity (domain, kind, pid, ino) - deliberately WITHOUT event.TsNS.
//
// TsNS is the observation timestamp and therefore new on every scan; keying on it
// made the dedupe window useless for anything that persists. The identity used
// here stays stable for as long as the condition exists, while a genuinely new
// mapping (new ino) or a different process (new pid) is still a new key.
//
// Library mismatches extend the key with their maintenance class, so a (deleted)
// maintenance hint can never suppress the foreign-library signal for the same
// mapping and vice versa.
func (e *XDREngine) claimCrossViewRecord(event CoreCrossViewEvent, now time.Time) bool {
	key := fmt.Sprintf("record:%d|%d|%d|%d", event.Domain, event.Kind, event.PID, event.Ino)
	ttl := crossViewRecordCooldownTTL
	if event.Kind == CrossViewKindLibraryMismatch {
		switch event.DetailCode {
		case CrossViewDetailLibDeleted:
			key = fmt.Sprintf("lib-deleted:%d|%d|%d|%d", event.Domain, event.Kind, event.PID, event.Ino)
			ttl = crossViewLibraryDeletedCooldownTTL
		case CrossViewDetailLibForeign:
			key = fmt.Sprintf("lib-foreign:%d|%d|%d|%d", event.Domain, event.Kind, event.PID, event.Ino)
			ttl = crossViewLibraryForeignCooldownTTL
		}
	}
	return e.claimCrossViewSeen(key, now, ttl)
}

// crossViewLibraryDeleted reports whether one contradiction is the maintenance
// class of an already-deleted library mapping (as opposed to a foreign library the
// package database does not own).
func crossViewLibraryDeleted(event CoreCrossViewEvent) bool {
	return event.Kind == CrossViewKindLibraryMismatch && event.DetailCode == CrossViewDetailLibDeleted
}

// claimCrossViewSeen is the bounded dedupe/bookkeeping primitive.
func (e *XDREngine) claimCrossViewSeen(key string, now time.Time, ttl time.Duration) bool {
	e.crossViewMu.Lock()
	defer e.crossViewMu.Unlock()
	if e.crossViewSeen == nil {
		e.crossViewSeen = make(map[string]time.Time)
	}
	if until, exists := e.crossViewSeen[key]; exists && now.Before(until) {
		return false
	}
	e.crossViewSeen[key] = now.Add(ttl)
	// Deleting entries never releases a Go map's buckets; rebuild the map at its
	// bound so the peak layout of a flood is not kept for the process lifetime.
	e.crossViewSeen = compactSeenMap(e.crossViewSeen, now, crossViewSeenLimit)
	return true
}

func crossViewTarget(event CoreCrossViewEvent) string {
	target := fmt.Sprintf("cross-view:ts:%d:pid:%d:uid:%d:dev:%d:ino:%d",
		event.TsNS, event.PID, event.UID, event.Dev, event.Ino)
	return crossViewBounded(target, crossViewEvidenceTargetBytes)
}

func crossViewBounded(text string, max int) string {
	text = strings.TrimSpace(strings.Join(strings.Fields(text), " "))
	if max > 0 && len(text) > max {
		text = text[:max]
	}
	return text
}
