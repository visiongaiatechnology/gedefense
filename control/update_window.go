// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4: worker-facing update-window coordination endpoints.
//
// The privileged A/B updater worker opens a bounded, verified signed-update
// window before it commits a new release slot and finalizes or aborts it
// afterwards. This keeps the XDR self-guard sharp: only the exact artifacts the
// pinned release manifest names may change during the window, and the window is
// bounded in time (TTL) and proof-bound (one-time commit token) to the worker
// invocation that opened it.

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	updateWindowDefaultTTLSeconds = int64(15 * 60)
	updateWindowMaxTTLSeconds     = int64(60 * 60)
	updateWindowMinTTLSeconds     = int64(60)
	updateWindowReasonMinBytes    = 8
	updateWindowReasonMaxBytes    = 240
	updateWindowOpenedByMaxBytes  = 64
	updateWindowManifestName      = "release-manifest.signed.json"
	updateWindowCommitTokenBytes  = 16
	updateWindowVersionMaxBytes   = 64
)

// updateWindowAllowedRootsOverride lets tests point the path allowlist at their
// temporary staging/release trees. Production never assigns it.
var updateWindowAllowedRootsOverride []string

// updateWindowMu serializes open/close/finalize state transitions so two
// workers cannot race a window open or double-finalize the same commit.
var updateWindowMu sync.Mutex

var (
	errUpdateWindowRefused  = errors.New("signed update window refused")
	errUpdateWindowPath     = errors.New("update window path rejected")
	errUpdateWindowReason   = errors.New("update window reason rejected")
	errUpdateWindowVersion  = errors.New("update window version rejected")
	errUpdateWindowNoWindow = errors.New("no active update window")
)

// updateWindowAllowedRoots returns the only directories a window manifest or
// artifact directory may live in. They are resolved so a symlinked prefix cannot
// widen the allowlist afterwards.
func updateWindowAllowedRoots() []string {
	roots := updateWindowAllowedRootsOverride
	if roots == nil {
		stateDir := envOr("GEDEFENSE_UPDATE_STATE_DIR", "/var/lib/vgt/gedefense")
		roots = []string{
			filepath.Join(stateDir, "updates", "staged"),
			"/opt/vgt/gedefense/releases",
		}
	}
	resolved := make([]string, 0, len(roots))
	for _, root := range roots {
		absolute, err := filepath.Abs(filepath.Clean(root))
		if err != nil {
			continue
		}
		if canonical, err := filepath.EvalSymlinks(absolute); err == nil {
			absolute = canonical
		}
		resolved = append(resolved, absolute)
	}
	return resolved
}

func updateWindowPathWithinAllowedRoots(candidate string) bool {
	for _, root := range updateWindowAllowedRoots() {
		relative, err := filepath.Rel(root, candidate)
		if err != nil {
			continue
		}
		if relative == "." || (relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))) {
			return true
		}
	}
	return false
}

// validateUpdateWindowPath canonicalizes one path and enforces the allowlist and
// the requested file kind (regular file for the manifest, real directory for the
// artifact tree). It never follows a final symlink.
func validateUpdateWindowPath(raw string, wantDirectory bool) (string, error) {
	candidate := strings.TrimSpace(raw)
	if candidate == "" || len(candidate) > 4096 || strings.ContainsRune(candidate, '\x00') || !filepath.IsAbs(candidate) {
		return "", errUpdateWindowPath
	}
	if filepath.Clean(candidate) != candidate {
		return "", errUpdateWindowPath
	}
	info, err := os.Lstat(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errUpdateWindowPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errUpdateWindowPath
	}
	if wantDirectory && !info.IsDir() {
		return "", errUpdateWindowPath
	}
	if !wantDirectory && (!info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > 1<<20) {
		return "", errUpdateWindowPath
	}
	canonical, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errUpdateWindowPath, err)
	}
	if !updateWindowPathWithinAllowedRoots(canonical) {
		return "", errUpdateWindowPath
	}
	return canonical, nil
}

// verifiedUpdateWindowVersion returns the release identity from the authenticated
// signed manifest envelope (not from a caller-writable VERSION file). The VERSION
// file is still cross-checked so a bundle whose manifest and payload disagree is
// rejected before a window opens (FIND-008).
func verifiedUpdateWindowVersion(engine *XDREngine, manifestPath, artifactDir string) (string, error) {
	if engine == nil {
		return "", errUpdateWindowVersion
	}
	document, err := engine.verifySignedReleaseManifest(manifestPath, "", artifactDir)
	if err != nil {
		return "", errUpdateWindowVersion
	}
	version := strings.TrimSpace(document.Envelope.Version)
	if version == "" || len(version) > updateWindowVersionMaxBytes || strings.ContainsAny(version, "\x00\r\n\t ") {
		return "", errUpdateWindowVersion
	}
	if _, err := updater.ParseVersion(version); err != nil {
		return "", errUpdateWindowVersion
	}
	fileVersion, err := readUpdateWindowVersion(artifactDir)
	if err != nil || fileVersion != version {
		return "", errUpdateWindowVersion
	}
	return version, nil
}

// readUpdateWindowVersion reads the bounded release VERSION from the verified
// staged release root.
func readUpdateWindowVersion(artifactDir string) (string, error) {
	for _, relative := range []string{"VERSION", filepath.Join("share", "VERSION")} {
		path := filepath.Join(artifactDir, relative)
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > updateWindowVersionMaxBytes {
			return "", errUpdateWindowVersion
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", errUpdateWindowVersion
		}
		version := strings.TrimSpace(string(raw))
		if version == "" || len(version) > updateWindowVersionMaxBytes || strings.ContainsAny(version, "\x00\r\n\t ") {
			return "", errUpdateWindowVersion
		}
		if _, err := updater.ParseVersion(version); err != nil {
			return "", errUpdateWindowVersion
		}
		return version, nil
	}
	return "", errUpdateWindowVersion
}

// enforceUpdateWorkerAuth keeps the coordination endpoints on the direct
// loopback worker path: operator credential via s.auth, but never a
// gateway-proxied browser request and never a non-loopback peer.
func (s *APIServer) enforceUpdateWorkerAuth(w http.ResponseWriter, r *http.Request) bool {
	if RoleFromRequest(r) < RoleOperator {
		writePublicError(w, http.StatusForbidden, "the presented role does not permit this action")
		return false
	}
	if !remoteIsLoopback(r.RemoteAddr) {
		writePublicError(w, http.StatusForbidden, "worker coordination requires a loopback peer")
		return false
	}
	if requestIsGatewayProxied(r) {
		writePublicError(w, http.StatusForbidden, "worker coordination is not available through the dashboard gateway")
		return false
	}
	return true
}

func validUpdateWindowReason(raw, fallback string) (string, bool) {
	reason := strings.TrimSpace(raw)
	if reason == "" {
		reason = fallback
	}
	if len(reason) < updateWindowReasonMinBytes || len(reason) > updateWindowReasonMaxBytes || strings.ContainsRune(reason, '\x00') {
		return "", false
	}
	return reason, true
}

// updateWindowInfoForStatus returns the bounded window projection for the status
// API. It never includes the commit token or expected artifact digests.
func (s *APIServer) updateWindowInfoForStatus() XDRUpdateWindowInfo {
	if s == nil || s.xdr == nil {
		return XDRUpdateWindowInfo{}
	}
	return s.xdr.UpdateWindowInfo()
}

// updatesWindowOpen handles POST /api/v1/updates/window/open.
func (s *APIServer) updatesWindowOpen(w http.ResponseWriter, r *http.Request) {
	if s.xdr == nil {
		writePublicError(w, http.StatusServiceUnavailable, "update window coordination is unavailable")
		return
	}
	if !s.enforceUpdateWorkerAuth(w, r) {
		return
	}
	var request struct {
		ManifestPath string `json:"manifest_path"`
		ArtifactDir  string `json:"artifact_dir"`
		Version      string `json:"version"`
		Reason       string `json:"reason"`
		TTLSeconds   int64  `json:"ttl_seconds"`
		OpenedBy     string `json:"opened_by"`
	}
	if err := decodeStrictJSON(w, r, 8192, &request); err != nil {
		writePublicError(w, http.StatusBadRequest, "invalid update window request")
		return
	}
	reason, ok := validUpdateWindowReason(request.Reason, "A/B offline release update")
	if !ok {
		writePublicError(w, http.StatusBadRequest, "invalid update window reason")
		return
	}
	manifestPath, err := validateUpdateWindowPath(request.ManifestPath, false)
	if err != nil || filepath.Base(manifestPath) != updateWindowManifestName {
		writePublicError(w, http.StatusBadRequest, "update window manifest path rejected")
		return
	}
	artifactDir, err := validateUpdateWindowPath(request.ArtifactDir, true)
	if err != nil {
		writePublicError(w, http.StatusBadRequest, "update window artifact path rejected")
		return
	}
	// FIND-008: bind the window to the staged A/B artifact directory the worker
	// verified. The canonical worker always opens the manifest inside that
	// directory; accepting an unrelated manifest would decouple the window from
	// the bundle the worker job is about to install.
	if !updateWindowManifestBoundToArtifact(manifestPath, artifactDir) {
		writePublicError(w, http.StatusBadRequest, "update window manifest is not bound to the staged artifact directory")
		return
	}
	version, err := verifiedUpdateWindowVersion(s.xdr, manifestPath, artifactDir)
	if err != nil {
		writePublicError(w, http.StatusBadRequest, "update window release version unavailable")
		return
	}
	if requested := strings.TrimSpace(request.Version); requested != "" && requested != version {
		writePublicError(w, http.StatusBadRequest, "update window release version mismatch")
		return
	}
	// FIND-008 / FIND-012: an update window may only name a strictly newer release
	// than the installed active slot. Only an explicit errNoActiveReleaseSlot
	// permits first-install semantics; any read, parse, or permission error on
	// the slot state fails closed so downgrades/window-reuse are never permitted.
	installedRaw, installedErr := activeSlotVersion()
	switch {
	case installedErr == nil:
		if strings.TrimSpace(installedRaw) == "" {
			writePublicError(w, http.StatusServiceUnavailable, "active release slot is unavailable")
			return
		}
		allowed, versionErr := updateWindowVersionIsUpgrade(version, installedRaw)
		if versionErr != nil {
			log.Printf("update window active slot version invalid (%q): %v", installedRaw, versionErr)
			writePublicError(w, http.StatusConflict, "active release slot version is invalid")
			return
		}
		if !allowed {
			writePublicError(w, http.StatusConflict, "update window requires a strictly newer release version")
			return
		}
	case errors.Is(installedErr, errNoActiveReleaseSlot):
		if _, parseErr := updater.ParseVersion(version); parseErr != nil {
			writePublicError(w, http.StatusBadRequest, "update window release version is invalid")
			return
		}
	default:
		log.Printf("update window active slot check failed: %v", installedErr)
		writePublicError(w, http.StatusServiceUnavailable, "active release slot is unavailable")
		return
	}
	ttlSeconds := request.TTLSeconds
	if ttlSeconds == 0 {
		ttlSeconds = updateWindowDefaultTTLSeconds
	}
	if ttlSeconds < updateWindowMinTTLSeconds || ttlSeconds > updateWindowMaxTTLSeconds {
		writePublicError(w, http.StatusBadRequest, "update window TTL is outside the accepted bounds")
		return
	}
	openedBy := strings.TrimSpace(request.OpenedBy)
	if openedBy == "" {
		openedBy = "gedefense-updater"
	}
	if len(openedBy) > updateWindowOpenedByMaxBytes || strings.ContainsRune(openedBy, '\x00') {
		writePublicError(w, http.StatusBadRequest, "invalid update window caller")
		return
	}
	commitToken, err := randomBytesHex(updateWindowCommitTokenBytes)
	if err != nil {
		writePublicError(w, http.StatusServiceUnavailable, "update window coordination is unavailable")
		return
	}

	updateWindowMu.Lock()
	defer updateWindowMu.Unlock()
	if info := s.xdr.UpdateWindowInfo(); info.Active {
		writePublicError(w, http.StatusConflict, "an update window is already open")
		return
	}
	if err := s.xdr.BeginSignedUpdateWindow(manifestPath, "", artifactDir, reason, time.Duration(ttlSeconds)*time.Second); err != nil {
		log.Printf("update window open refused: %v", err)
		writePublicError(w, http.StatusConflict, "signed update window refused")
		return
	}
	if !s.xdr.AnnotateUpdateWindow(version, openedBy, commitToken) {
		s.xdr.EndSignedUpdateWindow("open metadata could not be attached")
		writePublicError(w, http.StatusConflict, "signed update window refused")
		return
	}
	info := s.xdr.UpdateWindowInfo()
	s.recordUpdateEvidence("high", "update.window.opened",
		"Verified signed update window opened for the A/B worker", "version="+version+" manifest="+info.ManifestSHA256, r.Header.Get("X-VGT-Request-ID"))
	if s.state != nil {
		s.state.AddEvent(Event{Severity: "high", Kind: "update.window.opened", Source: "updater",
			Message: fmt.Sprintf("Signed update window opened for release %s (manifest=%s, ttl=%ds)", version, info.ManifestSHA256, ttlSeconds)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"active":          true,
		"version":         version,
		"manifest_sha256": info.ManifestSHA256,
		"expires_at":      info.ExpiresAt.UTC().Format(time.RFC3339),
		"commit_token":    commitToken,
		"ttl_seconds":     ttlSeconds,
		"opened_by":       openedBy,
	})
}

// updatesWindowClose handles POST /api/v1/updates/window/close. Closing an
// already closed window is idempotent and never opens anything.
func (s *APIServer) updatesWindowClose(w http.ResponseWriter, r *http.Request) {
	if s.xdr == nil {
		writePublicError(w, http.StatusServiceUnavailable, "update window coordination is unavailable")
		return
	}
	if !s.enforceUpdateWorkerAuth(w, r) {
		return
	}
	var request struct {
		Reason string `json:"reason"`
		Abort  bool   `json:"abort"`
	}
	// An empty body is accepted; a body must be strict JSON.
	if r.ContentLength != 0 {
		if err := decodeStrictJSON(w, r, 4096, &request); err != nil {
			writePublicError(w, http.StatusBadRequest, "invalid update window close request")
			return
		}
	}
	reason, ok := validUpdateWindowReason(request.Reason, "A/B update window closed")
	if !ok {
		writePublicError(w, http.StatusBadRequest, "invalid update window reason")
		return
	}
	updateWindowMu.Lock()
	defer updateWindowMu.Unlock()
	wasActive := s.xdr.SignedUpdateWindowActive()
	s.xdr.EndSignedUpdateWindow(reason)
	s.recordUpdateEvidence("warning", "update.window.closed", "Signed update window closed",
		"reason="+boundedUpdateText(reason, 120), r.Header.Get("X-VGT-Request-ID"))
	if s.state != nil {
		s.state.AddEvent(Event{Severity: "high", Kind: "update.window.closed", Source: "updater",
			Message: fmt.Sprintf("Signed update window closed (abort=%t): %s", request.Abort, reason)})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"active":         false,
		"already_closed": !wasActive,
		"abort":          request.Abort,
	})
}

// constantTimeTokenEqual compares two short opaque tokens without leaking the
// matching prefix through timing.
func constantTimeTokenEqual(left, right string) bool {
	if left == "" || right == "" || len(left) != len(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

// parseUpdateWindowTTL is used by tests and documentation; negative input is
// rejected rather than silently clamped.
func parseUpdateWindowTTL(raw string) (int64, error) {
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || value < 0 || value > updateWindowMaxTTLSeconds {
		return 0, errUpdateWindowRefused
	}
	return value, nil
}

// updateWindowVersionIsUpgrade enforces FIND-008 version monotonicity: a window may
// only target a strictly newer release than the installed active slot. An unknown
// installed version (no slot yet) permits the first install.
func updateWindowVersionIsUpgrade(candidate, installed string) (bool, error) {
	candidateVersion, err := updater.ParseVersion(strings.TrimSpace(candidate))
	if err != nil {
		return false, err
	}
	installed = strings.TrimSpace(installed)
	if installed == "" {
		return true, nil
	}
	installedVersion, err := updater.ParseVersion(installed)
	if err != nil {
		return false, err
	}
	return candidateVersion.Compare(installedVersion) > 0, nil
}

// updateWindowManifestBoundToArtifact binds a window to the staged A/B bundle: the
// manifest must live directly inside the artifact directory the worker verified.
func updateWindowManifestBoundToArtifact(manifestPath, artifactDir string) bool {
	return filepath.Dir(filepath.Clean(manifestPath)) == filepath.Clean(artifactDir)
}
