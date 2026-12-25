// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Dashboard overview, health and stream surface split out of server.go
// (refactoring wave 1a, structure-only). The mux for every route below stays in
// server.go; this file owns the overview/status/health/SSE handlers and the
// dashboard snapshot projection.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

var (
	uiBuildOnce  sync.Once
	uiBuildValue string
)

// embeddedUIBuild derives a deterministic 8-hex digest over the embedded web
// assets so the authenticated shell displays a concrete build identifier
// rather than an unpopulated placeholder, while keeping unauthenticated HTML
// and /livez free of build metadata (G-WEB-05).
func embeddedUIBuild() string {
	uiBuildOnce.Do(func() {
		var paths []string
		_ = fs.WalkDir(webAssets, "web", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return nil
			}
			paths = append(paths, path)
			return nil
		})
		sort.Strings(paths)
		if len(paths) == 0 {
			uiBuildValue = version
			return
		}
		h := sha256.New()
		for _, p := range paths {
			data, err := fs.ReadFile(webAssets, p)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(h, "%s\x00%d\x00", p, len(data))
			_, _ = h.Write(data)
		}
		sum := h.Sum(nil)
		uiBuildValue = version + "+" + hex.EncodeToString(sum[:4])
	})
	return uiBuildValue
}

// clientSnapshot is the snapshot served to the dashboard. It carries the release readiness next
// to the state so the interface does not have to fetch it separately: readiness used to be
// requested twice per status frame - more traffic than the status itself - although it only
// changes on a release transition. A controller that cannot answer leaves the field nil instead
// of turning the whole status into an error; the screen then keeps the last readiness it knows.
func (s *APIServer) clientSnapshot() Snapshot {
	snapshot := s.state.Snapshot()
	snapshot.UIBuild = embeddedUIBuild()
	// The XDR timeline row does not render the attack story, but one correlated incident can carry
	// hundreds of nodes: on the production host 250 incidents summed to 12.6 MB of story data and
	// every status frame pushed ~12.9 MB through the browser. The list keeps the fields it renders;
	// the full story stays on the surfaces that draw it (L7 findings drawer, forensics, the overview
	// map), which read it from their own endpoints. The snapshot is a fresh slice, so clearing the
	// field on it cannot mutate the state those endpoints read.
	for index := range snapshot.Incidents {
		snapshot.Incidents[index].AttackStory = nil
	}
	// Bridge active Module C passive TLS/ALPN capture into the L7 TLS path view
	// so Application Defense reflects live ClientHello visibility automatically.
	if s.v61 != nil && s.v61.tlsSensor != nil {
		s.v61.tlsSensor.ApplyToL7Status(&snapshot.L7)
	}
	// POINT 1 / P1-T5: a bounded Titan exec-gate projection is attached when the
	// engine carries the syncer. It is a separate field on purpose - it never
	// feeds xdrSensorMode or the enforcement label, and without wiring the payload
	// stays byte-identical to before.
	snapshot.TitanExec = s.xdr.TitanExecStatusSnapshot()
	// AP 4: the exec-gate mode is changed at runtime, while the core's PING suffix is
	// composed once at core load. Project the polled sync fact into the existing
	// core_mode field so the dashboard stops printing the boot-time token. The JSON
	// ABI is unchanged: only the content after the documented "titan-exec:" prefix
	// is corrected.
	applyDynamicCoreMode(&snapshot)
	// POINT 5 / P5-T3: the bounded Emergency Lockdown projection. It stays absent
	// when no engine is wired into this composition, so an installation that never
	// enabled the namespace keeps its exact status payload.
	if s.lockdown != nil {
		lockdownView := s.lockdown.StatusView()
		snapshot.Lockdown = &lockdownView
	}
	// POINT 4 / P4-T2: the bounded Out-of-Band Witness projection. It stays absent
	// when no engine is wired, and it carries no path, endpoint, token or key.
	if s.witness != nil {
		witnessView := s.witness.StatusView()
		snapshot.Witness = &witnessView
	}
	// The startup self-check answers "why is protection not armed yet". It is a
	// bounded projection (startup_supervisor.go) and carries no secrets; a
	// supervisor that has not published yet leaves the field absent instead of
	// inventing a healthy default.
	if startup, ok := CurrentStartupStatus(); ok {
		snapshot.Startup = &startup
	}
	if s.release == nil {
		return snapshot
	}
	canary, canaryErr := s.release.Readiness(ReleasePhaseCanary)
	enforce, enforceErr := s.release.Readiness(ReleasePhaseEnforce)
	if canaryErr != nil || enforceErr != nil {
		return snapshot
	}
	snapshot.Readiness = &ReleaseReadinessSet{Canary: canary, Enforce: enforce}
	return snapshot
}

func (s *APIServer) status(w http.ResponseWriter, _ *http.Request) {
	snapshot := s.clientSnapshot()
	now := time.Now().UTC()
	testView := TestModeStatusView{AllowedCIDRs: []string{}}
	if s.state != nil {
		s.state.reconcileTestModeExpiry(now)
		testView = s.state.testModeStatus(now)
	}
	// POINT 3 / P3-T5: a bounded StyX projection is attached when the engine carries
	// the kernel sensor. test_mode is always present and honestly reports active,
	// allowed CIDRs, expiry and the suppressed-ban counter.
	writeJSON(w, http.StatusOK, statusWithTestMode{
		Snapshot: snapshot, Styx: s.xdr.StyxStatusSnapshot(), TestMode: testView,
	})
}

// liveness and readiness deliberately expose only the minimum a supervisor needs: an
// unauthenticated loopback surface must not reveal the build, posture or policy state of
// the platform (F-23 / CHAIN-007). The detailed health picture is served by the
// authenticated /api/v1/status and /bootz endpoints.
func (s *APIServer) liveness(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Dashboard.AllowRemote && !isLoopbackRemote(r.RemoteAddr) {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *APIServer) readiness(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Dashboard.AllowRemote && !isLoopbackRemote(r.RemoteAddr) {
		http.NotFound(w, r)
		return
	}
	ready, _ := s.release.Ready()
	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{"ok": ready})
}

func localHealthRequest(r *http.Request) bool {
	return isLoopbackRemote(r.RemoteAddr)
}

func (s *APIServer) bootHealth(w http.ResponseWriter, r *http.Request) {
	if !localHealthRequest(r) {
		http.NotFound(w, r)
		return
	}
	snap := s.state.Snapshot()
	// The loopback boot-health projection answers the same "which core mode is
	// active" question as the dashboard, so it carries the same dynamic exec-gate
	// token instead of the frozen PING value.
	snap.TitanExec = s.xdr.TitanExecStatusSnapshot()
	applyDynamicCoreMode(&snap)
	status := http.StatusOK
	if !snap.CoreConnected {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{
		"ok":             snap.CoreConnected,
		"core_connected": snap.CoreConnected,
		"core_mode":      snap.CoreMode,
	})
}

func (s *APIServer) panelStatus(w http.ResponseWriter, r *http.Request) {
	if !localHealthRequest(r) {
		http.NotFound(w, r)
		return
	}
	snap := s.state.Snapshot()
	openFindings := snap.Cases.Open
	if !snap.Cases.Healthy {
		uniqueFindings := make(map[string]struct{})
		for _, incident := range snap.Incidents {
			if !incident.Acknowledged {
				uniqueFindings[caseFingerprint(incident)] = struct{}{}
			}
		}
		openFindings = len(uniqueFindings)
	}
	xdrDegraded := isXDROperationallyDegraded(snap.XDR)
	safe := snap.CoreConnected && !xdrDegraded && openFindings == 0
	state := "alert"
	if safe {
		state = "safe"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             safe,
		"state":          state,
		"open_findings":  openFindings,
		"core_connected": snap.CoreConnected,
		"xdr_degraded":   xdrDegraded,
		"xdr_sensor":     snap.XDR.Sensor,
	})
}

func isLoopbackRemote(remote string) bool {
	host := remoteIdentity(remote)
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *APIServer) stream(w http.ResponseWriter, r *http.Request) {
	if s.sseClients.Add(1) > s.sseClientLimit() {
		s.sseClients.Add(-1)
		http.Error(w, "stream capacity reached", http.StatusServiceUnavailable)
		return
	}
	defer s.sseClients.Add(-1)
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "stream unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	s.state.RecordStreamConnect()
	defer s.state.RecordStreamDisconnect()
	ch, cancel := s.state.Subscribe()
	defer cancel()
	if _, err := fmt.Fprint(w, "event: snapshot\ndata: "); err != nil {
		s.state.RecordStreamWriteError()
		return
	}
	if err := json.NewEncoder(w).Encode(s.clientSnapshot()); err != nil {
		s.state.RecordStreamWriteError()
		return
	}
	if _, err := fmt.Fprint(w, "\n"); err != nil {
		s.state.RecordStreamWriteError()
		return
	}
	fl.Flush()
	heartbeat := time.NewTicker(5 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case e, ok := <-ch:
			if !ok {
				return
			}
			if _, err := fmt.Fprint(w, "event: event\ndata: "); err != nil {
				s.state.RecordStreamWriteError()
				return
			}
			if err := json.NewEncoder(w).Encode(e); err != nil {
				s.state.RecordStreamWriteError()
				return
			}
			if _, err := fmt.Fprint(w, "\n"); err != nil {
				s.state.RecordStreamWriteError()
				return
			}
			fl.Flush()
		case <-heartbeat.C:
			s.state.RecordStreamHeartbeat()
			if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
				s.state.RecordStreamWriteError()
				return
			}
			fl.Flush()
		}
	}
}

func (s *APIServer) metrics(w http.ResponseWriter, r *http.Request) {
	if !s.metricsAllowed() {
		http.NotFound(w, r)
		return
	}
	if s.cfg.Dashboard.AllowRemote && !isLoopbackRemote(r.RemoteAddr) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	snap := s.state.Snapshot()
	in := httpapi.MetricsInput{
		CoreConnected:     snap.CoreConnected,
		PolicyVerified:    snap.Policy.Verified,
		PolicyGeneration:  snap.Policy.Generation,
		BlocksActive:      len(snap.Blocks),
		FeedVectors:       snap.FeedVectors,
		CPUPercent:        snap.Telemetry.CPUPercent,
		MemoryPercent:     snap.Telemetry.MemoryPercent,
		XDR:               snap.XDR,
		XDRDegraded:       isXDROperationallyDegraded(snap.XDR),
		Kinetic:           snap.Kinetic,
		L7:                snap.L7,
		ReleaseReady:      snap.Release.Ready,
		ReleaseCoreMisses: snap.Release.CoreMisses,
	}
	if s.state != nil {
		testView := s.state.testModeStatus(time.Now().UTC())
		in.HasTestMode = true
		in.TestModeSuppressed = testView.SuppressedBansTotal
	}
	httpapi.WritePrometheusMetrics(w, in)
}

func (s *APIServer) platformCapabilities(w http.ResponseWriter, r *http.Request) {
	if s.xdr == nil {
		writeJSON(w, http.StatusOK, DetectPlatformCapabilities("/"))
		return
	}
	writeJSON(w, http.StatusOK, s.xdr.PlatformCaps())
}

func (s *APIServer) activeResponses(w http.ResponseWriter, r *http.Request) {
	if s.xdr == nil || s.xdr.Responses() == nil {
		writeJSON(w, http.StatusOK, []ResponseRecord{})
		return
	}
	writeJSON(w, http.StatusOK, s.xdr.Responses().ActiveResponses())
}
