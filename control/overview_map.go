// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The overview threat map answers one question the per-area views cannot: where is all of this coming
// from, right now, across every detection path at once.
//
// It deliberately reads from only two places, because the platform already unifies the rest:
//
//   - the kinetic engine's source matrix (packet-level offenders, with their block state), and
//   - the incident stream, which carries the layer-7 findings, the post-exploitation chain and the
//     correlation between them in one record.
//
// Nothing is guessed. A source the local GeoIP matrix cannot place keeps its counters and simply has no
// coordinates; an incident without a remote endpoint is not drawn at all, because a point on a map is a
// claim about where something came from.
const (
	overviewThreatMapDefaultSources = 250
	overviewThreatMapMaxSources     = 500
	overviewThreatMapDefaultEvents  = 120
	overviewThreatMapMaxEvents      = 300
)

// OverviewThreatMapSource is one origin on the map. Kinetic sources carry hit counters and the block
// state; incident-based sources carry what was detected and how it was answered.
type OverviewThreatMapSource struct {
	IP          string            `json:"ip"`
	Area        string            `json:"area"`
	Areas       []string          `json:"areas,omitempty"`
	CountryCode string            `json:"country_code,omitempty"`
	Country     string            `json:"country,omitempty"`
	ASN         string            `json:"asn,omitempty"`
	ASName      string            `json:"as_name,omitempty"`
	Latitude    *float64          `json:"latitude,omitempty"`
	Longitude   *float64          `json:"longitude,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	Blocked     bool              `json:"blocked"`
	Hits        int               `json:"hits,omitempty"`
	Attempts    int               `json:"attempts,omitempty"`
	Score       int               `json:"score,omitempty"`
	Service     string            `json:"service,omitempty"`
	LastSeen    time.Time         `json:"last_seen"`
	Summary     string            `json:"summary,omitempty"`
	Rules       []string          `json:"rules,omitempty"`
	Story       []AttackStoryNode `json:"story,omitempty"`
}

// OverviewThreatMapCountry is the per-country roll-up the map draws its heat and its list from. The
// per-area counters are kept apart so the panel can show which path saw what.
type OverviewThreatMapCountry struct {
	CountryCode string   `json:"country_code"`
	Country     string   `json:"country"`
	Total       int      `json:"total"`
	Kinetic     int      `json:"kinetic"`
	L7          int      `json:"l7"`
	XDR         int      `json:"xdr"`
	Blocked     int      `json:"blocked"`
	Severity    string   `json:"severity,omitempty"`
	Latitude    *float64 `json:"latitude,omitempty"`
	Longitude   *float64 `json:"longitude,omitempty"`
}

// OverviewThreatMapEvent is one line of the live activity band under the map. Unlike a map source it
// does not need coordinates: an event without a remote endpoint is still an event, and the band must
// keep showing the newest ones even when nothing is arriving right now - the incident ledger is the
// history, and a quiet minute is not an empty panel.
type OverviewThreatMapEvent struct {
	ID          string    `json:"id"`
	Time        time.Time `json:"time"`
	Area        string    `json:"area"`
	Severity    string    `json:"severity,omitempty"`
	Score       int       `json:"score,omitempty"`
	Remote      string    `json:"remote,omitempty"`
	Country     string    `json:"country,omitempty"`
	CountryCode string    `json:"country_code,omitempty"`
	Process     string    `json:"process,omitempty"`
	Method      string    `json:"method,omitempty"`
	Host        string    `json:"host,omitempty"`
	Path        string    `json:"path,omitempty"`
	Summary     string    `json:"summary,omitempty"`
	Rules       []string  `json:"rules,omitempty"`
	Decision    string    `json:"decision,omitempty"`
	Blocked     bool      `json:"blocked"`
}

type OverviewThreatMapResponse struct {
	Sources   []OverviewThreatMapSource  `json:"sources"`
	Countries []OverviewThreatMapCountry `json:"countries"`
	// Countries24h is the same roll-up restricted to sources last seen within 24 hours - the window
	// the dashboard's "top countries" bar states. It is computed here so the window and the bucket
	// rules live in one place instead of being repeated in the browser on every refresh.
	Countries24h    []OverviewThreatMapCountry `json:"countries_24h"`
	Recent          []OverviewThreatMapEvent   `json:"recent"`
	AttackTelemetry *OverviewAttackTelemetry   `json:"attack_telemetry,omitempty"`
	Origin          KineticOrigin              `json:"origin"`
	OriginNote      string                     `json:"origin_note"`
	Geo             any                        `json:"geo,omitempty"`
	Totals          map[string]int             `json:"totals"`
	Generated       time.Time                  `json:"generated"`
}

// severityRank orders severities so that a merged source keeps the worst one it was reported with.
func severityRank(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}

func worstSeverity(current, candidate string) string {
	if severityRank(candidate) > severityRank(current) {
		return candidate
	}
	return current
}

// overviewThreatMap serves the aggregated map data. It never invents a position: a source without
// coordinates is still returned, with its counters, so the panel can count it and say that it could not
// be placed.
func (s *APIServer) overviewThreatMap(w http.ResponseWriter, r *http.Request) {
	limit := overviewThreatMapDefaultSources
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= overviewThreatMapMaxSources {
			limit = parsed
		}
	}
	events := overviewThreatMapDefaultEvents
	if raw := strings.TrimSpace(r.URL.Query().Get("events")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 && parsed <= overviewThreatMapMaxEvents {
			events = parsed
		}
	}

	byIP := make(map[string]*OverviewThreatMapSource)
	order := make([]string, 0, limit)

	add := func(source OverviewThreatMapSource) {
		if source.IP == "" {
			return
		}
		existing, ok := byIP[source.IP]
		if !ok {
			copied := source
			if copied.Areas == nil {
				copied.Areas = []string{source.Area}
			}
			byIP[source.IP] = &copied
			order = append(order, source.IP)
			return
		}
		// The same address can be seen by the packet path and by an inspection path. Merge instead of
		// drawing it twice: the panel must not show one attacker as two.
		existing.Severity = worstSeverity(existing.Severity, source.Severity)
		existing.Blocked = existing.Blocked || source.Blocked
		if source.Hits > existing.Hits {
			existing.Hits = source.Hits
		}
		if source.Attempts > existing.Attempts {
			existing.Attempts = source.Attempts
		}
		if source.Score > existing.Score {
			existing.Score = source.Score
		}
		if existing.Service == "" {
			existing.Service = source.Service
		}
		if existing.Summary == "" {
			existing.Summary = source.Summary
		}
		if len(existing.Rules) == 0 {
			existing.Rules = source.Rules
		}
		if len(existing.Story) == 0 {
			existing.Story = source.Story
		}
		if source.LastSeen.After(existing.LastSeen) {
			existing.LastSeen = source.LastSeen
		}
		for _, area := range source.Areas {
			known := false
			for _, have := range existing.Areas {
				if have == area {
					known = true
					break
				}
			}
			if !known {
				existing.Areas = append(existing.Areas, area)
			}
		}
	}

	// 1. Packet-level offenders, with their block state.
	var kineticSources []KineticSourceSnapshot
	if s.kinetic != nil {
		kineticSources = s.kinetic.SourceSnapshot(limit)
		for _, src := range kineticSources {
			severity := ""
			switch {
			case src.Blocked:
				severity = "high"
			case src.Score >= 70:
				severity = "medium"
			}
			add(OverviewThreatMapSource{
				IP: src.SourceIP, Area: "kinetic", Severity: severity, Blocked: src.Blocked,
				Hits: src.Hits, Attempts: src.Attempts, Score: src.Score, Service: src.Service,
				LastSeen: src.LastSeen, Rules: nonEmptyRule(src.LastRule),
			})
		}
	}

	// 2. The incident stream: layer-7 findings, post-exploitation chains and new 6.x modules.
	snap := s.state.Snapshot()
	for i := len(snap.Incidents) - 1; i >= 0 && len(order) < overviewThreatMapMaxSources; i-- {
		inc := snap.Incidents[i]
		area := classifyIncidentMapArea(inc)
		remote := strings.TrimSpace(inc.Remote)
		if remote == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(remote); err == nil {
			remote = host
		}
		add(OverviewThreatMapSource{
			IP: remote, Area: area, Severity: inc.Severity, Blocked: incidentBlocked(inc.Decision, inc.Action),
			Score: inc.Score, LastSeen: inc.Time, Summary: inc.Summary, Rules: inc.RuleIDs,
			Service: inc.Process, Story: inc.AttackStory,
		})
		if len(order) >= limit {
			break
		}
	}

	// 2b. Module B (Worker Integrity), Module C (TLS/ALPN Sensor), Module E (Edge Proxy) and StyX Beacons.
	var extSources []OverviewThreatMapSource
	s.collectExtendedThreatMapSources(limit, &order, func(source OverviewThreatMapSource) {
		extSources = append(extSources, source)
		add(source)
	})

	sources := make([]OverviewThreatMapSource, 0, len(order))
	for _, ip := range order {
		sources = append(sources, *byIP[ip])
	}

	// 3. Place them with the local GeoIP matrix. Unplaceable sources stay, without coordinates.
	if s.geo != nil {
		for i := range sources {
			geo, ok := s.geo.Lookup(net.ParseIP(sources[i].IP))
			if !ok {
				continue
			}
			sources[i].CountryCode = geo.CountryCode
			sources[i].Country = geo.Country
			sources[i].ASN = geo.ASN
			sources[i].ASName = geo.ASName
			lat, lon := geo.Latitude, geo.Longitude
			sources[i].Latitude, sources[i].Longitude = &lat, &lon
		}
	}

	countries := aggregateOverviewCountries(sources, time.Time{})
	countries24h := aggregateOverviewCountries(sources, time.Now().UTC().Add(-24*time.Hour))

	// The activity band reads the ledger backwards, newest first, enriched with Module B/C/E & StyX events.
	recent := make([]OverviewThreatMapEvent, 0, events)
	for i := len(snap.Incidents) - 1; i >= 0 && len(recent) < events; i-- {
		inc := snap.Incidents[i]
		item := OverviewThreatMapEvent{
			ID: inc.ID, Time: inc.Time, Severity: inc.Severity, Score: inc.Score,
			Process: inc.Process, Method: inc.HTTPMethod, Host: inc.HTTPHost, Path: inc.HTTPPath,
			Summary: inc.Summary, Rules: inc.RuleIDs, Decision: inc.Decision,
			Blocked: incidentBlocked(inc.Decision, inc.Action),
		}
		item.Area = classifyIncidentMapArea(inc)
		remote := strings.TrimSpace(inc.Remote)
		if remote != "" {
			if host, _, err := net.SplitHostPort(remote); err == nil {
				remote = host
			}
			item.Remote = remote
			if s.geo != nil {
				if geo, ok := s.geo.Lookup(net.ParseIP(remote)); ok {
					item.Country, item.CountryCode = geo.Country, geo.CountryCode
				}
			}
		} else if item.Area == "xdr" {
			item.Area = "host"
		}
		recent = append(recent, item)
	}
	recent = s.appendExtendedThreatMapEvents(recent, events)

	now := time.Now().UTC()
	lookupAttackCountry := func(ip string) (string, string) {
		if s.geo == nil || ip == "" {
			return "", ""
		}
		if g, ok := s.geo.Lookup(net.ParseIP(ip)); ok {
			return g.CountryCode, g.Country
		}
		return "", ""
	}
	attackTelemetry := buildOverviewAttackTelemetry(
		kineticSources,
		snap.Incidents,
		extSources,
		recent,
		lookupAttackCountry,
		now,
	)

	origin := s.resolveKineticOrigin()
	totals := map[string]int{
		"sources":     len(sources),
		"placed":      countPlaced(sources),
		"blocked":     countBlocked(sources),
		"kinetic":     countArea(sources, "kinetic"),
		"l7":          countArea(sources, "l7"),
		"xdr":         countArea(sources, "xdr"),
		"worker":      countArea(sources, "worker"),
		"tls":         countArea(sources, "tls"),
		"styx":        countArea(sources, "styx"),
		"edge":        countArea(sources, "edge"),
		"titan":       countArea(sources, "titan"),
		"lpe":         countArea(sources, "lpe"),
		"countries":   len(countries),
		"events_read": events,
	}
	writeJSON(w, http.StatusOK, OverviewThreatMapResponse{
		Sources: sources, Countries: countries, Countries24h: countries24h, Recent: recent,
		AttackTelemetry: attackTelemetry,
		Origin:          origin, OriginNote: describeOrigin(origin),
		Geo: s.geoStatusOrNil(), Totals: totals, Generated: now,
	})
}

func classifyIncidentMapArea(inc XDRIncident) string {
	for _, r := range inc.RuleIDs {
		upper := strings.ToUpper(r)
		switch {
		case strings.Contains(upper, "WORKER"):
			return "worker"
		case strings.Contains(upper, "TLS") || strings.Contains(upper, "ALPN") || strings.Contains(upper, "CONTROL_STORM"):
			return "tls"
		case strings.Contains(upper, "STYX"):
			return "styx"
		case strings.Contains(upper, "EDGE"):
			return "edge"
		case strings.Contains(upper, "LPE"):
			return "lpe"
		case strings.Contains(upper, "TITAN"):
			return "titan"
		}
	}
	if inc.RequestID != "" || inc.HTTPHost != "" || strings.HasPrefix(inc.Decision, "deny-http") {
		return "l7"
	}
	return "xdr"
}

func (s *APIServer) collectExtendedThreatMapSources(limit int, order *[]string, add func(OverviewThreatMapSource)) {
	if s.v61 != nil && s.v61.workerGuard != nil && len(*order) < limit {
		wg := s.v61.workerGuard
		wg.mu.Lock()
		correlator := wg.correlator
		events := append([]workerGuardEventView(nil), wg.events...)
		wg.mu.Unlock()
		if correlator != nil {
			for _, storm := range correlator.RecentStorms(8) {
				for _, peer := range storm.Peers {
					if len(*order) >= limit {
						break
					}
					host := normalizeHostIP(peer)
					if host == "" {
						continue
					}
					add(OverviewThreatMapSource{
						IP: host, Area: "worker", Severity: storm.Severity, Blocked: false,
						Hits: storm.Crashes, Score: 90, Service: storm.Comm, LastSeen: storm.LastAt,
						Summary: "Worker crash storm peer (" + storm.Comm + ")",
						Rules:   []string{"XDR.WORKER_CRASH_STORM"},
					})
				}
			}
		}
		for i := len(events) - 1; i >= 0 && len(*order) < limit; i-- {
			ev := events[i]
			host := normalizeHostIP(ev.Peer)
			if host == "" {
				continue
			}
			add(OverviewThreatMapSource{
				IP: host, Area: "worker", Severity: "medium", Hits: 1, Score: 65,
				Service: ev.Comm, LastSeen: ev.At,
				Summary: "Worker signal " + ev.Signal + " (" + ev.Comm + ")",
				Rules:   []string{"WORKER." + strings.ToUpper(ev.Signal)},
			})
		}
	}

	if s.v61 != nil && s.v61.tlsSensor != nil && len(*order) < limit {
		ts := s.v61.tlsSensor
		ts.mu.Lock()
		table := ts.flows
		handshakes := append([]tlsSensorHandshakeView(nil), ts.handshakes...)
		ts.mu.Unlock()
		if table != nil {
			entries, _ := table.Snapshot(64)
			for _, entry := range entries {
				if len(*order) >= limit {
					break
				}
				if entry.Verdict == "" || entry.Verdict == "normal" || entry.Verdict == "ok" {
					continue
				}
				host := normalizeHostIP(entry.Sample.Peer)
				if host == "" {
					continue
				}
				sev := "medium"
				blocked := false
				if entry.Verdict == "storm" {
					sev = "critical"
					blocked = true
				} else if entry.Verdict == "throttle" {
					sev = "high"
				}
				add(OverviewThreatMapSource{
					IP: host, Area: "tls", Severity: sev, Blocked: blocked,
					Hits: entry.Matches, Score: 80, Service: "port " + strconv.Itoa(int(entry.Sample.Port)),
					LastSeen: entry.LastSeen,
					Summary:  "TLS/ALPN flow verdict: " + entry.Verdict,
					Rules:    []string{"TLS.FLOW_" + strings.ToUpper(entry.Verdict)},
				})
			}
		}
		for i := len(handshakes) - 1; i >= 0 && len(*order) < limit; i-- {
			hs := handshakes[i]
			host := normalizeHostIP(hs.Peer)
			if host == "" {
				continue
			}
			svc := hs.SNI
			if svc == "" && len(hs.ALPN) > 0 {
				svc = strings.Join(hs.ALPN, ",")
			}
			add(OverviewThreatMapSource{
				IP: host, Area: "tls", Severity: "low", Score: 20, Hits: 1,
				Service: svc, LastSeen: hs.At,
				Summary: "TLS handshake" + optionalParen(hs.SNI) + optionalALPN(hs.ALPN),
				Rules:   []string{"TLS.CLIENT_HELLO"},
			})
		}
	}

	if s.xdr != nil && len(*order) < limit {
		styxSnap := s.xdr.StyxBeaconSnapshot()
		for _, flow := range styxSnap.Top {
			if len(*order) >= limit {
				break
			}
			host := normalizeHostIP(flow.Remote)
			if host == "" {
				continue
			}
			if flow.Score <= 0 && len(flow.Signals) == 0 {
				continue
			}
			sev := "low"
			if flow.Score >= 80 {
				sev = "high"
			} else if flow.Score >= 50 {
				sev = "medium"
			}
			add(OverviewThreatMapSource{
				IP: host, Area: "styx", Severity: sev, Score: flow.Score, Hits: 1,
				Service: flow.Comm, LastSeen: time.Now().UTC(),
				Summary: "StyX egress beacon (" + flow.Comm + ")",
				Rules:   flow.Signals,
			})
		}
	}

	if len(*order) < limit {
		edgeStatus := v61Edge.Status()
		for i := len(edgeStatus.Recent) - 1; i >= 0 && len(*order) < limit; i-- {
			ev := edgeStatus.Recent[i]
			host := normalizeHostIP(ev.Peer)
			if host == "" {
				continue
			}
			add(OverviewThreatMapSource{
				IP: host, Area: "edge", Severity: "high", Blocked: true, Hits: 1, Score: 85,
				Service: ev.Method + " " + ev.Path, LastSeen: ev.At,
				Summary: "Edge proxy blocked: " + ev.Reason,
				Rules:   []string{"EDGE.PROXY_BLOCK"},
			})
		}
	}
}

func (s *APIServer) appendExtendedThreatMapEvents(recent []OverviewThreatMapEvent, maxEvents int) []OverviewThreatMapEvent {
	lookupGeo := func(ip string) (string, string) {
		if s.geo == nil || ip == "" {
			return "", ""
		}
		if g, ok := s.geo.Lookup(net.ParseIP(ip)); ok {
			return g.Country, g.CountryCode
		}
		return "", ""
	}
	if s.v61 != nil && s.v61.tlsSensor != nil {
		ts := s.v61.tlsSensor
		ts.mu.Lock()
		handshakes := append([]tlsSensorHandshakeView(nil), ts.handshakes...)
		ts.mu.Unlock()
		start := len(handshakes) - 1
		added := 0
		for i := start; i >= 0 && len(recent) < maxEvents && added < 25; i-- {
			hs := handshakes[i]
			host := normalizeHostIP(hs.Peer)
			if host == "" {
				continue
			}
			country, code := lookupGeo(host)
			recent = append(recent, OverviewThreatMapEvent{
				ID: "tls-hs-" + strconv.Itoa(i), Time: hs.At, Area: "tls", Severity: "low", Score: 15,
				Remote: host, Country: country, CountryCode: code,
				Method: strings.Join(hs.ALPN, ","), Host: hs.SNI, Path: hs.JA3,
				Summary: "TLS ClientHello" + optionalParen(hs.SNI) + optionalALPN(hs.ALPN),
				Rules:   []string{"TLS.SENSOR"}, Decision: "observed",
			})
			added++
		}
	}
	if s.v61 != nil && s.v61.workerGuard != nil {
		wg := s.v61.workerGuard
		wg.mu.Lock()
		events := append([]workerGuardEventView(nil), wg.events...)
		wg.mu.Unlock()
		for i := len(events) - 1; i >= 0 && len(recent) < maxEvents; i-- {
			ev := events[i]
			host := normalizeHostIP(ev.Peer)
			country, code := lookupGeo(host)
			recent = append(recent, OverviewThreatMapEvent{
				ID: "wg-" + strconv.Itoa(ev.PID) + "-" + strconv.Itoa(i), Time: ev.At, Area: "worker", Severity: "medium", Score: 65,
				Remote: host, Country: country, CountryCode: code, Process: ev.Comm,
				Summary: "Worker " + ev.Comm + " exited on " + ev.Signal,
				Rules:   []string{"WORKER." + strings.ToUpper(ev.Signal)}, Decision: "observed",
			})
		}
	}
	if s.xdr != nil && len(recent) < maxEvents {
		titanReport := s.xdr.TitanExecEventsReport(20)
		now := time.Now().UTC()
		for idx, ev := range titanReport.Events {
			if len(recent) >= maxEvents {
				break
			}
			if ev.Action != titanExecActionDeny {
				continue
			}
			rule := ev.RuleID
			if rule == "" {
				rule = "TITAN.EXEC_DENY"
			}
			recent = append(recent, OverviewThreatMapEvent{
				ID: "titan-" + strconv.FormatUint(ev.TsNS, 36) + "-" + strconv.Itoa(idx), Time: now, Area: "titan", Severity: "high", Score: 90,
				Process: ev.Comm, Path: "cgroup:" + strconv.FormatUint(ev.CgroupID, 10), Summary: "Titan exec gate denied: " + rule,
				Rules: []string{rule}, Decision: "deny-exec", Blocked: true,
			})
		}
	}
	sort.SliceStable(recent, func(i, j int) bool {
		return recent[i].Time.After(recent[j].Time)
	})
	if len(recent) > maxEvents {
		recent = recent[:maxEvents]
	}
	return recent
}

func normalizeHostIP(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		trimmed = host
	}
	trimmed = strings.Trim(trimmed, "[]")
	if net.ParseIP(trimmed) == nil {
		return ""
	}
	return trimmed
}

func optionalParen(value string) string {
	if value == "" {
		return ""
	}
	return " (" + value + ")"
}

func optionalALPN(alpn []string) string {
	if len(alpn) == 0 {
		return ""
	}
	return " [" + strings.Join(alpn, ",") + "]"
}

// geoStatusOrNil reports the GeoIP matrix state so the panel can say when the map is running without
// placement data instead of showing an empty world.
func (s *APIServer) geoStatusOrNil() any {
	if s.geo == nil {
		return nil
	}
	return s.geo.Status()
}

func nonEmptyRule(rule string) []string {
	if strings.TrimSpace(rule) == "" {
		return nil
	}
	return []string{rule}
}

// incidentBlocked reads the answer the platform already recorded rather than inferring one.
func incidentBlocked(decision, action string) bool {
	for _, value := range []string{decision, action} {
		lowered := strings.ToLower(strings.TrimSpace(value))
		if strings.HasPrefix(lowered, "deny") ||
			strings.Contains(lowered, "block") ||
			strings.Contains(lowered, "kill") ||
			strings.Contains(lowered, "drop") ||
			strings.Contains(lowered, "contain") ||
			strings.Contains(lowered, "quarantine") ||
			strings.Contains(lowered, "taint") ||
			strings.Contains(lowered, "freeze") {
			return true
		}
	}
	return false
}

// aggregateOverviewCountries rolls the bounded source list up per country. A non-zero since drops
// sources that have not been seen since that instant, so the dashboard's 24-hour bar and the map's
// all-source heat are one computation under two windows.
func aggregateOverviewCountries(sources []OverviewThreatMapSource, since time.Time) []OverviewThreatMapCountry {
	byCode := make(map[string]*OverviewThreatMapCountry)
	for _, source := range sources {
		if !since.IsZero() && source.LastSeen.Before(since) {
			continue
		}
		if source.CountryCode == "" {
			continue
		}
		entry, ok := byCode[source.CountryCode]
		if !ok {
			entry = &OverviewThreatMapCountry{CountryCode: source.CountryCode, Country: source.Country}
			byCode[source.CountryCode] = entry
		}
		entry.Total++
		if source.Blocked {
			entry.Blocked++
		}
		entry.Severity = worstSeverity(entry.Severity, source.Severity)
		for _, area := range source.Areas {
			switch area {
			case "kinetic":
				entry.Kinetic++
			case "l7":
				entry.L7++
			case "xdr":
				entry.XDR++
			}
		}
		if entry.Latitude == nil && source.Latitude != nil {
			entry.Latitude, entry.Longitude = source.Latitude, source.Longitude
		}
	}
	out := make([]OverviewThreatMapCountry, 0, len(byCode))
	for _, entry := range byCode {
		out = append(out, *entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].CountryCode < out[j].CountryCode
	})
	return out
}

func countPlaced(sources []OverviewThreatMapSource) int {
	placed := 0
	for _, source := range sources {
		if source.Latitude != nil && source.Longitude != nil {
			placed++
		}
	}
	return placed
}

func countBlocked(sources []OverviewThreatMapSource) int {
	blocked := 0
	for _, source := range sources {
		if source.Blocked {
			blocked++
		}
	}
	return blocked
}

func countArea(sources []OverviewThreatMapSource, area string) int {
	count := 0
	for _, source := range sources {
		for _, have := range source.Areas {
			if have == area {
				count++
				break
			}
		}
	}
	return count
}
