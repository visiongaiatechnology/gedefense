// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"net"
	"sort"
	"strings"
	"time"
)

const (
	overviewAttackWindow         = 24 * time.Hour
	overviewMaxAttackTypes       = 12
	overviewMaxCountriesPerType  = 3
	overviewMaxSampleRulesPerCat = 3
)

// OverviewAttackCountryStat aggregates events, distinct attacker IPs, and blocks
// for one country within a single attack type or globally.
type OverviewAttackCountryStat struct {
	CountryCode string `json:"country_code"`
	Country     string `json:"country"`
	Events      int    `json:"events"`
	Sources     int    `json:"sources"`
	Blocked     int    `json:"blocked"`
}

// OverviewAttackTypeStat summarizes one detected attack category together with
// its active counters and leading origin country.
type OverviewAttackTypeStat struct {
	ID          string                      `json:"id"`
	Domain      string                      `json:"domain"` // web | network | host
	Severity    string                      `json:"severity"`
	Events      int                         `json:"events"`
	Sources     int                         `json:"sources"`
	Blocked     int                         `json:"blocked"`
	ObserveOnly int                         `json:"observe_only,omitempty"`
	Hits        int                         `json:"hits"`
	SharePct    int                         `json:"share_pct"`
	LocalOnly   int                         `json:"local_only,omitempty"`
	LatestAt    time.Time                   `json:"latest_at,omitempty"`
	SampleRules []string                    `json:"sample_rules,omitempty"`
	TopCountry  *OverviewAttackCountryStat  `json:"top_country,omitempty"`
	Countries   []OverviewAttackCountryStat `json:"countries,omitempty"`
}

// OverviewAttackCounters holds cross-layer headline counters for the Overview
// live attack posture strip between the Hero cockpit and Threat Map.
type OverviewAttackCounters struct {
	TotalEvents       int                        `json:"total_events"`
	BlockedEvents     int                        `json:"blocked_events"`
	WatchlistEvents   int                        `json:"watchlist_events"`
	BlockedRatePct    int                        `json:"blocked_rate_pct"`
	DistinctTypes     int                        `json:"distinct_types"`
	DistinctCountries int                        `json:"distinct_countries"`
	CriticalEvents    int                        `json:"critical_events"`
	HighEvents        int                        `json:"high_events"`
	RansomwareEvents  int                        `json:"ransomware_events"`
	WebEvents         int                        `json:"web_events"`
	NetworkEvents     int                        `json:"network_events"`
	HostEvents        int                        `json:"host_events"`
	PacketHits        int                        `json:"packet_hits"`
	TopCountryOverall *OverviewAttackCountryStat `json:"top_country_overall,omitempty"`
}

// OverviewAttackTelemetry backs the live attack classification panel on Overview.
type OverviewAttackTelemetry struct {
	WindowHours    int                      `json:"window_hours"`
	WindowMode     string                   `json:"window_mode"` // 24h | history
	Counters       OverviewAttackCounters   `json:"counters"`
	TopAttackTypes []OverviewAttackTypeStat `json:"top_attack_types"`
	GeneratedAt    time.Time                `json:"generated_at"`
}

type attackObservation struct {
	ID          string
	Domain      string
	Severity    string
	IP          string
	CountryCode string
	Country     string
	Blocked     bool
	ObserveOnly bool
	Hits        int
	Timestamp   time.Time
	Rules       []string
}

// buildOverviewAttackTelemetry classifies kinetic, incident-ledger, and 6.x
// sensor telemetry into attack types with per-type top origin countries.
func buildOverviewAttackTelemetry(
	kinetic []KineticSourceSnapshot,
	incidents []XDRIncident,
	extSources []OverviewThreatMapSource,
	extEvents []OverviewThreatMapEvent,
	lookupCountry func(string) (string, string),
	now time.Time,
) *OverviewAttackTelemetry {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cutoff := now.Add(-overviewAttackWindow)

	allObs := collectAttackObservations(kinetic, incidents, extSources, extEvents, lookupCountry)
	windowObs := make([]attackObservation, 0, len(allObs))
	for _, obs := range allObs {
		if !obs.Timestamp.IsZero() && !obs.Timestamp.Before(cutoff) {
			windowObs = append(windowObs, obs)
		}
	}

	windowMode := "24h"
	windowHours := 24
	active := windowObs
	if len(active) == 0 && len(allObs) > 0 {
		active = allObs
		windowMode = "history"
		windowHours = 0
	}

	return aggregateAttackTelemetryObservations(active, windowHours, windowMode, now)
}

func collectAttackObservations(
	kinetic []KineticSourceSnapshot,
	incidents []XDRIncident,
	extSources []OverviewThreatMapSource,
	extEvents []OverviewThreatMapEvent,
	lookupCountry func(string) (string, string),
) []attackObservation {
	obs := make([]attackObservation, 0, len(kinetic)+len(incidents)+len(extSources))
	resolveCountry := func(rawIP string) (ip, code, country string) {
		ip = normalizeHostIP(rawIP)
		if ip == "" || lookupCountry == nil {
			return ip, "", ""
		}
		code, country = lookupCountry(ip)
		return ip, code, country
	}

	for _, src := range kinetic {
		rule := strings.TrimSpace(src.LastRule)
		if rule == "" && !src.Blocked && src.Score < 50 && len(src.Ports) < 3 {
			continue
		}
		var rules []string
		if rule != "" {
			rules = []string{rule}
		}
		attackID, domain := classifyAttackType(rules, nil, "kinetic")
		sev := "medium"
		if src.Blocked || src.Score >= 85 {
			sev = "high"
		}
		if src.Score >= 110 {
			sev = "critical"
		}
		hits := src.Hits
		if hits < 1 {
			hits = 1
		}
		ip, code, country := resolveCountry(src.SourceIP)
		observeOnly := !src.Blocked && isObserveOnlyAttackObservation(attackID, rules, "", src.Score)
		obs = append(obs, attackObservation{
			ID:          attackID,
			Domain:      domain,
			Severity:    sev,
			IP:          ip,
			CountryCode: code,
			Country:     country,
			Blocked:     src.Blocked,
			ObserveOnly: observeOnly,
			Hits:        hits,
			Timestamp:   src.LastSeen,
			Rules:       rules,
		})
	}

	for _, inc := range incidents {
		if hasBenignTLSFlowRule(inc.RuleIDs) {
			continue
		}
		attackID, domain := classifyAttackType(inc.RuleIDs, inc.Categories, classifyIncidentMapArea(inc))
		rawRemote := inc.Remote
		if strings.TrimSpace(rawRemote) == "" {
			rawRemote = extractTargetIPFromSummary(inc.Summary)
		}
		ip, code, country := resolveCountry(rawRemote)
		sev := strings.ToLower(strings.TrimSpace(inc.Severity))
		if sev == "" {
			sev = "medium"
		}
		blocked := incidentBlocked(inc.Decision, inc.Action)
		observeOnly := !blocked && isObserveOnlyAttackObservation(attackID, inc.RuleIDs, inc.Decision, inc.Score)
		obs = append(obs, attackObservation{
			ID:          attackID,
			Domain:      domain,
			Severity:    sev,
			IP:          ip,
			CountryCode: code,
			Country:     country,
			Blocked:     blocked,
			ObserveOnly: observeOnly,
			Hits:        1,
			Timestamp:   inc.Time,
			Rules:       inc.RuleIDs,
		})
	}

	for _, src := range extSources {
		// Benign TLS telemetry must never appear as an attack category.
		if (src.Area == "tls" && !src.Blocked && src.Score <= 25) || hasBenignTLSFlowRule(src.Rules) {
			continue
		}
		attackID, domain := classifyAttackType(src.Rules, nil, src.Area)
		ip, code, country := resolveCountry(src.IP)
		hits := src.Hits
		if hits < 1 {
			hits = 1
		}
		observeOnly := !src.Blocked && isObserveOnlyAttackObservation(attackID, src.Rules, "", src.Score)
		obs = append(obs, attackObservation{
			ID:          attackID,
			Domain:      domain,
			Severity:    strings.ToLower(strings.TrimSpace(src.Severity)),
			IP:          ip,
			CountryCode: code,
			Country:     country,
			Blocked:     src.Blocked,
			ObserveOnly: observeOnly,
			Hits:        hits,
			Timestamp:   src.LastSeen,
			Rules:       src.Rules,
		})
	}

	// Capture Titan exec denies or other extended events that do not carry an IP source.
	for _, ev := range extEvents {
		if ev.Area != "titan" {
			continue
		}
		attackID, domain := classifyAttackType(ev.Rules, nil, ev.Area)
		ip, code, country := resolveCountry(ev.Remote)
		obs = append(obs, attackObservation{
			ID:          attackID,
			Domain:      domain,
			Severity:    strings.ToLower(strings.TrimSpace(ev.Severity)),
			IP:          ip,
			CountryCode: code,
			Country:     country,
			Blocked:     ev.Blocked,
			Hits:        1,
			Timestamp:   ev.Time,
			Rules:       ev.Rules,
		})
	}

	return obs
}

func hasBenignTLSFlowRule(rules []string) bool {
	for _, r := range rules {
		upper := strings.ToUpper(strings.TrimSpace(r))
		if upper == "TLS.FLOW_OK" || upper == "TLS.FLOW_NORMAL" || upper == "TLS.CLIENT_HELLO" {
			return true
		}
	}
	return false
}

func isObserveOnlyAttackObservation(attackID string, rules []string, decision string, score int) bool {
	if attackID == "threat_intel" && score <= 80 {
		return true
	}
	for _, r := range rules {
		upper := strings.ToUpper(strings.TrimSpace(r))
		if upper == "XDR.CREDENTIAL_PROBE" ||
			upper == "XDR.MEMORY_SCRAPE_PROBE" ||
			upper == "XDR.PERSISTENCE_ENTRY_DRIFT" ||
			upper == "XDR.LIBRARY_CROSSVIEW" ||
			upper == "XDR.NAME_PATH_MISMATCH" ||
			upper == "XDR.STYX_PCR_EXFIL" ||
			upper == "TITAN.EXEC_AUDIT" ||
			upper == "L7.ENCODING.MULTI_LAYER" ||
			upper == "L7.SCANNER.RECON" ||
			upper == "L7.SCANNER.USER_AGENT" {
			return true
		}
	}
	dec := strings.ToLower(strings.TrimSpace(decision))
	return dec == "observe" || dec == "alert" || dec == "audit"
}

func extractTargetIPFromSummary(summary string) string {
	idx := strings.Index(summary, "targets=")
	if idx < 0 {
		return ""
	}
	rest := summary[idx+len("targets="):]
	if end := strings.IndexAny(rest, "; \t\r\n"); end >= 0 {
		rest = rest[:end]
	}
	for _, token := range strings.Split(rest, ",") {
		candidate := strings.TrimSpace(token)
		if candidate == "" {
			continue
		}
		if ip := net.ParseIP(candidate); ip != nil {
			return ip.String()
		}
		if ip, _, err := net.ParseCIDR(candidate); err == nil && ip != nil {
			return ip.String()
		}
	}
	return ""
}

func classifyAttackType(ruleIDs []string, categories []string, areaHint string) (id string, domain string) {
	checkToken := func(token string) (string, string, bool) {
		upper := strings.ToUpper(strings.TrimSpace(token))
		switch {
		case upper == "":
			return "", "", false
		case strings.Contains(upper, "RANSOM"):
			return "ransomware", "host", true
		case strings.Contains(upper, "SQLI"):
			return "sqli", "web", true
		case strings.Contains(upper, "L7.CMD") || strings.Contains(upper, "COMMAND-INJECTION") ||
			strings.Contains(upper, "L7.CODE") || strings.Contains(upper, "CODE-INJECTION") ||
			strings.Contains(upper, "SSTI") || strings.Contains(upper, "XXE") ||
			strings.Contains(upper, "DESERIALIZ") || strings.Contains(upper, "JNDI"):
			return "rce_injection", "web", true
		case strings.Contains(upper, "XSS"):
			return "xss", "web", true
		case strings.Contains(upper, "L7.PATH") || strings.Contains(upper, "PATH-TRAVERSAL") ||
			strings.Contains(upper, "L7.FILE") || strings.Contains(upper, "FILE-INCLUSION") ||
			strings.Contains(upper, "L7.UPLOAD") || strings.Contains(upper, "FILE-UPLOAD"):
			return "traversal_lfi", "web", true
		case strings.Contains(upper, "SSRF") || strings.Contains(upper, "L7.CRLF") ||
			strings.Contains(upper, "HEADER-INJECTION") || strings.Contains(upper, "L7.HTTP.") ||
			strings.Contains(upper, "PROTOCOL-ANOMALY") || strings.Contains(upper, "ENCODING-EVASION") ||
			strings.Contains(upper, "L7.ENCODING"):
			return "ssrf_protocol", "web", true
		case strings.Contains(upper, "SCANNER"):
			return "scanner", "web", true
		case strings.Contains(upper, "SYN_FLOOD") || strings.Contains(upper, "IP_VELOCITY") ||
			strings.Contains(upper, "IP_RATE") || strings.Contains(upper, "SUBNET_") ||
			strings.Contains(upper, "WIDE_V4") || strings.Contains(upper, "MALFORMED_TCP") ||
			strings.Contains(upper, "TLS.FLOW_STORM") || strings.Contains(upper, "TLS.FLOW_THROTTLE"):
			return "flood_ddos", "network", true
		case strings.Contains(upper, "PORT_SCAN") || strings.Contains(upper, "LOW_SLOW_SCAN") ||
			strings.Contains(upper, "PORT_DIVERSITY"):
			return "port_scan", "network", true
		case strings.Contains(upper, "THREAT_INTEL_MATCH"):
			return "threat_intel", "network", true
		case strings.Contains(upper, "THREAT_INTEL_C2") ||
			strings.Contains(upper, "REVERSE_SHELL") || strings.Contains(upper, "PIPE_SHELL") ||
			strings.Contains(upper, "ENCODED_EXEC") || strings.Contains(upper, "TUNNEL_BINARY") ||
			strings.Contains(upper, "WEB_SHELL") || strings.Contains(upper, "STYX") ||
			strings.Contains(upper, "CELL.LSM"):
			return "shell_c2", "host", true
		case strings.Contains(upper, "CREDENTIAL"):
			return "credential_theft", "host", true
		case strings.Contains(upper, "HIDDEN_BPF") || strings.Contains(upper, "HIDDEN_SOCKET") ||
			strings.Contains(upper, "HIDDEN_PROCESS") || strings.Contains(upper, "BPF_LINK_TAMPER") ||
			strings.Contains(upper, "BPF_PIN_TAMPER") || strings.Contains(upper, "LKM_HIDDEN") ||
			strings.Contains(upper, "FTRACE") || strings.Contains(upper, "PORTLESS_RAW_TAP") ||
			strings.Contains(upper, "LIBRARY_CROSSVIEW") || strings.Contains(upper, "SELF_TAMPER") ||
			strings.Contains(upper, "MORPHEUS") || strings.Contains(upper, "PTRACE_ATTEMPT") ||
			strings.Contains(upper, "KERNEL_PROTOCOL_PROBE"):
			return "kernel_spyware", "host", true
		case strings.Contains(upper, "EDGE.") || strings.Contains(upper, "MALWARE") ||
			strings.Contains(upper, "RATE-LIMIT") || strings.Contains(upper, "L7."):
			return "web_abuse", "web", true
		case strings.Contains(upper, "TITAN.") || strings.Contains(upper, "KD.LINUX.") ||
			strings.Contains(upper, "XDR.") || strings.Contains(upper, "BASELINE.") ||
			strings.Contains(upper, "WORKER."):
			return "host_execution", "host", true
		}
		return "", "", false
	}

	for _, r := range ruleIDs {
		if id, dom, ok := checkToken(r); ok {
			return id, dom
		}
	}
	for _, c := range categories {
		if id, dom, ok := checkToken(c); ok {
			return id, dom
		}
	}
	switch strings.ToLower(strings.TrimSpace(areaHint)) {
	case "l7", "edge":
		return "web_abuse", "web"
	case "kinetic":
		return "port_scan", "network"
	case "tls":
		return "flood_ddos", "network"
	case "styx":
		return "shell_c2", "host"
	default:
		return "host_execution", "host"
	}
}

type attackCountryAcc struct {
	code    string
	country string
	events  int
	blocked int
	ips     map[string]struct{}
}

type attackTypeAcc struct {
	id          string
	domain      string
	severity    string
	events      int
	blocked     int
	observeOnly int
	hits        int
	localOnly   int
	latestAt    time.Time
	ips         map[string]struct{}
	rules       []string
	ruleSet     map[string]struct{}
	countries   map[string]*attackCountryAcc
}

func aggregateAttackTelemetryObservations(
	observations []attackObservation,
	windowHours int,
	windowMode string,
	now time.Time,
) *OverviewAttackTelemetry {
	counters := OverviewAttackCounters{}
	byType := make(map[string]*attackTypeAcc)
	globalCountries := make(map[string]*attackCountryAcc)

	for _, obs := range observations {
		counters.TotalEvents++
		if obs.Blocked {
			counters.BlockedEvents++
		} else if obs.ObserveOnly {
			counters.WatchlistEvents++
		}
		counters.PacketHits += obs.Hits

		switch obs.Severity {
		case "critical":
			counters.CriticalEvents++
		case "high":
			counters.HighEvents++
		}
		if obs.ID == "ransomware" {
			counters.RansomwareEvents++
		}
		switch obs.Domain {
		case "web":
			counters.WebEvents++
		case "network":
			counters.NetworkEvents++
		default:
			counters.HostEvents++
		}

		acc, ok := byType[obs.ID]
		if !ok {
			acc = &attackTypeAcc{
				id:        obs.ID,
				domain:    obs.Domain,
				ips:       make(map[string]struct{}),
				ruleSet:   make(map[string]struct{}),
				countries: make(map[string]*attackCountryAcc),
			}
			byType[obs.ID] = acc
		}
		acc.events++
		if obs.Blocked {
			acc.blocked++
		} else if obs.ObserveOnly {
			acc.observeOnly++
		}
		acc.hits += obs.Hits
		acc.severity = worstSeverity(acc.severity, obs.Severity)
		if obs.Timestamp.After(acc.latestAt) {
			acc.latestAt = obs.Timestamp
		}
		for _, r := range obs.Rules {
			r = strings.TrimSpace(r)
			if r == "" {
				continue
			}
			if _, seen := acc.ruleSet[r]; !seen && len(acc.rules) < overviewMaxSampleRulesPerCat {
				acc.ruleSet[r] = struct{}{}
				acc.rules = append(acc.rules, r)
			}
		}

		if obs.IP == "" {
			acc.localOnly++
		} else {
			acc.ips[obs.IP] = struct{}{}
		}

		if obs.CountryCode != "" {
			name := obs.Country
			if name == "" {
				name = obs.CountryCode
			}
			recordCountry := func(target map[string]*attackCountryAcc) {
				ce, ok := target[obs.CountryCode]
				if !ok {
					ce = &attackCountryAcc{
						code:    obs.CountryCode,
						country: name,
						ips:     make(map[string]struct{}),
					}
					target[obs.CountryCode] = ce
				}
				ce.events++
				if obs.Blocked {
					ce.blocked++
				}
				if obs.IP != "" {
					ce.ips[obs.IP] = struct{}{}
				}
			}
			recordCountry(acc.countries)
			recordCountry(globalCountries)
		}
	}

	enforceable := counters.TotalEvents - counters.WatchlistEvents
	if enforceable > 0 {
		counters.BlockedRatePct = (counters.BlockedEvents * 100) / enforceable
	} else if counters.BlockedEvents > 0 {
		counters.BlockedRatePct = 100
	}
	counters.DistinctTypes = len(byType)
	counters.DistinctCountries = len(globalCountries)
	if sortedGlobal := sortCountryStats(globalCountries); len(sortedGlobal) > 0 {
		top := sortedGlobal[0]
		counters.TopCountryOverall = &top
	}

	list := make([]OverviewAttackTypeStat, 0, len(byType))
	for _, acc := range byType {
		share := 0
		if counters.TotalEvents > 0 {
			share = (acc.events * 100) / counters.TotalEvents
			if share == 0 && acc.events > 0 {
				share = 1
			}
		}
		countries := sortCountryStats(acc.countries)
		if len(countries) > overviewMaxCountriesPerType {
			countries = countries[:overviewMaxCountriesPerType]
		}
		var topCountry *OverviewAttackCountryStat
		if len(countries) > 0 {
			c := countries[0]
			topCountry = &c
		}
		list = append(list, OverviewAttackTypeStat{
			ID:          acc.id,
			Domain:      acc.domain,
			Severity:    acc.severity,
			Events:      acc.events,
			Sources:     len(acc.ips),
			Blocked:     acc.blocked,
			ObserveOnly: acc.observeOnly,
			Hits:        acc.hits,
			SharePct:    share,
			LocalOnly:   acc.localOnly,
			LatestAt:    acc.latestAt,
			SampleRules: acc.rules,
			TopCountry:  topCountry,
			Countries:   countries,
		})
	}

	sort.Slice(list, func(i, j int) bool {
		if list[i].Events != list[j].Events {
			return list[i].Events > list[j].Events
		}
		if list[i].Sources != list[j].Sources {
			return list[i].Sources > list[j].Sources
		}
		if severityRank(list[i].Severity) != severityRank(list[j].Severity) {
			return severityRank(list[i].Severity) > severityRank(list[j].Severity)
		}
		return list[i].ID < list[j].ID
	})
	if len(list) > overviewMaxAttackTypes {
		list = list[:overviewMaxAttackTypes]
	}

	return &OverviewAttackTelemetry{
		WindowHours:    windowHours,
		WindowMode:     windowMode,
		Counters:       counters,
		TopAttackTypes: list,
		GeneratedAt:    now,
	}
}

func sortCountryStats(byCode map[string]*attackCountryAcc) []OverviewAttackCountryStat {
	out := make([]OverviewAttackCountryStat, 0, len(byCode))
	for _, acc := range byCode {
		sources := len(acc.ips)
		if sources == 0 {
			sources = acc.events
		}
		out = append(out, OverviewAttackCountryStat{
			CountryCode: acc.code,
			Country:     acc.country,
			Events:      acc.events,
			Sources:     sources,
			Blocked:     acc.blocked,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Events != out[j].Events {
			return out[i].Events > out[j].Events
		}
		if out[i].Sources != out[j].Sources {
			return out[i].Sources > out[j].Sources
		}
		return out[i].CountryCode < out[j].CountryCode
	})
	return out
}
