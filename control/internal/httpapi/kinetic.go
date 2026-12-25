// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package httpapi

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// KineticLiveBounds reports history completeness and truncation limits for kinetic/live.
type KineticLiveBounds struct {
	SourceLimit                int    `json:"source_limit"`
	EventLimit                 int    `json:"event_limit"`
	EventCapacity              int    `json:"event_capacity"`
	EventDropsTotal            uint64 `json:"event_drops_total"`
	EventHistoryComplete       bool   `json:"event_history_complete"`
	SourceRetentionSeconds     int64  `json:"source_retention_seconds"`
	SourceHistoryComplete      bool   `json:"source_history_complete"`
	AggregationHistoryComplete bool   `json:"aggregation_history_complete"`
	AggregateEvictionsTotal    uint64 `json:"aggregate_evictions_total"`
	SourceBucketResolution     string `json:"source_bucket_resolution"`
	TopPortsBasis              string `json:"top_ports_basis"`
	TopRulesBasis              string `json:"top_rules_basis"`
	Bounded                    bool   `json:"bounded"`
}

// KineticCountryAggregate summarizes source hits and blocks by country code.
type KineticCountryAggregate struct {
	Code    string  `json:"code"`
	Name    string  `json:"name"`
	Events  int     `json:"events"`
	Blocked int     `json:"blocked"`
	Hits    int     `json:"hits"`
	Lat     float64 `json:"lat"`
	Lon     float64 `json:"lon"`
}

// KineticLiveResponse is the wire payload for GET /api/v1/kinetic/live.
type KineticLiveResponse struct {
	GeneratedAt   time.Time                        `json:"generated_at"`
	Window        string                           `json:"window"`
	WindowSeconds int64                            `json:"window_seconds"`
	StateFilter   string                           `json:"state_filter"`
	ActiveBlocks  int                              `json:"active_blocks"`
	Status        state.KineticTelemetry           `json:"status"`
	Traffic       kinetic.KineticTrafficWindow     `json:"traffic"`
	Sources       []kinetic.KineticSourceSnapshot  `json:"sources"`
	Events        []kinetic.KineticEvent           `json:"events"`
	Decisions     []kinetic.KineticEvent           `json:"decisions"`
	Subnets       []kinetic.KineticSubnetAggregate `json:"subnets"`
	TopRules      []kinetic.KineticTopRule         `json:"top_rules"`
	TopPorts      []kinetic.KineticTopPort         `json:"top_ports"`
	Countries     []KineticCountryAggregate        `json:"countries"`
	Geo           any                              `json:"geo"`
	Bounds        KineticLiveBounds                `json:"bounds"`
}

// KineticHost is the narrow Layer-4 port for Kinetic telemetry HTTP handlers.
type KineticHost interface {
	HasKinetic() bool
	ParseWindow(raw string) (kinetic.KineticWindowSpec, bool)
	ActiveBlocks(now time.Time) int
	SnapshotTelemetry() state.KineticTelemetry
	TrafficWindow(spec kinetic.KineticWindowSpec, now time.Time) kinetic.KineticTrafficWindow
	SourceSnapshot(limit int) []kinetic.KineticSourceSnapshot
	SourceSnapshotForWindow(limit int, spec kinetic.KineticWindowSpec, now time.Time) []kinetic.KineticSourceSnapshot
	EnrichSources(sources []kinetic.KineticSourceSnapshot)
	RecentEvents() ([]kinetic.KineticEvent, uint64)
	RecentEventsForWindow(spec kinetic.KineticWindowSpec, now time.Time, limit int) ([]kinetic.KineticEvent, uint64, bool)
	EventCapacity() int
	GeoStatus() any
	Origin() (any, string)
	Sweep(now time.Time)
}

// KineticRequestLimit parses ?limit=N bounded to [1,250].
func KineticRequestLimit(r *http.Request, fallback int) (int, error) {
	limit := fallback
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 250 {
			return 0, errors.New("limit must be between 1 and 250")
		}
		limit = parsed
	}
	return limit, nil
}

// FilterKineticSourcesByState applies the all/suspicious/blocked state filter.
func FilterKineticSourcesByState(sources []kinetic.KineticSourceSnapshot, stateFilter string) ([]kinetic.KineticSourceSnapshot, bool) {
	stateFilter = strings.ToLower(strings.TrimSpace(stateFilter))
	if stateFilter == "" {
		stateFilter = "all"
	}
	if stateFilter != "all" && stateFilter != "suspicious" && stateFilter != "blocked" {
		return nil, false
	}
	if stateFilter == "all" {
		return sources, true
	}
	out := make([]kinetic.KineticSourceSnapshot, 0, len(sources))
	for _, src := range sources {
		st := strings.ToUpper(src.State)
		switch stateFilter {
		case "blocked":
			if src.Blocked || st == "BLOCKED" {
				out = append(out, src)
			}
		case "suspicious":
			if src.Blocked || src.Score >= 40 || st == "SUSPICIOUS" || st == "SCAN" || st == "BURST" || st == "THREAT" || st == "BLOCKED" {
				out = append(out, src)
			}
		}
	}
	return out, true
}

// KineticSourceBucketResolution selects the chart bucket label for a window duration.
func KineticSourceBucketResolution(spec kinetic.KineticWindowSpec) string {
	if spec.Duration <= time.Minute {
		return "60s-calendar"
	}
	if spec.Duration <= time.Hour {
		return "5m"
	}
	return "1h"
}

// AggregateKineticCountries folds geolocated source snapshots by country code.
func AggregateKineticCountries(sources []kinetic.KineticSourceSnapshot) []KineticCountryAggregate {
	byCountry := make(map[string]*KineticCountryAggregate)
	for _, source := range sources {
		if source.CountryCode == "" || source.Latitude == nil || source.Longitude == nil {
			continue
		}
		agg := byCountry[source.CountryCode]
		if agg == nil {
			agg = &KineticCountryAggregate{Code: source.CountryCode, Name: source.Country}
			byCountry[source.CountryCode] = agg
		}
		agg.Events++
		n := float64(agg.Events)
		agg.Lat += (*source.Latitude - agg.Lat) / n
		agg.Lon += (*source.Longitude - agg.Lon) / n
		hits := source.WindowHits
		if hits <= 0 {
			hits = source.Hits
		}
		agg.Hits += hits
		if source.Blocked {
			agg.Blocked++
		}
	}
	countries := make([]KineticCountryAggregate, 0, len(byCountry))
	for _, agg := range byCountry {
		countries = append(countries, *agg)
	}
	sort.Slice(countries, func(i, j int) bool {
		if countries[i].Hits != countries[j].Hits {
			return countries[i].Hits > countries[j].Hits
		}
		return countries[i].Code < countries[j].Code
	})
	return countries
}

// HandleGetKineticLive serves GET /api/v1/kinetic/live.
func HandleGetKineticLive(host KineticHost, w http.ResponseWriter, r *http.Request) {
	spec, ok := host.ParseWindow(r.URL.Query().Get("window"))
	if !ok {
		apiError(w, http.StatusBadRequest, "invalid kinetic window", errors.New("supported windows: live, 1m, 5m, 15m, 1h, 24h"))
		return
	}
	limit, err := KineticRequestLimit(r, 100)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid source limit", err)
		return
	}
	stateFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	if stateFilter == "" {
		stateFilter = "all"
	}
	now := time.Now().UTC()
	if !host.HasKinetic() {
		if _, valid := FilterKineticSourcesByState(nil, stateFilter); !valid {
			apiError(w, http.StatusBadRequest, "invalid kinetic state filter", errors.New("supported filters: all, suspicious, blocked"))
			return
		}
		writeJSON(w, http.StatusOK, KineticLiveResponse{
			GeneratedAt: now, Window: spec.Name, WindowSeconds: int64(spec.Duration / time.Second), StateFilter: stateFilter, ActiveBlocks: host.ActiveBlocks(now),
			Status: kinetic.DefaultKineticTelemetry(), Traffic: kinetic.KineticTrafficWindow{Name: spec.Name, Seconds: int64(spec.Duration / time.Second), GeneratedAt: now},
			Sources: []kinetic.KineticSourceSnapshot{}, Events: []kinetic.KineticEvent{}, Decisions: []kinetic.KineticEvent{}, Subnets: []kinetic.KineticSubnetAggregate{},
			TopRules: []kinetic.KineticTopRule{}, TopPorts: []kinetic.KineticTopPort{}, Countries: []KineticCountryAggregate{}, Geo: host.GeoStatus(),
			Bounds: KineticLiveBounds{SourceLimit: limit, EventLimit: limit, SourceRetentionSeconds: int64(kinetic.SourceRetention / time.Second),
				SourceBucketResolution: KineticSourceBucketResolution(spec), TopPortsBasis: "security_events", TopRulesBasis: "security_events", Bounded: true},
		})
		return
	}
	status := host.SnapshotTelemetry()
	traffic := host.TrafficWindow(spec, now)
	sources := host.SourceSnapshotForWindow(limit, spec, now)
	host.EnrichSources(sources)
	filtered, valid := FilterKineticSourcesByState(sources, stateFilter)
	if !valid {
		apiError(w, http.StatusBadRequest, "invalid kinetic state filter", errors.New("supported filters: all, suspicious, blocked"))
		return
	}
	events, drops, eventsComplete := host.RecentEventsForWindow(spec, now, limit)
	countries := AggregateKineticCountries(filtered)
	sourceComplete := spec.Duration <= kinetic.SourceRetention && traffic.HistoryComplete && status.TrackingEvictionsTotal == 0
	decLimit := limit
	if decLimit > 50 {
		decLimit = 50
	}
	writeJSON(w, http.StatusOK, KineticLiveResponse{
		GeneratedAt: now, Window: spec.Name, WindowSeconds: int64(spec.Duration / time.Second), StateFilter: stateFilter, ActiveBlocks: host.ActiveBlocks(now),
		Status: status, Traffic: traffic, Sources: filtered, Events: events, Decisions: kinetic.KineticDecisions(events, decLimit),
		Subnets: kinetic.AggregateKineticSubnets(filtered, 20), TopRules: kinetic.AggregateKineticRules(events, 12), TopPorts: kinetic.AggregateKineticPorts(events, 12),
		Countries: countries, Geo: host.GeoStatus(),
		Bounds: KineticLiveBounds{
			SourceLimit: limit, EventLimit: limit, EventCapacity: host.EventCapacity(), EventDropsTotal: drops,
			EventHistoryComplete: eventsComplete, SourceRetentionSeconds: int64(kinetic.SourceRetention / time.Second),
			SourceHistoryComplete: sourceComplete, AggregationHistoryComplete: status.AggregateEvictionsTotal == 0, AggregateEvictionsTotal: status.AggregateEvictionsTotal,
			SourceBucketResolution: KineticSourceBucketResolution(spec),
			TopPortsBasis:          "security_events", TopRulesBasis: "security_events", Bounded: true,
		},
	})
}

// HandleGetKineticStatus serves GET /api/v1/kinetic/status.
func HandleGetKineticStatus(host KineticHost, w http.ResponseWriter, _ *http.Request) {
	if !host.HasKinetic() {
		writeJSON(w, http.StatusOK, kinetic.DefaultKineticTelemetry())
		return
	}
	writeJSON(w, http.StatusOK, host.SnapshotTelemetry())
}

// HandleGetKineticEvents serves GET /api/v1/kinetic/events.
func HandleGetKineticEvents(host KineticHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasKinetic() {
		writeJSON(w, http.StatusOK, map[string]any{"events": []kinetic.KineticEvent{}, "drops": uint64(0)})
		return
	}
	if rawWindow := strings.TrimSpace(r.URL.Query().Get("window")); rawWindow != "" {
		spec, ok := host.ParseWindow(rawWindow)
		if !ok {
			apiError(w, http.StatusBadRequest, "invalid kinetic window", errors.New("supported windows: live, 1m, 5m, 15m, 1h, 24h"))
			return
		}
		limit, err := KineticRequestLimit(r, 100)
		if err != nil {
			apiError(w, http.StatusBadRequest, "invalid event limit", err)
			return
		}
		events, drops, complete := host.RecentEventsForWindow(spec, time.Now().UTC(), limit)
		writeJSON(w, http.StatusOK, map[string]any{"events": events, "drops": drops, "window": spec.Name, "history_complete": complete})
		return
	}
	events, drops := host.RecentEvents()
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "drops": drops})
}

// HandleGetKineticSources serves GET /api/v1/kinetic/sources.
func HandleGetKineticSources(host KineticHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasKinetic() {
		writeJSON(w, http.StatusOK, map[string]any{"sources": []kinetic.KineticSourceSnapshot{}})
		return
	}
	limit, err := KineticRequestLimit(r, 100)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid source limit", err)
		return
	}
	var sources []kinetic.KineticSourceSnapshot
	windowName := ""
	if rawWindow := strings.TrimSpace(r.URL.Query().Get("window")); rawWindow != "" {
		spec, ok := host.ParseWindow(rawWindow)
		if !ok {
			apiError(w, http.StatusBadRequest, "invalid kinetic window", errors.New("supported windows: live, 1m, 5m, 15m, 1h, 24h"))
			return
		}
		windowName = spec.Name
		sources = host.SourceSnapshotForWindow(limit, spec, time.Now().UTC())
	} else {
		sources = host.SourceSnapshot(limit)
	}
	host.EnrichSources(sources)
	if stateFilter := strings.TrimSpace(r.URL.Query().Get("state")); stateFilter != "" {
		filtered, ok := FilterKineticSourcesByState(sources, stateFilter)
		if !ok {
			apiError(w, http.StatusBadRequest, "invalid kinetic state filter", errors.New("supported filters: all, suspicious, blocked"))
			return
		}
		sources = filtered
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources, "geo": host.GeoStatus(), "window": windowName})
}

// HandleGetKineticMap serves GET /api/v1/kinetic/map.
func HandleGetKineticMap(host KineticHost, w http.ResponseWriter, r *http.Request) {
	if !host.HasKinetic() {
		origin, _ := host.Origin()
		writeJSON(w, http.StatusOK, map[string]any{"countries": []KineticCountryAggregate{}, "sources": []kinetic.KineticSourceSnapshot{}, "geo": host.GeoStatus(), "origin": origin})
		return
	}
	var sources []kinetic.KineticSourceSnapshot
	windowName := ""
	if rawWindow := strings.TrimSpace(r.URL.Query().Get("window")); rawWindow != "" {
		spec, ok := host.ParseWindow(rawWindow)
		if !ok {
			apiError(w, http.StatusBadRequest, "invalid kinetic window", errors.New("supported windows: live, 1m, 5m, 15m, 1h, 24h"))
			return
		}
		windowName = spec.Name
		sources = host.SourceSnapshotForWindow(250, spec, time.Now().UTC())
	} else {
		sources = host.SourceSnapshot(250)
	}
	host.EnrichSources(sources)
	countries := AggregateKineticCountries(sources)
	origin, note := host.Origin()
	writeJSON(w, http.StatusOK, map[string]any{
		"countries": countries, "sources": sources, "geo": host.GeoStatus(),
		"window": windowName, "origin": origin, "origin_note": note,
	})
}

// HandleReconcileKinetic serves POST /api/v1/kinetic/reconcile.
func HandleReconcileKinetic(host KineticHost, w http.ResponseWriter, _ *http.Request) {
	if host.HasKinetic() {
		host.Sweep(time.Now().UTC())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reconciled": 0,
		"entries":    []contracts.PolicyBlock{},
		"note":       "detector state swept; policy TTL expiry is owned by the central transactional worker",
	})
}
