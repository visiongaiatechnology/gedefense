// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Kinetic telemetry HTTP surface delegating to internal/httpapi.

import (
	"net"
	"net/http"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/httpapi"
)

type (
	kineticLiveBounds       = httpapi.KineticLiveBounds
	kineticLiveResponse     = httpapi.KineticLiveResponse
	kineticCountryAggregate = httpapi.KineticCountryAggregate
)

func kineticRequestLimit(r *http.Request, fallback int) (int, error) {
	return httpapi.KineticRequestLimit(r, fallback)
}
func filterKineticSourcesByState(sources []KineticSourceSnapshot, stateFilter string) ([]KineticSourceSnapshot, bool) {
	return httpapi.FilterKineticSourcesByState(sources, stateFilter)
}
func kineticSourceBucketResolution(spec KineticWindowSpec) string {
	return httpapi.KineticSourceBucketResolution(spec)
}
func aggregateKineticCountries(sources []KineticSourceSnapshot) []kineticCountryAggregate {
	return httpapi.AggregateKineticCountries(sources)
}

func activeKineticBlockCount(state *State, now time.Time) int {
	if state == nil {
		return 0
	}
	count := 0
	for _, entry := range state.BlocksSnapshot() {
		if !entry.Enforced {
			continue
		}
		if !entry.ExpiresAt.IsZero() && !entry.ExpiresAt.After(now) {
			continue
		}
		count++
	}
	return count
}

type apiKineticHost struct{ s *APIServer }

func (h apiKineticHost) HasKinetic() bool { return h.s != nil && h.s.kinetic != nil }
func (h apiKineticHost) ParseWindow(raw string) (KineticWindowSpec, bool) {
	return parseKineticWindow(raw)
}
func (h apiKineticHost) ActiveBlocks(now time.Time) int {
	return activeKineticBlockCount(h.s.state, now)
}
func (h apiKineticHost) SnapshotTelemetry() KineticTelemetry {
	return h.s.kinetic.SnapshotTelemetry()
}
func (h apiKineticHost) TrafficWindow(spec KineticWindowSpec, now time.Time) KineticTrafficWindow {
	return h.s.kinetic.TrafficWindow(spec, now)
}
func (h apiKineticHost) SourceSnapshot(limit int) []KineticSourceSnapshot {
	return h.s.kinetic.SourceSnapshot(limit)
}
func (h apiKineticHost) SourceSnapshotForWindow(limit int, spec KineticWindowSpec, now time.Time) []KineticSourceSnapshot {
	return h.s.kinetic.SourceSnapshotForWindow(limit, spec, now)
}
func (h apiKineticHost) EnrichSources(sources []KineticSourceSnapshot) {
	h.s.enrichKineticSources(sources)
}
func (h apiKineticHost) RecentEvents() ([]KineticEvent, uint64) { return h.s.kinetic.RecentEvents() }
func (h apiKineticHost) RecentEventsForWindow(spec KineticWindowSpec, now time.Time, limit int) ([]KineticEvent, uint64, bool) {
	return h.s.kinetic.RecentEventsForWindow(spec, now, limit)
}
func (h apiKineticHost) EventCapacity() int { return h.s.kinetic.EventCapacity() }
func (h apiKineticHost) GeoStatus() any     { return h.s.geo.Status() }
func (h apiKineticHost) Origin() (any, string) {
	origin := h.s.resolveKineticOrigin()
	return origin, describeOrigin(origin)
}
func (h apiKineticHost) Sweep(now time.Time) { h.s.kinetic.Sweep(now) }

func (s *APIServer) getKineticLive(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetKineticLive(apiKineticHost{s: s}, w, r)
}
func (s *APIServer) getKineticStatus(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetKineticStatus(apiKineticHost{s: s}, w, r)
}
func (s *APIServer) getKineticEvents(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetKineticEvents(apiKineticHost{s: s}, w, r)
}
func (s *APIServer) getKineticSources(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetKineticSources(apiKineticHost{s: s}, w, r)
}
func (s *APIServer) getKineticMap(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleGetKineticMap(apiKineticHost{s: s}, w, r)
}
func (s *APIServer) reconcileKinetic(w http.ResponseWriter, r *http.Request) {
	httpapi.HandleReconcileKinetic(apiKineticHost{s: s}, w, r)
}

func (s *APIServer) enrichKineticSources(sources []KineticSourceSnapshot) {
	if s.geo == nil {
		return
	}
	for i := range sources {
		geo, ok := s.geo.Lookup(net.ParseIP(sources[i].SourceIP))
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
