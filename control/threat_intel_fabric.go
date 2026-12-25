// STATUS: DIAMANT VGT SUPREME
package main

import (
	"sort"
	"strings"
	"sync/atomic"
)

// Threat Intelligence Fabric administration.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 18
// (Threat Intelligence settings) plus section 49 (settings are compiled into a
// compact immutable snapshot that the runtime reads).
//
// Design invariants:
//
//  1. One sync resolves exactly one snapshot. A feed mutation published while a
//     sync is running can never produce a half-old source set.
//  2. Transport safety, anti-poisoning filtering and kernel rollback are hard
//     safety invariants. They are enforced unconditionally and are deliberately
//     NOT exposed as toggles (plan section 43).
//  3. Source ordering is deterministic. Priority and trust weight decide which
//     entries survive the global entry budget, so the same input always
//     produces the same generation.

// threatIntelSnapshot is the immutable configuration view read by one sync.
type threatIntelSnapshot struct {
	revision uint64
	settings ThreatIntelFabricSettings
	sources  []ThreatFeedSource
	byID     map[string]ThreatFeedSource
	hosts    map[string]struct{}
}

type threatIntelRuntime struct {
	ptr atomic.Pointer[threatIntelSnapshot]
}

func buildThreatIntelSnapshot(settings ThreatIntelFabricSettings, revision uint64) *threatIntelSnapshot {
	effective := cloneThreatIntelFabricSettings(settings)
	snapshot := &threatIntelSnapshot{
		revision: revision,
		settings: effective,
		byID:     make(map[string]ThreatFeedSource, len(effective.Feeds)),
		hosts:    make(map[string]struct{}, len(effective.Transport.AllowedHosts)),
	}
	for _, host := range effective.Transport.AllowedHosts {
		snapshot.hosts[host] = struct{}{}
	}
	for _, feed := range effective.Feeds {
		source := feed.ToSource()
		snapshot.byID[source.ID] = source
		if feed.Enabled {
			snapshot.sources = append(snapshot.sources, source)
		}
	}
	return snapshot
}

func newThreatIntelRuntime(settings ThreatIntelFabricSettings, revision uint64) *threatIntelRuntime {
	runtime := &threatIntelRuntime{}
	runtime.ptr.Store(buildThreatIntelSnapshot(settings, revision))
	return runtime
}

func (r *threatIntelRuntime) current() *threatIntelSnapshot {
	if r == nil {
		return nil
	}
	return r.ptr.Load()
}

func (r *threatIntelRuntime) publish(snapshot *threatIntelSnapshot) {
	if r == nil || snapshot == nil {
		return
	}
	r.ptr.Store(snapshot)
}

func (r *threatIntelRuntime) activeSettings() ThreatIntelFabricSettings {
	snapshot := r.current()
	if snapshot == nil {
		return ThreatIntelFabricSettings{}
	}
	return cloneThreatIntelFabricSettings(snapshot.settings)
}

// hostAllowed reports whether a feed host is inside the administrable allowlist.
// An empty allowlist means "any public host": the unconditional public-host and
// anti-poisoning checks still apply.
func (s *threatIntelSnapshot) hostAllowed(host string) bool {
	if s == nil || len(s.hosts) == 0 {
		return true
	}
	_, ok := s.hosts[strings.TrimSuffix(strings.ToLower(host), ".")]
	return ok
}

// contentAllowed enforces the administrable content type policy.
func (s *threatIntelSnapshot) contentAllowed(header string) bool {
	if s == nil {
		return true
	}
	media := strings.ToLower(strings.TrimSpace(header))
	if idx := strings.IndexByte(media, ';'); idx >= 0 {
		media = strings.TrimSpace(media[:idx])
	}
	if media == "" {
		return !s.settings.Transport.RequireContentType
	}
	for _, allowed := range s.settings.Transport.AllowedContentTypes {
		if media == allowed || strings.HasPrefix(media, allowed) {
			return true
		}
	}
	return false
}

// feedBounds resolves the effective per-feed bounds with global fallback.
func (s *threatIntelSnapshot) feedBounds(source ThreatFeedSource) (maxEntries int, maxBytes int64, timeoutSeconds int) {
	maxEntries = s.settings.MaxEntriesPerFeed
	if source.MaxEntries > 0 {
		maxEntries = source.MaxEntries
	}
	maxBytes = int64(s.settings.MaxDownloadBytesPerFeed)
	if source.MaxDownloadBytes > 0 {
		maxBytes = int64(source.MaxDownloadBytes)
	}
	timeoutSeconds = s.settings.DownloadTimeoutSeconds
	return maxEntries, maxBytes, timeoutSeconds
}

// orderedSources returns the enabled sources in deterministic priority order.
// Trust weight breaks priority ties, so the highest-trust source is evaluated
// first and therefore wins the global entry budget.
func (s *threatIntelSnapshot) orderedSources() []ThreatFeedSource {
	if s == nil {
		return nil
	}
	out := append([]ThreatFeedSource(nil), s.sources...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		if out[i].TrustWeight != out[j].TrustWeight {
			return out[i].TrustWeight > out[j].TrustWeight
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// applyThreatIntelSettings validates and publishes a committed Fabric revision.
// Source-set and per-feed changes are reload-class: a sync already in flight
// keeps its snapshot and the next sync observes the new one.
func (m *FeedManager) applyThreatIntelSettings(settings ThreatIntelFabricSettings, revision uint64) error {
	if m == nil || m.live == nil {
		return nil
	}
	candidate := cloneThreatIntelFabricSettings(settings)
	if err := validateThreatIntelFabricSettings(&candidate); err != nil {
		return err
	}
	snapshot := buildThreatIntelSnapshot(candidate, revision)
	m.live.publish(snapshot)
	m.applyRuntimeConfig(snapshot.settings)
	m.reconcileSourceStates(snapshot)
	return nil
}

// reconcileSourceStates projects the published revision onto the per-feed
// generation state and republishes the active generations. Without this a feed
// whose action or name changed would keep serving the previous classification
// until the next successful download.
func (m *FeedManager) reconcileSourceStates(snapshot *threatIntelSnapshot) {
	if snapshot == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, source := range snapshot.sources {
		state, exists := m.feedStates[source.ID]
		if !exists {
			m.feedStates[source.ID] = &FeedGenerationState{ID: source.ID, Name: source.Name, Action: source.Action}
			continue
		}
		state.Name = source.Name
		state.Action = source.Action
		state.Status = computeFeedStatus(state, snapshot.settings)
	}
	m.composeGenerationsLocked(snapshot.settings)
	_ = m.savePersistentStateLocked()
}

// applyRuntimeConfig projects the published revision onto the bounded download
// configuration. The existing value is read under the same lock that replaces
// it, so no caller can observe a torn configuration.
func (m *FeedManager) applyRuntimeConfig(settings ThreatIntelFabricSettings) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = settings.EffectiveFeedConfig(m.cfg)
}

// LiveSettings returns the Threat Intelligence revision that is active.
func (m *FeedManager) LiveSettings() ThreatIntelFabricSettings {
	if m == nil || m.live == nil {
		return ThreatIntelFabricSettings{}
	}
	return m.live.activeSettings()
}

// LiveRevision returns the Fabric revision projected onto the running manager.
func (m *FeedManager) LiveRevision() uint64 {
	if m == nil || m.live == nil {
		return 0
	}
	snapshot := m.live.current()
	if snapshot == nil {
		return 0
	}
	return snapshot.revision
}

// KernelDivergent reports a userspace/kernel mismatch that must never be
// presented as a healthy state (plan section 39, configuration drift).
func (m *FeedManager) KernelDivergent() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.kernelApplyStatus == kernelApplyDivergent
}

// ThreatIntelModuleDetails is the presentation payload the Settings surface
// shows next to the administrable fields. It reports only what the runtime can
// prove about itself.
type ThreatIntelModuleDetails struct {
	ActiveRevision   uint64                `json:"active_revision"`
	EnabledSources   int                   `json:"enabled_sources"`
	DisabledSources  int                   `json:"disabled_sources"`
	TotalVectors     int                   `json:"total_vectors"`
	BlockVectors     int                   `json:"block_vectors"`
	CorrelateVectors int                   `json:"correlate_vectors"`
	AnnotateVectors  int                   `json:"annotate_vectors"`
	KernelStatus     string                `json:"kernel_apply_status"`
	KernelDivergent  bool                  `json:"kernel_divergent"`
	LastKernelError  string                `json:"last_kernel_error,omitempty"`
	Feeds            []FeedGenerationState `json:"feeds"`
}

// ModuleDetails builds the module presentation payload without exposing raw
// indicator arrays.
func (m *FeedManager) ModuleDetails() ThreatIntelModuleDetails {
	if m == nil {
		return ThreatIntelModuleDetails{}
	}
	settings := m.LiveSettings()
	details := ThreatIntelModuleDetails{
		ActiveRevision:   m.LiveRevision(),
		BlockVectors:     m.blockIndex.Count(),
		CorrelateVectors: m.correlateIndex.Count(),
		AnnotateVectors:  m.annotateIndex.Count(),
		KernelDivergent:  m.KernelDivergent(),
	}
	details.TotalVectors = details.BlockVectors + details.CorrelateVectors + details.AnnotateVectors
	for _, feed := range settings.Feeds {
		if feed.Enabled {
			details.EnabledSources++
		} else {
			details.DisabledSources++
		}
	}
	details.KernelStatus, _, _, details.LastKernelError = m.KernelApplyStatus()
	details.Feeds = m.SnapshotFeedStates()
	return details
}

// shouldAdvanceGeneration implements the administrable generation policy. Under
// "stable" a byte-identical re-download refreshes freshness without advancing
// the published generation, which stops feeds that rarely change from churning
// the generation on every sync.
func shouldAdvanceGeneration(state *FeedGenerationState, digest string, policy ThreatIntelValidationSettings) bool {
	if state == nil {
		return true
	}
	if policy.GenerationPolicy == "stable" && state.LastGoodGen > 0 && digest == state.LastGoodFingerprint {
		return false
	}
	return true
}
