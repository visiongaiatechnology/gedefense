// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// ThreatFeedSourceSettings is the administrable descriptor of one feed source.
type ThreatFeedSourceSettings struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	URL              string `json:"url"`
	Format           string `json:"format"`
	Action           string `json:"action"`
	Priority         int    `json:"priority"`
	TrustWeight      int    `json:"trust_weight"`
	RefreshMinutes   int    `json:"refresh_minutes"`
	MaxEntries       int    `json:"max_entries"`
	MaxDownloadBytes int    `json:"max_download_bytes"`
}

// ThreatIntelTransportSettings is the administrable transport policy. HTTPS,
// certificate verification, the 443 destination port and the resolved-address
// anti-poisoning check are enforced unconditionally and are not listed here.
type ThreatIntelTransportSettings struct {
	AllowedHosts           []string `json:"allowed_hosts"`
	MaxRedirects           int      `json:"max_redirects"`
	AllowCrossHostRedirect bool     `json:"allow_cross_host_redirect"`
	RequireContentType     bool     `json:"require_content_type"`
	AllowedContentTypes    []string `json:"allowed_content_types"`
}

// ThreatIntelValidationSettings bounds what a download may contribute.
type ThreatIntelValidationSettings struct {
	IPv4Enabled               bool   `json:"ipv4_enabled"`
	IPv6Enabled               bool   `json:"ipv6_enabled"`
	MinimumValidEntryPermille int    `json:"minimum_valid_entry_permille"`
	MalformedEntryPermille    int    `json:"malformed_entry_permille"`
	GenerationPolicy          string `json:"generation_policy"`
}

// ThreatIntelRetrySettings controls bounded retry with exponential backoff.
type ThreatIntelRetrySettings struct {
	Attempts       int `json:"attempts"`
	BackoffSeconds int `json:"backoff_seconds"`
}

// ThreatIntelKernelSettings controls how a validated generation reaches the
// kernel. Rollback on a failed diff is a hard invariant, not a setting.
type ThreatIntelKernelSettings struct {
	AutoApply          bool `json:"auto_apply"`
	MaximumDiffPerSync int  `json:"maximum_diff_per_sync"`
	DivergenceDegrades bool `json:"divergence_degrades_release"`
}

// ThreatIntelFabricSettings is the administrable Threat Intelligence surface.
type ThreatIntelFabricSettings struct {
	Enabled        bool `json:"enabled"`
	AutoSync       bool `json:"auto_sync"`
	RefreshMinutes int  `json:"refresh_minutes"`

	StaleWarningMinutes  int `json:"stale_warning_minutes"`
	StaleCriticalMinutes int `json:"stale_critical_minutes"`

	MaxDownloadBytesPerFeed int `json:"max_download_bytes_per_feed"`
	MaxEntriesPerFeed       int `json:"max_entries_per_feed"`
	MaxTotalEntries         int `json:"max_total_entries"`
	DownloadTimeoutSeconds  int `json:"download_timeout_seconds"`
	ConcurrentDownloads     int `json:"concurrent_downloads"`

	Transport  ThreatIntelTransportSettings  `json:"transport"`
	Validation ThreatIntelValidationSettings `json:"validation"`
	Retry      ThreatIntelRetrySettings      `json:"retry"`
	Kernel     ThreatIntelKernelSettings     `json:"kernel_apply"`

	Feeds []ThreatFeedSourceSettings `json:"feeds"`
}

const (
	ThreatIntelFeedLimit          = 256
	ThreatIntelConcurrentLimit    = 16
	ThreatIntelRedirectLimit      = 10
	ThreatIntelRetryLimit         = 5
	ThreatIntelBackoffLimit       = 300
	ThreatIntelRefreshFloor       = 5
	ThreatIntelRefreshCeiling     = 1440
	ThreatIntelDownloadFloorBytes = 1 << 10
	ThreatIntelDownloadCeilBytes  = 64 << 20
)

// defaultThreatIntelFabricSettings derives the first Fabric revision from the
// static bootstrap configuration and the compiled-in sovereign feed set, so an
// existing deployment keeps exactly its previous behaviour after migration.
func defaultThreatIntelFabricSettings(cfg config.FeedConfig, sources []config.ThreatFeedSource) ThreatIntelFabricSettings {
	refresh := cfg.RefreshMinutes
	if refresh < ThreatIntelRefreshFloor || refresh > ThreatIntelRefreshCeiling {
		refresh = 720
	}
	maxDownload := cfg.MaxDownloadBytes
	if maxDownload < ThreatIntelDownloadFloorBytes {
		maxDownload = 16 << 20
	}
	maxEntries := cfg.MaxEntries
	if maxEntries < 1 {
		maxEntries = 250000
	}
	out := ThreatIntelFabricSettings{
		Enabled: cfg.Enabled, AutoSync: false, RefreshMinutes: refresh,
		StaleWarningMinutes:  refresh * 2,
		StaleCriticalMinutes: refresh * 6,

		MaxDownloadBytesPerFeed: int(maxDownload),
		MaxEntriesPerFeed:       maxEntries,
		MaxTotalEntries:         maxEntries,
		DownloadTimeoutSeconds:  25,
		ConcurrentDownloads:     3,

		Transport: ThreatIntelTransportSettings{
			AllowedHosts:        []string{},
			MaxRedirects:        2,
			RequireContentType:  false,
			AllowedContentTypes: []string{"text/plain", "application/json", "application/octet-stream", "text/"},
		},
		Validation: ThreatIntelValidationSettings{
			IPv4Enabled: true, IPv6Enabled: true,
			MinimumValidEntryPermille: 0,
			MalformedEntryPermille:    250,
			GenerationPolicy:          "bump",
		},
		Retry:  ThreatIntelRetrySettings{Attempts: 2, BackoffSeconds: 5},
		Kernel: ThreatIntelKernelSettings{AutoApply: false, MaximumDiffPerSync: 0, DivergenceDegrades: true},
		Feeds:  make([]ThreatFeedSourceSettings, 0, len(sources)),
	}
	for index, source := range sources {
		out.Feeds = append(out.Feeds, ThreatFeedSourceSettings{
			ID: source.ID, Name: source.Name, Enabled: true, URL: source.URL,
			Format: source.Format, Action: string(source.Action),
			Priority: (index + 1) * 10, TrustWeight: 100,
			RefreshMinutes: 0, MaxEntries: 0, MaxDownloadBytes: 0,
		})
	}
	return out
}

func cloneThreatIntelFabricSettings(in ThreatIntelFabricSettings) ThreatIntelFabricSettings {
	out := in
	out.Transport.AllowedHosts = append([]string(nil), in.Transport.AllowedHosts...)
	out.Transport.AllowedContentTypes = append([]string(nil), in.Transport.AllowedContentTypes...)
	out.Feeds = append([]ThreatFeedSourceSettings(nil), in.Feeds...)
	return out
}

// validateThreatIntelFabricSettings normalizes and bounds the whole namespace.
// Anything the dashboard can express but the runtime cannot honour safely is
// rejected here rather than being silently clamped.
func validateThreatIntelFabricSettings(settings *ThreatIntelFabricSettings) error {
	if settings.RefreshMinutes < ThreatIntelRefreshFloor || settings.RefreshMinutes > ThreatIntelRefreshCeiling {
		return fmt.Errorf("threat intelligence refresh interval must be between %d and %d minutes", ThreatIntelRefreshFloor, ThreatIntelRefreshCeiling)
	}
	if settings.StaleWarningMinutes < 1 || settings.StaleWarningMinutes > 100000 {
		return fmt.Errorf("threat intelligence stale warning interval is outside safe bounds")
	}
	if settings.StaleCriticalMinutes < settings.StaleWarningMinutes || settings.StaleCriticalMinutes > 100000 {
		return fmt.Errorf("threat intelligence stale critical interval must be at least the warning interval")
	}
	if settings.MaxDownloadBytesPerFeed < ThreatIntelDownloadFloorBytes || settings.MaxDownloadBytesPerFeed > ThreatIntelDownloadCeilBytes {
		return fmt.Errorf("threat intelligence download bound must be between 1 KiB and 64 MiB")
	}
	if settings.MaxEntriesPerFeed < 1 || settings.MaxEntriesPerFeed > 5000000 {
		return fmt.Errorf("threat intelligence per-feed entry bound is outside safe bounds")
	}
	if settings.MaxTotalEntries < 1 || settings.MaxTotalEntries > 5000000 {
		return fmt.Errorf("threat intelligence total entry bound is outside safe bounds")
	}
	if settings.DownloadTimeoutSeconds < 5 || settings.DownloadTimeoutSeconds > 300 {
		return fmt.Errorf("threat intelligence download timeout must be between 5 and 300 seconds")
	}
	if settings.ConcurrentDownloads < 1 || settings.ConcurrentDownloads > ThreatIntelConcurrentLimit {
		return fmt.Errorf("threat intelligence concurrency must be between 1 and %d", ThreatIntelConcurrentLimit)
	}
	if settings.Transport.MaxRedirects < 0 || settings.Transport.MaxRedirects > ThreatIntelRedirectLimit {
		return fmt.Errorf("threat intelligence redirect budget must be between 0 and %d", ThreatIntelRedirectLimit)
	}
	if len(settings.Transport.AllowedHosts) > 512 {
		return fmt.Errorf("threat intelligence host allowlist exceeds 512 entries")
	}
	seenHosts := make(map[string]struct{}, len(settings.Transport.AllowedHosts))
	hosts := make([]string, 0, len(settings.Transport.AllowedHosts))
	for _, raw := range settings.Transport.AllowedHosts {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if host == "" {
			continue
		}
		if strings.ContainsAny(host, "/*: \t\r\n\x00") {
			return fmt.Errorf("threat intelligence host allowlist entry %q must be a bare hostname", raw)
		}
		if _, exists := seenHosts[host]; exists {
			continue
		}
		seenHosts[host] = struct{}{}
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	settings.Transport.AllowedHosts = hosts
	if len(settings.Transport.AllowedContentTypes) > 32 {
		return fmt.Errorf("threat intelligence content type policy exceeds 32 entries")
	}
	if settings.Transport.RequireContentType && len(settings.Transport.AllowedContentTypes) == 0 {
		return fmt.Errorf("threat intelligence content type policy is required but empty")
	}
	seenTypes := make(map[string]struct{}, len(settings.Transport.AllowedContentTypes))
	types := make([]string, 0, len(settings.Transport.AllowedContentTypes))
	for _, raw := range settings.Transport.AllowedContentTypes {
		media := strings.ToLower(strings.TrimSpace(raw))
		if media == "" {
			continue
		}
		if strings.ContainsAny(media, " \t\r\n\x00,;") {
			return fmt.Errorf("threat intelligence content type %q must be a bare media type or prefix", raw)
		}
		if _, exists := seenTypes[media]; exists {
			continue
		}
		seenTypes[media] = struct{}{}
		types = append(types, media)
	}
	sort.Strings(types)
	settings.Transport.AllowedContentTypes = types
	if settings.Validation.MinimumValidEntryPermille < 0 || settings.Validation.MinimumValidEntryPermille > 1000 {
		return fmt.Errorf("threat intelligence minimum entry ratio must be between 0 and 1000 per mille")
	}
	if settings.Validation.MalformedEntryPermille < 0 || settings.Validation.MalformedEntryPermille > 1000 {
		return fmt.Errorf("threat intelligence malformed entry threshold must be between 0 and 1000 per mille")
	}
	switch settings.Validation.GenerationPolicy {
	case "bump", "stable":
	default:
		return fmt.Errorf("threat intelligence generation policy must be bump or stable")
	}
	if !settings.Validation.IPv4Enabled && !settings.Validation.IPv6Enabled {
		return fmt.Errorf("threat intelligence must accept at least one address family")
	}
	if settings.Retry.Attempts < 0 || settings.Retry.Attempts > ThreatIntelRetryLimit {
		return fmt.Errorf("threat intelligence retry attempts must be between 0 and %d", ThreatIntelRetryLimit)
	}
	if settings.Retry.BackoffSeconds < 1 || settings.Retry.BackoffSeconds > ThreatIntelBackoffLimit {
		return fmt.Errorf("threat intelligence retry backoff must be between 1 and %d seconds", ThreatIntelBackoffLimit)
	}
	if settings.Kernel.MaximumDiffPerSync < 0 || settings.Kernel.MaximumDiffPerSync > 1000000 {
		return fmt.Errorf("threat intelligence kernel diff budget is outside safe bounds")
	}
	if len(settings.Feeds) > ThreatIntelFeedLimit {
		return fmt.Errorf("threat intelligence feed limit of %d exceeded", ThreatIntelFeedLimit)
	}
	if settings.AutoSync && !settings.Enabled {
		return errors.New("automatic feed synchronisation requires threat intelligence to be enabled")
	}
	if settings.Enabled && len(settings.Feeds) == 0 {
		return errors.New("threat intelligence requires at least one feed definition")
	}

	seenIDs := make(map[string]struct{}, len(settings.Feeds))
	seenURLs := make(map[string]struct{}, len(settings.Feeds))
	feeds := make([]ThreatFeedSourceSettings, 0, len(settings.Feeds))
	for index := range settings.Feeds {
		feed := &settings.Feeds[index]
		feed.ID = strings.ToLower(strings.TrimSpace(feed.ID))
		feed.Name = strings.TrimSpace(feed.Name)
		feed.URL = strings.TrimSpace(feed.URL)
		feed.Format = strings.ToLower(strings.TrimSpace(feed.Format))
		feed.Action = strings.ToUpper(strings.TrimSpace(feed.Action))
		if feed.ID == "" || len(feed.ID) > 64 || !coreipc.ProtocolFieldValid(feed.ID) || strings.Contains(feed.ID, ".") {
			return fmt.Errorf("feed %d identifier must be a protocol-safe identifier of at most 64 characters", index)
		}
		if _, exists := seenIDs[feed.ID]; exists {
			return fmt.Errorf("duplicate feed identifier %q", feed.ID)
		}
		seenIDs[feed.ID] = struct{}{}
		if len(feed.Name) < 1 || len(feed.Name) > 96 || strings.ContainsAny(feed.Name, "\r\n\x00") {
			return fmt.Errorf("feed %s name must contain 1-96 single-line characters", feed.ID)
		}
		switch feed.Format {
		case "lines", "json", "ipsum":
		default:
			return fmt.Errorf("feed %s format must be lines, json or ipsum", feed.ID)
		}
		switch config.FeedAction(feed.Action) {
		case config.FeedActionBlock, config.FeedActionCorrelateOnly, config.FeedActionAnnotateOnly:
		default:
			return fmt.Errorf("feed %s action must be BLOCK, CORRELATE_ONLY or ANNOTATE_ONLY", feed.ID)
		}
		if feed.Priority < 0 || feed.Priority > 1000000 {
			return fmt.Errorf("feed %s priority is outside safe bounds", feed.ID)
		}
		if feed.TrustWeight < 1 || feed.TrustWeight > 1000 {
			return fmt.Errorf("feed %s trust weight must be between 1 and 1000", feed.ID)
		}
		if feed.RefreshMinutes != 0 && (feed.RefreshMinutes < ThreatIntelRefreshFloor || feed.RefreshMinutes > ThreatIntelRefreshCeiling) {
			return fmt.Errorf("feed %s refresh override must be 0 or between %d and %d minutes", feed.ID, ThreatIntelRefreshFloor, ThreatIntelRefreshCeiling)
		}
		if feed.MaxEntries != 0 && (feed.MaxEntries < 1 || feed.MaxEntries > 5000000) {
			return fmt.Errorf("feed %s entry override is outside safe bounds", feed.ID)
		}
		if feed.MaxDownloadBytes != 0 && (feed.MaxDownloadBytes < ThreatIntelDownloadFloorBytes || feed.MaxDownloadBytes > ThreatIntelDownloadCeilBytes) {
			return fmt.Errorf("feed %s download override must be 0 or between 1 KiB and 64 MiB", feed.ID)
		}
		if !feed.Enabled {
			feeds = append(feeds, *feed)
			continue
		}
		if err := validateFeedSourceURL(feed.URL); err != nil {
			return fmt.Errorf("feed %s: %w", feed.ID, err)
		}
		if _, exists := seenURLs[feed.URL]; exists {
			return fmt.Errorf("feed %s duplicates another feed URL", feed.ID)
		}
		seenURLs[feed.URL] = struct{}{}
		feeds = append(feeds, *feed)
	}
	sort.Slice(feeds, func(i, j int) bool {
		if feeds[i].Priority != feeds[j].Priority {
			return feeds[i].Priority < feeds[j].Priority
		}
		return feeds[i].ID < feeds[j].ID
	})
	settings.Feeds = feeds
	return nil
}

// toSource compiles one administrable entry into the runtime descriptor.
func (f ThreatFeedSourceSettings) ToSource() config.ThreatFeedSource {
	return config.ThreatFeedSource{
		ID: f.ID, Name: f.Name, URL: f.URL, Action: config.FeedAction(f.Action), Format: f.Format,
		Priority: f.Priority, TrustWeight: f.TrustWeight, RefreshMinutes: f.RefreshMinutes,
		MaxEntries: f.MaxEntries, MaxDownloadBytes: f.MaxDownloadBytes,
	}
}

// effectiveFeedConfig projects the namespace onto the bounded download
// configuration used by the state store and the kernel diff.
func (f ThreatIntelFabricSettings) EffectiveFeedConfig(base config.FeedConfig) config.FeedConfig {
	out := base
	out.Enabled = f.Enabled
	out.AutoApply = f.Kernel.AutoApply
	out.RefreshMinutes = f.RefreshMinutes
	out.MaxDownloadBytes = int64(f.MaxDownloadBytesPerFeed)
	out.MaxEntries = f.MaxTotalEntries
	out.Sources = out.Sources[:0]
	for _, feed := range f.Feeds {
		if feed.Enabled {
			out.Sources = append(out.Sources, feed.URL)
		}
	}
	return out
}

func (p ThreatIntelValidationSettings) IPv4Allowed(value string) bool {
	if p.IPv4Enabled || strings.Contains(value, ":") {
		return true
	}
	return false
}

func (p ThreatIntelValidationSettings) IPv6Allowed(value string) bool {
	if p.IPv6Enabled || !strings.Contains(value, ":") {
		return true
	}
	return false
}
