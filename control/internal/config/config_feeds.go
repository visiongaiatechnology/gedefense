package config

// FeedAction defines the exact enforcement posture for a Threat Intelligence source.
type FeedAction string

const (
	FeedActionBlock         FeedAction = "BLOCK"
	FeedActionCorrelateOnly FeedAction = "CORRELATE_ONLY"
	FeedActionAnnotateOnly  FeedAction = "ANNOTATE_ONLY"
)

// ThreatFeedSource defines an integrated sovereign feed descriptor.
type ThreatFeedSource struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	URL         string     `json:"url"`
	Action      FeedAction `json:"action"`
	Format      string     `json:"format"` // "json", "lines", "ipsum"
	Description string     `json:"description"`

	// Priority and TrustWeight decide evaluation order and therefore which
	// entries survive the global entry budget. Lower priority wins; trust
	// weight breaks ties. Both are administrable through Fabric Settings.
	Priority    int `json:"priority,omitempty"`
	TrustWeight int `json:"trust_weight,omitempty"`
	// RefreshMinutes, MaxEntries and MaxDownloadBytes are per-feed overrides.
	// Zero means "inherit the global Threat Intelligence bound".
	RefreshMinutes   int `json:"refresh_minutes,omitempty"`
	MaxEntries       int `json:"max_entries,omitempty"`
	MaxDownloadBytes int `json:"max_download_bytes,omitempty"`
}

// FireholLevelOneFeedID names the one feed whose default action was corrected
// from correlate to block. It is a constant because the settings migration
// matches on it by name, and a typo there would migrate nothing while still
// reporting success.
const FireholLevelOneFeedID = "firehol-level-1"

// DefaultThreatFeedSources is the shipped set of nine sovereign Threat
// Intelligence sources with explicit action semantics. FeedConfig.Sources is
// derived from their URLs by DefaultConfig.
var DefaultThreatFeedSources = []ThreatFeedSource{
	{
		ID:          "feodo-c2",
		Name:        "Feodo Tracker C2",
		URL:         "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
		Action:      FeedActionBlock,
		Format:      "lines",
		Description: "Botnet C2 IP blocklist from abuse.ch",
	},
	{
		ID:          "spamhaus-drop-v4",
		Name:        "Spamhaus DROP IPv4",
		URL:         "https://www.spamhaus.org/drop/drop_v4.json",
		Action:      FeedActionBlock,
		Format:      "json",
		Description: "Spamhaus Don't Route Or Peer IPv4 list",
	},
	{
		ID:          "spamhaus-drop-v6",
		Name:        "Spamhaus DROP IPv6",
		URL:         "https://www.spamhaus.org/drop/drop_v6.json",
		Action:      FeedActionBlock,
		Format:      "json",
		Description: "Spamhaus Don't Route Or Peer IPv6 list",
	},
	{
		ID:          "cins-badguys",
		Name:        "CINS Army Badguys",
		URL:         "https://cinsscore.com/list/ci-badguys.txt",
		Action:      FeedActionCorrelateOnly,
		Format:      "lines",
		Description: "CINS Army malicious IP list for correlation",
	},
	{
		ID:          "blocklist-de-all",
		Name:        "blocklist.de All",
		URL:         "https://lists.blocklist.de/lists/all.txt",
		Action:      FeedActionCorrelateOnly,
		Format:      "lines",
		Description: "blocklist.de active attack sources for correlation",
	},
	{
		ID:          "emerging-threats-block",
		Name:        "Emerging Threats Block IPs",
		URL:         "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt",
		Action:      FeedActionCorrelateOnly,
		Format:      "lines",
		Description: "Emerging Threats known malicious IPs for correlation",
	},
	{
		ID:          "ipsum-level-1",
		Name:        "IPsum Level 1+",
		URL:         "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
		Action:      FeedActionCorrelateOnly,
		Format:      "ipsum",
		Description: "Aggregated threat intelligence score for correlation",
	},
	{
		ID:   FireholLevelOneFeedID,
		Name: "FireHOL Level 1",
		URL:  "https://iplists.firehol.org/files/firehol_level1.netset",
		// FireHOL level 1 is a curated aggregate of networks already observed attacking
		// or abusing hosts - hijacked netblocks, confirmed attackers and bogons - and
		// upstream documents it as safe to block outright. Correlating it instead meant
		// the engine recorded known-bad sources and then let them through, which is the
		// one outcome a threat feed must not produce.
		Action:      FeedActionBlock,
		Format:      "lines",
		Description: "FireHOL level 1: curated attacker networks and bogons, enforced as a block prefix set",
	},
	{
		ID:          "tor-bulk-exit",
		Name:        "Tor Bulk Exit Nodes",
		URL:         "https://check.torproject.org/torbulkexitlist",
		Action:      FeedActionAnnotateOnly,
		Format:      "lines",
		Description: "Tor Project exit nodes for telemetry annotation only",
	},
}

// DefaultThreatFeeds maintains backward compatibility with flat URL string slices.
var DefaultThreatFeeds = func() []string {
	urls := make([]string, len(DefaultThreatFeedSources))
	for i, s := range DefaultThreatFeedSources {
		urls[i] = s.URL
	}
	return urls
}()
