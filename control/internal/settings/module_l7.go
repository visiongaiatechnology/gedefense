// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// L7RuleOverride is the administrable view of one built-in L7 detection rule.
type L7RuleOverride struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Score      int    `json:"score"`
	Confidence int    `json:"confidence"`
	AlertOnly  bool   `json:"alert_only"`
}

// L7FabricSettings is the administrable Application Defense surface. It is a
// strict mirror of the mutable part of L7Config plus the rule registry.
type L7FabricSettings struct {
	Enabled bool   `json:"enabled"`
	Mode    string `json:"mode"`
	Socket  string `json:"socket"`

	MaxConcurrent        int `json:"max_concurrent"`
	RequestTimeoutMillis int `json:"request_timeout_millis"`

	MaxEnvelopeBytes   int `json:"max_envelope_bytes"`
	MaxBodyBytes       int `json:"max_body_bytes"`
	MaxUploadBytes     int `json:"max_upload_bytes"`
	MaxURIBytes        int `json:"max_uri_bytes"`
	MaxHeaderBytes     int `json:"max_header_bytes"`
	MaxHeaders         int `json:"max_headers"`
	MaxValueBytes      int `json:"max_value_bytes"`
	MaxInspectionBytes int `json:"max_inspection_bytes"`
	MaxDecodedValues   int `json:"max_decoded_values"`
	MaxDecodeDepth     int `json:"max_decode_depth"`
	MaxJSONDepth       int `json:"max_json_depth"`
	MaxFormFields      int `json:"max_form_fields"`
	MaxMultipartParts  int `json:"max_multipart_parts"`

	AlertScore int `json:"alert_score"`
	BlockScore int `json:"block_score"`
	// EnforceRules restricts block eligibility to the listed built-in rules or families.
	// Empty means the historical behaviour: every rule that is not alert-only may block.
	// The field is omitempty on purpose: the runtime settings document is authenticated over its
	// canonical JSON, so an empty field must not add a byte to documents written by older builds.
	EnforceRules []string `json:"enforce_rules,omitempty"`

	ClientRatePerMinute          int      `json:"client_rate_per_minute"`
	ClientRateBurst              int      `json:"client_rate_burst"`
	SensitiveRatePerMinute       int      `json:"sensitive_rate_per_minute"`
	SensitiveRateBurst           int      `json:"sensitive_rate_burst"`
	SensitiveGlobalRatePerMinute int      `json:"sensitive_global_rate_per_minute"`
	SensitiveGlobalRateBurst     int      `json:"sensitive_global_rate_burst"`
	MaxTrackedClients            int      `json:"max_tracked_clients"`
	SensitivePaths               []string `json:"sensitive_paths"`

	RequirePeerCredentials bool     `json:"require_peer_credentials"`
	AllowedPeerUIDs        []uint32 `json:"allowed_peer_uids"`
	AllowedPeerGIDs        []uint32 `json:"allowed_peer_gids"`
	SocketGroup            string   `json:"socket_group"`

	InlineEnabled          bool     `json:"inline_enabled"`
	InlineSocket           string   `json:"inline_socket"`
	InlineUpstream         string   `json:"inline_upstream"`
	InlineMaxResponseBytes int      `json:"inline_max_response_bytes"`
	AllowedHosts           []string `json:"allowed_hosts,omitempty"`

	TLSEnabled                 bool     `json:"tls_enabled"`
	TLSAllowedDomains          []string `json:"tls_allowed_domains"`
	TLSFloodThreshold          int      `json:"tls_flood_threshold"`
	TLSSNIStrikeThreshold      int      `json:"tls_sni_strike_threshold"`
	TLSAntiSpoof               bool     `json:"tls_anti_spoof"`
	TLSMaxClientHelloBytes     int      `json:"tls_max_client_hello_bytes"`
	TLSJA3File                 string   `json:"tls_ja3_file"`
	TLSJA3Reload               bool     `json:"tls_ja3_reload"`
	TLSUnknownFingerprint      string   `json:"tls_unknown_fingerprint"`
	TLSUnknownFingerprintScore int      `json:"tls_unknown_fingerprint_score"`

	Rules []L7RuleOverride `json:"rules,omitempty"`
}

// defaultL7FabricSettings derives the first Fabric revision from the static
// bootstrap configuration so an existing deployment keeps its effective
// behaviour after the v2 settings migration.
func defaultL7FabricSettings(cfg config.L7Config) L7FabricSettings {
	return L7FabricSettings{
		Enabled: cfg.Enabled, Mode: cfg.Mode, Socket: cfg.Socket,
		MaxConcurrent: cfg.MaxConcurrent, RequestTimeoutMillis: cfg.RequestTimeoutMillis,
		MaxEnvelopeBytes: cfg.MaxEnvelopeBytes, MaxBodyBytes: cfg.MaxBodyBytes, MaxUploadBytes: cfg.MaxUploadBytes,
		MaxURIBytes: cfg.MaxURIBytes, MaxHeaderBytes: cfg.MaxHeaderBytes, MaxHeaders: cfg.MaxHeaders,
		MaxValueBytes: cfg.MaxValueBytes, MaxInspectionBytes: cfg.MaxInspectionBytes, MaxDecodedValues: cfg.MaxDecodedValues,
		MaxDecodeDepth: cfg.MaxDecodeDepth, MaxJSONDepth: cfg.MaxJSONDepth, MaxFormFields: cfg.MaxFormFields,
		MaxMultipartParts: cfg.MaxMultipartParts,
		AlertScore:        cfg.AlertScore, BlockScore: cfg.BlockScore,
		EnforceRules:        append([]string(nil), cfg.EnforceRules...),
		ClientRatePerMinute: cfg.ClientRatePerMinute, ClientRateBurst: cfg.ClientRateBurst,
		SensitiveRatePerMinute: cfg.SensitiveRatePerMinute, SensitiveRateBurst: cfg.SensitiveRateBurst,
		SensitiveGlobalRatePerMinute: cfg.SensitiveGlobalRatePerMinute, SensitiveGlobalRateBurst: cfg.SensitiveGlobalRateBurst,
		MaxTrackedClients: cfg.MaxTrackedClients, SensitivePaths: append([]string(nil), cfg.SensitivePaths...),
		RequirePeerCredentials: cfg.RequirePeerCredentials,
		AllowedPeerUIDs:        append([]uint32(nil), cfg.AllowedPeerUIDs...),
		AllowedPeerGIDs:        append([]uint32(nil), cfg.AllowedPeerGIDs...),
		SocketGroup:            cfg.SocketGroup,
		InlineEnabled:          cfg.InlineEnabled, InlineSocket: cfg.InlineSocket, InlineUpstream: cfg.InlineUpstream,
		InlineMaxResponseBytes: cfg.InlineMaxResponseBytes,
		TLSEnabled:             cfg.TLSEnabled, TLSAllowedDomains: append([]string(nil), cfg.TLSAllowedDomains...),
		TLSFloodThreshold: cfg.TLSFloodThreshold, TLSSNIStrikeThreshold: cfg.TLSSNIStrikeThreshold,
		TLSAntiSpoof: cfg.TLSAntiSpoof, TLSMaxClientHelloBytes: cfg.TLSMaxClientHelloBytes, TLSJA3File: cfg.TLSJA3File,
		TLSUnknownFingerprint: "allow", TLSUnknownFingerprintScore: 35,
		Rules: []L7RuleOverride{},
	}
}

func cloneL7FabricSettings(in L7FabricSettings) L7FabricSettings {
	out := in
	out.SensitivePaths = append([]string(nil), in.SensitivePaths...)
	out.AllowedPeerUIDs = append([]uint32(nil), in.AllowedPeerUIDs...)
	out.AllowedPeerGIDs = append([]uint32(nil), in.AllowedPeerGIDs...)
	out.TLSAllowedDomains = append([]string(nil), in.TLSAllowedDomains...)
	out.AllowedHosts = append([]string(nil), in.AllowedHosts...)
	out.Rules = append([]L7RuleOverride(nil), in.Rules...)
	out.EnforceRules = append([]string(nil), in.EnforceRules...)
	return out
}

// withSocketPaths re-attaches the previously active socket paths when a
// revision omits them, so an incomplete dashboard payload can never blank a
// listener path and silently disable a socket.
func (f L7FabricSettings) WithSocketPaths(previous L7FabricSettings) L7FabricSettings {
	out := f
	if strings.TrimSpace(out.Socket) == "" {
		out.Socket = previous.Socket
	}
	if strings.TrimSpace(out.InlineSocket) == "" {
		out.InlineSocket = previous.InlineSocket
	}
	return out
}

// toConfig compiles the administrable surface into the runtime configuration
// consumed by the inspection engine.
func (f L7FabricSettings) ToConfig() config.L7Config {
	return config.L7Config{
		Enabled: f.Enabled, Mode: f.Mode, Socket: f.Socket, SocketGroup: f.SocketGroup,
		RequestTimeoutMillis: f.RequestTimeoutMillis, MaxConcurrent: f.MaxConcurrent,
		MaxEnvelopeBytes: f.MaxEnvelopeBytes, MaxBodyBytes: f.MaxBodyBytes, MaxUploadBytes: f.MaxUploadBytes,
		MaxURIBytes: f.MaxURIBytes, MaxHeaderBytes: f.MaxHeaderBytes, MaxHeaders: f.MaxHeaders,
		MaxValueBytes: f.MaxValueBytes, MaxInspectionBytes: f.MaxInspectionBytes, MaxDecodedValues: f.MaxDecodedValues,
		MaxDecodeDepth: f.MaxDecodeDepth, MaxJSONDepth: f.MaxJSONDepth, MaxFormFields: f.MaxFormFields,
		MaxMultipartParts: f.MaxMultipartParts,
		AlertScore:        f.AlertScore, BlockScore: f.BlockScore,
		EnforceRules:        append([]string(nil), f.EnforceRules...),
		ClientRatePerMinute: f.ClientRatePerMinute, ClientRateBurst: f.ClientRateBurst,
		SensitiveRatePerMinute: f.SensitiveRatePerMinute, SensitiveRateBurst: f.SensitiveRateBurst,
		SensitiveGlobalRatePerMinute: f.SensitiveGlobalRatePerMinute, SensitiveGlobalRateBurst: f.SensitiveGlobalRateBurst,
		MaxTrackedClients: f.MaxTrackedClients, SensitivePaths: append([]string(nil), f.SensitivePaths...),
		RequirePeerCredentials: f.RequirePeerCredentials,
		AllowedPeerUIDs:        append([]uint32(nil), f.AllowedPeerUIDs...),
		AllowedPeerGIDs:        append([]uint32(nil), f.AllowedPeerGIDs...),
		InlineEnabled:          f.InlineEnabled, InlineSocket: f.InlineSocket, InlineUpstream: f.InlineUpstream,
		InlineMaxResponseBytes: f.InlineMaxResponseBytes,
		TLSEnabled:             f.TLSEnabled, TLSAllowedDomains: append([]string(nil), f.TLSAllowedDomains...),
		TLSFloodThreshold: f.TLSFloodThreshold, TLSSNIStrikeThreshold: f.TLSSNIStrikeThreshold,
		TLSAntiSpoof: f.TLSAntiSpoof, TLSMaxClientHelloBytes: f.TLSMaxClientHelloBytes, TLSJA3File: f.TLSJA3File,
	}
}

// L7RestartClassKeys lists every fabric key that cannot be activated in a
// running process. Persisted values are honoured on the next service start.
var L7RestartClassKeys = []string{
	"enabled", "max_concurrent", "request_timeout_millis", "socket", "max_tracked_clients",
	"require_peer_credentials", "allowed_peer_uids", "allowed_peer_gids", "socket_group",
	"inline_enabled", "inline_socket", "inline_upstream", "tls_enabled",
}

// l7RestartClassChanged reports whether a revision requires a service restart
// before it can become the effective runtime configuration.
func l7RestartClassChanged(previous, next L7FabricSettings) bool {
	if previous.Enabled != next.Enabled ||
		previous.MaxConcurrent != next.MaxConcurrent ||
		previous.RequestTimeoutMillis != next.RequestTimeoutMillis ||
		previous.Socket != next.Socket ||
		previous.MaxTrackedClients != next.MaxTrackedClients ||
		previous.RequirePeerCredentials != next.RequirePeerCredentials ||
		previous.SocketGroup != next.SocketGroup ||
		previous.InlineEnabled != next.InlineEnabled ||
		previous.InlineSocket != next.InlineSocket ||
		previous.InlineUpstream != next.InlineUpstream ||
		previous.TLSEnabled != next.TLSEnabled {
		return true
	}
	return !equalUint32Slice(previous.AllowedPeerUIDs, next.AllowedPeerUIDs) ||
		!equalUint32Slice(previous.AllowedPeerGIDs, next.AllowedPeerGIDs)
}

func equalUint32Slice(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// l7RuleWiringChanged reports whether a revision changes detection wiring that
// must not be mutated while the fabric is enforcing.
func l7RuleWiringChanged(previous, next L7FabricSettings) bool {
	return !equalL7RuleOverrides(previous.Rules, next.Rules)
}

func equalL7RuleOverrides(a, b []L7RuleOverride) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// validateL7FabricSettings enforces the same safety relations as the static
// configuration validator, plus the rule registry contract. Hard safety limits
// are never bypassable from the dashboard.
func validateL7FabricSettings(settings *L7FabricSettings) error {
	if settings.Mode != "observe" && settings.Mode != "block" {
		return fmt.Errorf("l7 mode must be observe or block")
	}
	if settings.MaxConcurrent < 1 || settings.MaxConcurrent > 1024 {
		return fmt.Errorf("l7 max concurrent inspections must be between 1 and 1024")
	}
	if settings.RequestTimeoutMillis < 50 || settings.RequestTimeoutMillis > 10000 {
		return fmt.Errorf("l7 request timeout must be between 50 and 10000 milliseconds")
	}
	if settings.MaxBodyBytes < 0 || settings.MaxUploadBytes < 0 || settings.MaxUploadBytes > settings.MaxBodyBytes {
		return fmt.Errorf("l7 upload bound must not exceed the body bound")
	}
	if settings.MaxBodyBytes > 16<<20 || settings.MaxEnvelopeBytes < 4096 || settings.MaxEnvelopeBytes > 32<<20 {
		return fmt.Errorf("l7 body and envelope bounds are outside safe limits")
	}
	requiredInspection := settings.MaxBodyBytes + settings.MaxHeaderBytes + (2 * settings.MaxURIBytes) + (64 << 10)
	if settings.MaxInspectionBytes < requiredInspection {
		return fmt.Errorf("l7 inspection budget must cover body, header and URI budgets")
	}
	requiredEnvelope := ((settings.MaxBodyBytes + 2) / 3 * 4) + settings.MaxHeaderBytes + (64 << 10)
	if settings.MaxEnvelopeBytes < requiredEnvelope {
		return fmt.Errorf("l7 envelope bound must cover the base64 body, header and URI budgets")
	}
	if settings.MaxURIBytes < 256 || settings.MaxHeaderBytes < 1024 || settings.MaxHeaders < 8 ||
		settings.MaxValueBytes < 256 || settings.MaxDecodedValues < 16 || settings.MaxFormFields < 1 {
		return fmt.Errorf("l7 request bounds are below the safe minimum")
	}
	if settings.MaxDecodeDepth < 1 || settings.MaxDecodeDepth > 16 || settings.MaxJSONDepth < 1 || settings.MaxJSONDepth > 256 {
		return fmt.Errorf("l7 decode budgets are outside safe bounds")
	}
	if settings.MaxMultipartParts < 1 || settings.MaxMultipartParts > 4096 {
		return fmt.Errorf("l7 multipart part budget is outside safe bounds")
	}
	if settings.AlertScore < 1 || settings.BlockScore > 250 || settings.AlertScore >= settings.BlockScore {
		return fmt.Errorf("l7 scores must satisfy 1 <= alert < block <= 250")
	}
	if settings.ClientRatePerMinute < 1 || settings.ClientRateBurst < 1 ||
		settings.SensitiveRatePerMinute < 1 || settings.SensitiveRateBurst < 1 ||
		settings.SensitiveGlobalRatePerMinute < 1 || settings.SensitiveGlobalRateBurst < 1 {
		return fmt.Errorf("l7 rate limits must be positive")
	}
	if settings.MaxTrackedClients < 64 || settings.MaxTrackedClients > 1000000 {
		return fmt.Errorf("l7 tracked client bound must be between 64 and 1000000")
	}
	if settings.InlineMaxResponseBytes < 0 || settings.InlineMaxResponseBytes > 16<<20 {
		return fmt.Errorf("l7 inline response bound is outside safe limits")
	}
	if len(settings.AllowedHosts) > 512 {
		return fmt.Errorf("l7 allowed host list exceeds 512 entries")
	}
	seenAllowedHosts := make(map[string]struct{}, len(settings.AllowedHosts))
	normalizedAllowedHosts := make([]string, 0, len(settings.AllowedHosts))
	for _, raw := range settings.AllowedHosts {
		host, err := normalizeL7Host(raw)
		if err != nil {
			return fmt.Errorf("l7 allowed host %q is invalid: %w", raw, err)
		}
		if _, exists := seenAllowedHosts[host]; exists {
			continue
		}
		seenAllowedHosts[host] = struct{}{}
		normalizedAllowedHosts = append(normalizedAllowedHosts, host)
	}
	sort.Strings(normalizedAllowedHosts)
	settings.AllowedHosts = normalizedAllowedHosts
	if len(settings.SensitivePaths) > 512 {
		return fmt.Errorf("l7 sensitive path list exceeds 512 entries")
	}
	seenPaths := make(map[string]struct{}, len(settings.SensitivePaths))
	normalizedPaths := make([]string, 0, len(settings.SensitivePaths))
	for _, raw := range settings.SensitivePaths {
		path := strings.TrimSpace(raw)
		if path == "" || path[0] != '/' || strings.ContainsAny(path, "?#\x00") || len(path) > settings.MaxURIBytes {
			return fmt.Errorf("l7 sensitive path %q must be an absolute request path", raw)
		}
		if _, exists := seenPaths[path]; exists {
			continue
		}
		seenPaths[path] = struct{}{}
		normalizedPaths = append(normalizedPaths, path)
	}
	sort.Strings(normalizedPaths)
	settings.SensitivePaths = normalizedPaths
	if settings.RequirePeerCredentials && (settings.Enabled || settings.InlineEnabled) &&
		len(settings.AllowedPeerUIDs) == 0 && len(settings.AllowedPeerGIDs) == 0 && strings.TrimSpace(settings.SocketGroup) == "" {
		return fmt.Errorf("l7 peer credentials require an allowed UID/GID list or a socket_group whose primary GID is attested via SO_PEERCRED")
	}
	if len(settings.AllowedPeerUIDs) > 128 || len(settings.AllowedPeerGIDs) > 128 {
		return fmt.Errorf("l7 peer identity lists exceed 128 entries")
	}
	settings.AllowedPeerUIDs = normalizeUIDList(settings.AllowedPeerUIDs)
	settings.AllowedPeerGIDs = normalizeUIDList(settings.AllowedPeerGIDs)
	if settings.SocketGroup != "" && !config.IsSafeUnixIdentityName(settings.SocketGroup) {
		return fmt.Errorf("l7 socket group name is invalid")
	}
	if settings.InlineEnabled && !settings.Enabled {
		return fmt.Errorf("l7 inline edge requires the Application Defense engine")
	}
	if settings.InlineEnabled && settings.InlineSocket == settings.Socket {
		return fmt.Errorf("l7 inline socket must differ from the inspection socket")
	}
	if settings.InlineEnabled {
		if err := config.ValidateL7InlineUpstream(settings.InlineUpstream); err != nil {
			return err
		}
	}
	if settings.MaxEnvelopeBytes*settings.MaxConcurrent > 256<<20 {
		return fmt.Errorf("l7 envelope budget times concurrency exceeds 256 MiB")
	}
	if settings.MaxInspectionBytes*settings.MaxConcurrent > 256<<20 {
		return fmt.Errorf("l7 inspection budget times concurrency exceeds 256 MiB")
	}
	perInspection := int64(settings.MaxEnvelopeBytes) + int64(settings.MaxBodyBytes) + int64(settings.MaxInspectionBytes) + int64(settings.InlineMaxResponseBytes)
	if perInspection*int64(settings.MaxConcurrent) > 384<<20 {
		return fmt.Errorf("l7 aggregate inspection memory budget exceeds 384 MiB")
	}
	if settings.TLSEnabled {
		if settings.TLSFloodThreshold < 2 || settings.TLSFloodThreshold > 100000 {
			return fmt.Errorf("l7 TLS flood threshold is outside safe bounds")
		}
		if settings.TLSSNIStrikeThreshold < 2 || settings.TLSSNIStrikeThreshold > 1000 {
			return fmt.Errorf("l7 SNI strike threshold is outside safe bounds")
		}
		if settings.TLSMaxClientHelloBytes < 1024 || settings.TLSMaxClientHelloBytes > 1<<20 {
			return fmt.Errorf("l7 ClientHello bound must be between 1024 and 1048576 bytes")
		}
	}
	if settings.TLSUnknownFingerprint != "allow" && settings.TLSUnknownFingerprint != "alert" {
		return fmt.Errorf("l7 unknown fingerprint behaviour must be allow or alert")
	}
	if settings.TLSUnknownFingerprintScore < 1 || settings.TLSUnknownFingerprintScore > 250 {
		return fmt.Errorf("l7 unknown fingerprint score must be between 1 and 250")
	}
	if len(settings.TLSAllowedDomains) > 4096 {
		return fmt.Errorf("l7 TLS allowed domain list exceeds 4096 entries")
	}
	seenDomains := make(map[string]struct{}, len(settings.TLSAllowedDomains))
	normalizedDomains := make([]string, 0, len(settings.TLSAllowedDomains))
	for _, raw := range settings.TLSAllowedDomains {
		domain, err := normalizeAllowedTLSHostname(raw)
		if err != nil {
			return err
		}
		if _, exists := seenDomains[domain]; exists {
			continue
		}
		seenDomains[domain] = struct{}{}
		normalizedDomains = append(normalizedDomains, domain)
	}
	sort.Strings(normalizedDomains)
	settings.TLSAllowedDomains = normalizedDomains
	if settings.TLSJA3File != "" {
		if err := validateAbsoluteCleanPath("l7 JA3 fingerprint file", settings.TLSJA3File); err != nil {
			return err
		}
	}
	if len(settings.Rules) > l7RuleOverrideLimit {
		return fmt.Errorf("l7 rule override limit of %d exceeded", l7RuleOverrideLimit)
	}
	seenRules := make(map[string]struct{}, len(settings.Rules))
	for i := range settings.Rules {
		rule := &settings.Rules[i]
		rule.ID = strings.ToUpper(strings.TrimSpace(rule.ID))
		if !l7RuleOverrideIDAllowed(rule.ID) {
			return fmt.Errorf("l7 rule override %q is not a supported built-in rule", rule.ID)
		}
		if _, exists := seenRules[rule.ID]; exists {
			return fmt.Errorf("duplicate l7 rule override %q", rule.ID)
		}
		seenRules[rule.ID] = struct{}{}
		if rule.Score < 1 || rule.Score > 250 {
			return fmt.Errorf("l7 rule override %s score must be between 1 and 250", rule.ID)
		}
		if rule.Confidence < 1 || rule.Confidence > 100 {
			return fmt.Errorf("l7 rule override %s confidence must be between 1 and 100", rule.ID)
		}
	}
	sort.Slice(settings.Rules, func(i, j int) bool { return settings.Rules[i].ID < settings.Rules[j].ID })
	if len(settings.EnforceRules) > l7RuleOverrideLimit {
		return fmt.Errorf("l7 enforce rule limit of %d exceeded", l7RuleOverrideLimit)
	}
	seenEnforce := make(map[string]struct{}, len(settings.EnforceRules))
	normalizedEnforce := make([]string, 0, len(settings.EnforceRules))
	for _, raw := range settings.EnforceRules {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		if !l7RuleOverrideIDAllowed(id) && !isL7RuleFamily(id) {
			return fmt.Errorf("l7 enforce rule %q is not a supported built-in rule or family", raw)
		}
		if _, duplicate := seenEnforce[id]; duplicate {
			continue
		}
		seenEnforce[id] = struct{}{}
		normalizedEnforce = append(normalizedEnforce, id)
	}
	sort.Strings(normalizedEnforce)
	settings.EnforceRules = normalizedEnforce
	settings.TLSJA3Reload = false
	return nil
}

func normalizeUIDList(values []uint32) []uint32 {
	if len(values) == 0 {
		return []uint32{}
	}
	sort.Slice(values, func(i, j int) bool { return values[i] < values[j] })
	out := values[:0]
	var previous uint32
	for i, value := range values {
		if i > 0 && value == previous {
			continue
		}
		previous = value
		out = append(out, value)
	}
	return out
}

// validateAbsoluteCleanPath rejects relative, unclean and oversized paths so a
// settings revision can never widen a filesystem read.
func validateAbsoluteCleanPath(label, path string) error {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "//") || strings.ContainsAny(path, "\x00\r\n") {
		return fmt.Errorf("%s must be a clean absolute path", label)
	}
	if path != "/" && strings.HasSuffix(path, "/") {
		return fmt.Errorf("%s must be a clean absolute path", label)
	}
	for _, component := range strings.Split(path, "/") {
		if component == "." || component == ".." {
			return fmt.Errorf("%s must not contain relative components", label)
		}
	}
	if len(path) > 512 {
		return fmt.Errorf("%s exceeds 512 bytes", label)
	}
	return nil
}

// normalizeAllowedTLSHostname lowercases and structurally validates one
// administrable TLS domain entry. Wildcards are not accepted: the TLS engine
// matches authoritative hostnames only.
func normalizeAllowedTLSHostname(raw string) (string, error) {
	domain := strings.ToLower(strings.TrimSpace(raw))
	domain = strings.TrimSuffix(domain, ".")
	if domain == "" || len(domain) > 253 {
		return "", fmt.Errorf("l7 TLS allowed domain %q is invalid", raw)
	}
	if strings.ContainsAny(domain, "*/\x00 \t\r\n") {
		return "", fmt.Errorf("l7 TLS allowed domain %q must be an exact hostname", raw)
	}
	labels := strings.Split(domain, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("l7 TLS allowed domain %q is invalid", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
				continue
			}
			return "", fmt.Errorf("l7 TLS allowed domain %q contains an invalid character", raw)
		}
	}
	return domain, nil
}

func normalizeL7Host(raw string) (string, error) {
	host := strings.TrimSpace(raw)
	if host == "" || len(host) > 255 || strings.ContainsAny(host, "\r\n\x00 /?#@") {
		return "", fmt.Errorf("%w: invalid host", ErrL7InvalidRequest)
	}
	parsed, err := url.Parse("http://" + host)
	if err != nil || parsed.Host != host || parsed.User != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("%w: invalid host", ErrL7InvalidRequest)
	}
	port := parsed.Port()
	if port != "" {
		value, parseErr := strconv.Atoi(port)
		if parseErr != nil || value < 1 || value > 65535 {
			return "", fmt.Errorf("%w: invalid host port", ErrL7InvalidRequest)
		}
	}
	hostname := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if hostname == "" {
		return "", fmt.Errorf("%w: invalid host", ErrL7InvalidRequest)
	}
	if ip := net.ParseIP(hostname); ip != nil {
		hostname = ip.String()
		if port != "" {
			return net.JoinHostPort(hostname, port), nil
		}
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]", nil
		}
		return hostname, nil
	}
	if !validDNSHostname(hostname) {
		return "", fmt.Errorf("%w: invalid host name", ErrL7InvalidRequest)
	}
	if port != "" {
		return net.JoinHostPort(hostname, port), nil
	}
	return hostname, nil
}

func validDNSHostname(host string) bool {
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			b := label[i]
			if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' {
				continue
			}
			return false
		}
	}
	return true
}
