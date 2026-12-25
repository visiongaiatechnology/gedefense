// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Application Defense (L7) Fabric administration.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, section 16
// (Application Defense / L7 settings) and section 49 (settings must be
// compiled into compact immutable runtime snapshots; the inspection hot path
// reads one atomic snapshot and never a mutable JSON structure).
//
// Design invariants:
//
//  1. The persisted revision is the only authority. The runtime keeps an
//     immutable snapshot published with a single atomic store, so one
//     inspection always observes one consistent configuration.
//  2. Restart-class values are persisted but never silently activated. The
//     live snapshot keeps the boot value until the process is restarted and
//     the module reports restart_required.
//  3. Operator rule overrides can suppress detections and adjust scores, but
//     an alert-only rule can never contribute to a block decision.

// l7DetectorRuleMetadata describes built-in rules produced by detectors instead of the read-only
// pattern set. Without it the rule catalogue renders them as disabled entries with empty metadata,
// which reads like a broken rule rather than an administrable one.
var l7DetectorRuleMetadata = map[string]RuleView{
	"L7.PHP.SESSION_UPLOAD_PROGRESS": {
		Category: "php-upload-progress",
		Summary:  "PHP session upload-progress field detected",
		Score:    110, Confidence: 96, Enabled: true,
	},
	"L7.MALWARE.EICAR": {
		Category: "malware",
		Summary:  "Well-known antivirus test/malware marker detected in the request body",
		Score:    110, Confidence: 99, Enabled: true,
	},
	"L7.UPLOAD.SIZE_BUDGET": {
		Category: "file-upload",
		Summary:  "Uploaded file exceeds the inline inspection budget",
		Score:    95, Confidence: 99, Enabled: true,
	},
}

// l7RuntimeSnapshot is the immutable configuration view read by the
// inspection hot path. It is published with one atomic store.
type l7RuntimeSnapshot struct {
	cfg      config.L7Config
	revision uint64
	active   settings.L7FabricSettings

	sensitiveExact map[string]struct{}
	sensitiveRoots []string

	allowedHosts     map[string]struct{}
	allowedHostNames map[string]struct{}

	unknownFingerprint      string
	unknownFingerprintScore int

	ruleExact    map[string]settings.L7RuleOverride
	ruleFamilies []string
	ruleByFamily map[string]settings.L7RuleOverride

	// enforceScope is the set of rule IDs and families that may authorise a block. Both empty
	// means every block-eligible finding may block (historical behaviour).
	enforceExact    map[string]struct{}
	enforceFamilies []string
}

// l7Runtime owns the published snapshot.
type l7Runtime struct {
	ptr atomic.Pointer[l7RuntimeSnapshot]
}

func buildL7RuntimeSnapshot(cfgIn settings.L7FabricSettings, revision uint64) *l7RuntimeSnapshot {
	effective := settings.CloneL7FabricSettings(cfgIn)
	cfg := effective.ToConfig()
	snapshot := &l7RuntimeSnapshot{
		cfg: cfg, revision: revision, active: effective,
		sensitiveExact:          make(map[string]struct{}, len(effective.SensitivePaths)),
		allowedHosts:            make(map[string]struct{}, len(effective.AllowedHosts)),
		allowedHostNames:        make(map[string]struct{}, len(effective.AllowedHosts)),
		unknownFingerprint:      effective.TLSUnknownFingerprint,
		unknownFingerprintScore: effective.TLSUnknownFingerprintScore,
		ruleExact:               make(map[string]settings.L7RuleOverride, len(effective.Rules)),
		ruleByFamily:            make(map[string]settings.L7RuleOverride, len(config.L7RuleFamilyPrefixes)),
		enforceExact:            make(map[string]struct{}, len(effective.EnforceRules)),
	}
	for _, path := range effective.SensitivePaths {
		snapshot.sensitiveExact[path] = struct{}{}
	}
	for _, host := range effective.AllowedHosts {
		snapshot.allowedHosts[host] = struct{}{}
		if !l7HostHasPort(host) {
			snapshot.allowedHostNames[host] = struct{}{}
		}
	}
	for _, path := range effective.SensitivePaths {
		if path == "/" {
			continue
		}
		snapshot.sensitiveRoots = append(snapshot.sensitiveRoots, path+"/")
	}
	sort.Slice(snapshot.sensitiveRoots, func(i, j int) bool {
		return len(snapshot.sensitiveRoots[i]) > len(snapshot.sensitiveRoots[j])
	})
	for _, rule := range effective.Rules {
		if config.IsL7RuleFamily(rule.ID) {
			snapshot.ruleByFamily[rule.ID] = rule
			snapshot.ruleFamilies = append(snapshot.ruleFamilies, rule.ID)
			continue
		}
		snapshot.ruleExact[rule.ID] = rule
	}
	sort.Slice(snapshot.ruleFamilies, func(i, j int) bool {
		return len(snapshot.ruleFamilies[i]) > len(snapshot.ruleFamilies[j])
	})
	for _, id := range effective.EnforceRules {
		if config.IsL7RuleFamily(id) {
			snapshot.enforceFamilies = append(snapshot.enforceFamilies, id)
			continue
		}
		snapshot.enforceExact[id] = struct{}{}
	}
	sort.Slice(snapshot.enforceFamilies, func(i, j int) bool {
		return len(snapshot.enforceFamilies[i]) > len(snapshot.enforceFamilies[j])
	})
	return snapshot
}

func newL7Runtime(cfgIn settings.L7FabricSettings, revision uint64) *l7Runtime {
	runtime := &l7Runtime{}
	runtime.ptr.Store(buildL7RuntimeSnapshot(cfgIn, revision))
	return runtime
}

func (r *l7Runtime) current() *l7RuntimeSnapshot {
	if r == nil {
		return nil
	}
	snapshot := r.ptr.Load()
	if snapshot == nil {
		return nil
	}
	return snapshot
}

func (r *l7Runtime) publish(snapshot *l7RuntimeSnapshot) {
	if r == nil || snapshot == nil {
		return
	}
	r.ptr.Store(snapshot)
}

// config returns the effective L7 configuration of the active snapshot.
func (r *l7Runtime) config() config.L7Config {
	snapshot := r.current()
	if snapshot == nil {
		return config.L7Config{}
	}
	return snapshot.cfg
}

// activeFabric returns the fabric view that is actually live. Restart-class
// keys inside this view keep their boot value until the service restarts.
func (r *l7Runtime) activeFabric() settings.L7FabricSettings {
	snapshot := r.current()
	if snapshot == nil {
		return settings.L7FabricSettings{}
	}
	return settings.CloneL7FabricSettings(snapshot.active)
}

func (s *l7RuntimeSnapshot) sensitivePath(path string) bool {
	if s == nil || path == "" {
		return false
	}
	if _, ok := s.sensitiveExact[path]; ok {
		return true
	}
	for _, root := range s.sensitiveRoots {
		if len(path) >= len(root) && strings.HasPrefix(path, root) {
			return true
		}
	}
	return false
}

// overrideFor resolves the operator override that applies to a rule id. An
// exact override always wins over a family override.
func (s *l7RuntimeSnapshot) overrideFor(ruleID string) (settings.L7RuleOverride, bool) {
	if s == nil {
		return settings.L7RuleOverride{}, false
	}
	if override, ok := s.ruleExact[ruleID]; ok {
		return override, true
	}
	for _, family := range s.ruleFamilies {
		if strings.HasPrefix(ruleID, family+".") {
			return s.ruleByFamily[family], true
		}
	}
	return settings.L7RuleOverride{}, false
}

// applyRuleOverrides rewrites findings according to the operator registry and
// returns the findings that remain block-eligible. Disabled rules are removed
// entirely; alert-only rules still contribute to the aggregated alert score
// but can never cross the block threshold on their own.
// blockEligible reports whether a finding may contribute to a block decision. An empty scope
// keeps the historical behaviour: every finding that survived the rule overrides is eligible.
func (s *l7RuntimeSnapshot) blockEligible(ruleID string) bool {
	if s == nil || (len(s.enforceExact) == 0 && len(s.enforceFamilies) == 0) {
		return true
	}
	if _, ok := s.enforceExact[ruleID]; ok {
		return true
	}
	for _, family := range s.enforceFamilies {
		if strings.HasPrefix(ruleID, family+".") {
			return true
		}
	}
	return false
}

func (s *l7RuntimeSnapshot) applyRuleOverrides(findings []L7Finding) ([]L7Finding, []L7Finding) {
	if s == nil || len(findings) == 0 {
		return findings, findings
	}
	if len(s.ruleExact) == 0 && len(s.ruleByFamily) == 0 {
		return findings, findings
	}
	kept := make([]L7Finding, 0, len(findings))
	blockable := make([]L7Finding, 0, len(findings))
	for _, finding := range findings {
		override, ok := s.overrideFor(finding.RuleID)
		if !ok {
			kept = append(kept, finding)
			blockable = append(blockable, finding)
			continue
		}
		if !override.Enabled {
			continue
		}
		if override.Score > 0 && override.Score != finding.Score {
			finding.Score = ClampScore(override.Score)
		}
		if override.Confidence > 0 && override.Confidence != finding.Confidence {
			finding.Confidence = clampPercent(override.Confidence)
		}
		kept = append(kept, finding)
		if !override.AlertOnly {
			blockable = append(blockable, finding)
		}
	}
	return kept, blockable
}

// FabricApplyResult reports how a committed revision was projected onto the
// running process.
type FabricApplyResult struct {
	RestartRequired bool
	Ja3Reloaded     bool
}

// applyL7FabricSettings projects a committed revision onto the running L7
// components. Restart-class values never activate silently: the published
// snapshot keeps the previously active values for those keys and the module
// reports restart_required until the process is restarted.
func ApplyFabricSettings(engine *L7Engine, cfgIn settings.L7FabricSettings, revision uint64) (FabricApplyResult, error) {
	result := FabricApplyResult{}
	if engine == nil || engine.live == nil {
		return result, nil
	}
	desired := settings.CloneL7FabricSettings(cfgIn)
	active := engine.live.activeFabric()
	if settings.L7RestartClassChanged(active, desired) {
		result.RestartRequired = true
		desired.Enabled = active.Enabled
		desired.MaxConcurrent = active.MaxConcurrent
		desired.RequestTimeoutMillis = active.RequestTimeoutMillis
		desired.Socket = active.Socket
		desired.MaxTrackedClients = active.MaxTrackedClients
		desired.RequirePeerCredentials = active.RequirePeerCredentials
		desired.AllowedPeerUIDs = append([]uint32(nil), active.AllowedPeerUIDs...)
		desired.AllowedPeerGIDs = append([]uint32(nil), active.AllowedPeerGIDs...)
		desired.SocketGroup = active.SocketGroup
		desired.InlineEnabled = active.InlineEnabled
		desired.InlineSocket = active.InlineSocket
		desired.InlineUpstream = active.InlineUpstream
		desired.TLSEnabled = active.TLSEnabled
	}
	if err := validateL7EngineConfig(desired.ToConfig()); err != nil {
		return result, err
	}
	snapshot := buildL7RuntimeSnapshot(desired, revision)
	if snapshot.cfg.TLSEnabled && desired.TLSJA3Reload && snapshot.cfg.TLSJA3File != "" {
		if engine.tls == nil {
			return result, fmt.Errorf("reload l7 TLS fingerprint set: TLS sensor is not active in this process")
		}
		if err := engine.tls.LoadFingerprintFile(snapshot.cfg.TLSJA3File); err != nil {
			return result, fmt.Errorf("reload l7 TLS fingerprint set: %w", err)
		}
		result.Ja3Reloaded = true
	}
	engine.live.publish(snapshot)
	if engine.tls != nil {
		engine.tls.UpdatePolicy(snapshot.cfg.TLSAllowedDomains, snapshot.cfg.TLSFloodThreshold, snapshot.cfg.TLSSNIStrikeThreshold, snapshot.cfg.TLSAntiSpoof)
	}
	return result, nil
}

// syncL7StatusFromLive republishes the operator-visible status from the active snapshot after a
// settings revision. The inline edge refreshes counters on traffic, but a mode change is not a
// traffic event: without this call the status record keeps reporting the boot mode while the live
// engine already enforces the new one.
func SyncStatusFromLive(host StateHost, engine *L7Engine) {
	if host == nil || engine == nil {
		return
	}
	live := engine.LiveSettings()
	host.UpdateL7Status(func(status *state.L7Status) {
		status.Enabled = live.Enabled
		status.Mode = live.Mode
		status.Socket = live.Socket
	})
}

// l7FabricView is the module view returned by the Fabric Settings API.
type l7FabricView struct {
	Settings settings.L7FabricSettings `json:"settings"`
	Active   settings.L7FabricSettings `json:"active"`
	Rules    []RuleView                `json:"rule_registry"`
	Memory   MemoryBudget              `json:"memory_budget"`
}

type RuleView struct {
	ID            string `json:"id"`
	Category      string `json:"category"`
	Summary       string `json:"summary"`
	Score         int    `json:"score"`
	Confidence    int    `json:"confidence"`
	Enabled       bool   `json:"enabled"`
	AlertOnly     bool   `json:"alert_only"`
	Administrable bool   `json:"administrable"`
}

// MemoryBudget is the computed worst-case inspection memory requirement that
// the dashboard shows next to the request limits (plan section 16).
type MemoryBudget struct {
	PerInspectionBytes int64 `json:"per_inspection_bytes"`
	AggregateBytes     int64 `json:"aggregate_bytes"`
	LimitBytes         int64 `json:"limit_bytes"`
}

func ComputeMemoryBudget(cfgIn settings.L7FabricSettings) MemoryBudget {
	perInspection := int64(cfgIn.MaxEnvelopeBytes) + int64(cfgIn.MaxBodyBytes) + int64(cfgIn.MaxInspectionBytes) + int64(cfgIn.InlineMaxResponseBytes)
	return MemoryBudget{
		PerInspectionBytes: perInspection,
		AggregateBytes:     perInspection * int64(cfgIn.MaxConcurrent),
		LimitBytes:         384 << 20,
	}
}

// l7RuleCatalog describes every built-in rule the operator can administer.
func l7RuleCatalog() []RuleView {
	entries := make([]RuleView, 0, len(config.SupportedL7RuleOverrides))
	for id := range config.SupportedL7RuleOverrides {
		entries = append(entries, RuleView{ID: id, Administrable: true})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ID < entries[j].ID })
	return entries
}

// describeL7RuleCatalog enriches the administrable rule catalogue with the
// compiled built-in detection metadata, so the dashboard never has to
// hard-code rule properties. The pattern set itself is read-only.
func DescribeRuleCatalog() []RuleView {
	metadata := make(map[string]RuleView, len(l7PatternDefinitions))
	for _, definition := range l7PatternDefinitions {
		metadata[definition.id] = RuleView{
			ID: definition.id, Category: definition.category, Summary: definition.summary,
			Score: definition.score, Confidence: definition.confidence, Enabled: true, Administrable: true,
		}
	}
	catalog := l7RuleCatalog()
	out := make([]RuleView, 0, len(catalog))
	for id, detail := range l7DetectorRuleMetadata {
		detail.ID = id
		detail.Administrable = true
		metadata[id] = detail
	}
	for _, entry := range catalog {
		if detail, ok := metadata[entry.ID]; ok {
			out = append(out, detail)
			continue
		}
		out = append(out, entry)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// parseServicePortList normalizes a comma-separated service port list. It is
// shared with the settings validation contract.
func parseServicePortList(raw string) ([]uint16, error) {
	fields := strings.Split(raw, ",")
	out := make([]uint16, 0, len(fields))
	for _, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		value, err := strconv.ParseUint(field, 10, 16)
		if err != nil || value == 0 {
			return nil, fmt.Errorf("invalid service port %q", field)
		}
		out = append(out, uint16(value))
	}
	return out, nil
}
