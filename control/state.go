// STATUS: DIAMANT VGT SUPREME
package main

import (
	"errors"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/kinetic"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// BlockEntry is the historical package-main name for one block entry. Since
// Welle 2B it is an alias to the Layer-1 neutral contracts.PolicyBlock (see
// policy_compat.go), shared with the signed policy envelope.

type Snapshot struct {
	Version              string        `json:"version"`
	UIBuild              string        `json:"ui_build,omitempty"`
	NodeName             string        `json:"node_name"`
	NodeMode             string        `json:"node_mode"`
	Enforcement          string        `json:"enforcement"`
	StartedAt            time.Time     `json:"started_at"`
	UptimeSeconds        int64         `json:"uptime_seconds"`
	CoreConnected        bool          `json:"core_connected"`
	CoreMode             string        `json:"core_mode"`
	AllowlistReady       bool          `json:"allowlist_ready"`
	FeedVectors          int           `json:"feed_vectors"`
	FeedStatus           string        `json:"feed_status,omitempty"`
	LastFeedSync         *time.Time    `json:"last_feed_sync,omitempty"`
	LastFeedAttempt      *time.Time    `json:"last_feed_attempt,omitempty"`
	LastFeedFullSync     *time.Time    `json:"last_feed_full_sync,omitempty"`
	FeedGeneration       uint64        `json:"feed_generation,omitempty"`
	FeedFingerprint      string        `json:"feed_fingerprint,omitempty"`
	FeedBlockVectors     int           `json:"feed_block_vectors,omitempty"`
	FeedCorrelateVectors int           `json:"feed_correlate_vectors,omitempty"`
	FeedAnnotateVectors  int           `json:"feed_annotate_vectors,omitempty"`
	Blocks               []BlockEntry  `json:"blocks"`
	Events               []Event       `json:"events"`
	Telemetry            Telemetry     `json:"telemetry"`
	XDR                  XDRStatus     `json:"xdr"`
	L7                   L7Status      `json:"l7"`
	Incidents            []XDRIncident `json:"incidents"`
	Policy               PolicyStatus  `json:"policy"`
	Release              ReleaseStatus `json:"release"`
	// Readiness is only attached to the dashboard-facing snapshot (APIServer.clientSnapshot).
	// The release controller owns it, not the state; nil means this snapshot came straight from the
	// state and does not carry the readiness projection.
	Readiness *ReleaseReadinessSet `json:"readiness,omitempty"`
	Settings  RuntimeSettings      `json:"settings"`
	Evidence  EvidenceStatus       `json:"evidence"`
	FIM       FIMStatus            `json:"fim"`
	Titan     TitanStatus          `json:"titan"`
	// TitanExec is the bounded kernel exec-gate projection (POINT 1 / P1-T5). It
	// stays nil when the engine carries no exec-gate wiring, so the status payload
	// of an installation that never enabled the gate stays unchanged.
	TitanExec *TitanExecStatus `json:"titan_exec,omitempty"`
	// ParserCells is the bounded ephemeral parser-cell projection (POINT 2 / P2-T3).
	// It stays nil when the control plane carries no parser-cell manager, so the
	// status payload of an installation that never enabled the namespace is
	// unchanged and no helper is ever contacted for it.
	ParserCells *ParserCellsStatus `json:"parser_cells,omitempty"`
	// Lockdown is the bounded Emergency Lockdown projection (POINT 5 / P5-T3). It
	// stays nil when the control plane carries no lockdown engine, so the status
	// payload of an installation that never enabled the namespace is unchanged.
	Lockdown       *LockdownStatusView `json:"lockdown,omitempty"`
	Cases          CaseStatus          `json:"cases"`
	Cells          GaiaCellsStatus     `json:"cells"`
	Kinetic        KineticTelemetry    `json:"kinetic"`
	Coverage       SystemCoverage      `json:"coverage"`
	Stream         StreamDiagnostics   `json:"stream"`
	DetectionRules DetectionRulesCount `json:"detection_rules"`
	Protection     ProtectionStatus    `json:"protection"`
	// Witness is the bounded Out-of-Band Witness projection (POINT 4 / P4-T2). It
	// stays nil when the control plane carries no witness engine, so the status
	// payload of an installation that never enabled the namespace is unchanged.
	Witness *WitnessStatus `json:"witness,omitempty"`
	// Startup is the bounded startup self-check view published by
	// StartupSupervisor.publish via startup_supervisor.go. Nil until the
	// supervisor has produced its first report.
	Startup *StartupStatus `json:"startup,omitempty"`
}

type State struct {
	mu                                       sync.RWMutex
	version, nodeName, nodeMode, enforcement string
	// releaseXDRMode is owned by the release controller (SetModes). The XDR
	// engine publishes its own sensor status continuously; without a separate
	// release-owned field that refresh overwrote the promotion state, so an
	// enforced release silently kept reporting (and acting as) observe.
	releaseXDRMode       string
	started              time.Time
	coreConnected        bool
	coreMode             string
	allowlistReady       bool
	feedVectors          int
	feedStatus           string
	lastFeedSync         *time.Time
	lastFeedAttempt      *time.Time
	lastFeedFullSync     *time.Time
	feedGeneration       uint64
	feedFingerprint      string
	feedBlockVectors     int
	feedCorrelateVectors int
	feedAnnotateVectors  int
	telemetry            Telemetry
	blocks               map[string]BlockEntry
	// blockDeadlines keeps the monotonic TTL origin of in-memory block entries next to
	// the serializable wall-clock ExpiresAt. A forward wall-clock step must not expire a
	// security block early (F-26 / G-STATE-06); entries restored from disk fall back to
	// the wall clock because the monotonic reading is not serializable.
	blockDeadlines      map[string]time.Time
	events              []Event
	eventCap            int
	subscribers         map[chan Event]struct{}
	xdr                 XDRStatus
	xdrCauses           map[string]string
	caseHistoryFailures int
	l7                  L7Status
	incidents           []XDRIncident
	incidentDedupe      map[string]time.Time
	incidentCap         int
	policy              PolicyStatus
	release             ReleaseStatus
	settings            RuntimeSettings
	testMode            testModeRuntimeState
	evidence            *EvidenceLedger
	evidenceStatus      EvidenceStatus
	evidenceErr         error
	fim                 *FIMEngine
	titan               *TitanEngine
	transactions        *TransactionEngine
	cases               *CaseEngine
	cells               CellsSource
	parserCells         *ParserCellManager
	kinetic             KineticTelemetry
	sensors             map[string]SensorCoverage
	streamDiagnostics   StreamDiagnostics
}

func NewState(version string, cfg Config) *State {
	s := &State{version: version, nodeName: cfg.Node.Name, nodeMode: cfg.Node.Mode, enforcement: cfg.Defense.Enforcement,
		started: time.Now().UTC(), coreMode: "offline", blocks: make(map[string]BlockEntry), blockDeadlines: make(map[string]time.Time), eventCap: 250,
		subscribers: make(map[chan Event]struct{}), incidentCap: 250,
		xdr: XDRStatus{Enabled: cfg.XDR.Enabled, Mode: cfg.XDR.Mode, Sensor: "initializing", QueueCapacity: cfg.XDR.QueueCapacity},
		l7: L7Status{
			Enabled: cfg.L7.Enabled, Mode: cfg.L7.Mode, Socket: cfg.L7.Socket, Healthy: !cfg.L7.Enabled,
			InlineEnabled: cfg.L7.InlineEnabled, InlineHealthy: !cfg.L7.InlineEnabled, InlineSocket: cfg.L7.InlineSocket,
		},
		release: ReleaseStatus{Channel: cfg.Release.Channel, Phase: ReleasePhaseObserve, Since: time.Now().UTC()}}
	s.kinetic = DefaultKineticTelemetry()
	s.sensors = make(map[string]SensorCoverage)
	for k, v := range s.kinetic.Coverage.Sensors {
		s.sensors[k] = v
	}
	return s
}

func (s *State) SetModes(enforcement, xdrMode string) {
	s.mu.Lock()
	s.enforcement = enforcement
	s.releaseXDRMode = xdrMode
	s.xdr.Mode = xdrMode
	s.mu.Unlock()
}

func (s *State) Modes() (string, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mode := s.releaseXDRMode
	if mode == "" {
		mode = s.xdr.Mode
	}
	return s.enforcement, mode
}

func (s *State) SetSettings(settings RuntimeSettings) {
	s.mu.Lock()
	s.settings = cloneRuntimeSettings(settings)
	s.mu.Unlock()
}

func (s *State) SetReleaseStatus(status ReleaseStatus) {
	s.mu.Lock()
	status.Blockers = append([]string(nil), status.Blockers...)
	s.release = status
	s.mu.Unlock()
}

func (s *State) SetCore(connected bool, mode string) {
	s.mu.Lock()
	s.coreConnected = connected
	s.coreMode = mode
	s.mu.Unlock()
}

func (s *State) SetAllowlistReady(ready bool) {
	s.mu.Lock()
	s.allowlistReady = ready
	s.mu.Unlock()
}

func (s *State) SetTelemetry(t Telemetry) {
	s.mu.Lock()
	s.telemetry = t
	s.mu.Unlock()
}

func (s *State) SetFeedVectors(n int, at time.Time) {
	s.mu.Lock()
	s.feedVectors = n
	u := at.UTC()
	s.lastFeedSync = &u
	s.mu.Unlock()
}

func (s *State) SetFeedState(blockCount, correlateCount, annotateCount int, gen uint64, fingerprint, status string, lastAttempt, lastSuccess, lastFullSuccess time.Time) {
	s.mu.Lock()
	s.feedVectors = blockCount + correlateCount + annotateCount
	s.feedBlockVectors = blockCount
	s.feedCorrelateVectors = correlateCount
	s.feedAnnotateVectors = annotateCount
	s.feedGeneration = gen
	s.feedFingerprint = fingerprint
	s.feedStatus = status
	if !lastAttempt.IsZero() {
		u := lastAttempt.UTC()
		s.lastFeedAttempt = &u
	}
	if !lastSuccess.IsZero() {
		u := lastSuccess.UTC()
		s.lastFeedSync = &u
	}
	if !lastFullSuccess.IsZero() {
		u := lastFullSuccess.UTC()
		s.lastFeedFullSync = &u
	}
	s.mu.Unlock()
}

func (s *State) SetPolicyStatus(p PolicyStatus) {
	s.mu.Lock()
	s.policy = p
	s.mu.Unlock()
}

func (s *State) AttachFIM(engine *FIMEngine) error {
	if engine == nil {
		return errors.New("FIM engine is required")
	}
	s.mu.Lock()
	s.fim = engine
	s.mu.Unlock()
	return nil
}

func (s *State) AttachTitan(engine *TitanEngine) error {
	if engine == nil {
		return errors.New("Titan engine is required")
	}
	s.mu.Lock()
	s.titan = engine
	s.mu.Unlock()
	return nil
}

// Titan returns the attached Titan engine, or nil when the module is not part of
// this composition. Callers must render the explicit unavailable state.
func (s *State) Titan() *TitanEngine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.titan
}

func (s *State) FIM() *FIMEngine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.fim
}

func (s *State) AttachTransactions(engine *TransactionEngine) error {
	if engine == nil {
		return errors.New("transaction engine is required")
	}
	s.mu.Lock()
	s.transactions = engine
	s.mu.Unlock()
	return nil
}

func (s *State) Transactions() *TransactionEngine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.transactions
}

func (s *State) AttachCases(engine *CaseEngine) error {
	if engine == nil {
		return errors.New("case engine is required")
	}
	s.mu.Lock()
	s.cases = engine
	s.mu.Unlock()
	return nil
}

func (s *State) Cases() *CaseEngine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cases
}

// AttachCells binds the read port of the Gaia Cells engine. The State only
// needs Status/List (CellsSource); the concrete *gaiacells.Adapter stays in
// Layer 3 and is never imported by this Layer-2c file.
func (s *State) AttachCells(source CellsSource) error {
	if source == nil {
		return errors.New("Gaia Cells adapter is required")
	}
	s.mu.Lock()
	s.cells = source
	s.mu.Unlock()
	return nil
}

// Cells returns the attached Gaia Cells read port, or nil when no adapter is
// part of this composition. Callers keep their explicit unavailable branch.
func (s *State) Cells() CellsSource {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cells
}

// AttachParserCells binds the ephemeral parser-cell manager. It is additive next
// to the legacy Gaia Cells adapter: both report separately, neither can claim the
// other's cells.
func (s *State) AttachParserCells(manager *ParserCellManager) error {
	if manager == nil {
		return errors.New("parser cell manager is required")
	}
	s.mu.Lock()
	s.parserCells = manager
	s.mu.Unlock()
	return nil
}

func (s *State) ParserCells() *ParserCellManager {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.parserCells
}

func (s *State) Subscribe() (<-chan Event, func()) {
	ch := make(chan Event, 32)
	s.mu.Lock()
	s.subscribers[ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		if _, ok := s.subscribers[ch]; ok {
			delete(s.subscribers, ch)
			close(ch)
		}
		s.mu.Unlock()
	}
}

func (s *State) SetL7Status(status L7Status) {
	s.mu.Lock()
	s.l7 = status
	s.mu.Unlock()
}

func (s *State) UpdateL7Status(update func(*L7Status)) {
	if update == nil {
		return
	}
	s.mu.Lock()
	update(&s.l7)
	s.mu.Unlock()
}

func (s *State) L7Status() L7Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.l7
}

// ---- Kinetic response host adapters (Welle 4 / K2) -------------------------
//
// StatePort (the four-method detection port in internal/kinetic) stays
// unchanged. These seven thin adapters complete the wider ResponseHost:
// existing *State methods already satisfy the other ResponseStatePort methods
// through alias-identical signatures (BlockEntry=contracts.PolicyBlock,
// EvidenceRecord=evidence.Record, KineticTelemetry=state.KineticTelemetry).

// KineticResponseReadiness projects State.Modes() and State.Snapshot() for the
// internal response readiness gate. ReleaseEnforcing is the exact former
// Phase==enforce && Ready && !EmergencyStop comparison; the portable root
// ReleasePhaseEnforce value is applied here, not in the Layer-3 engine.
func (s *State) KineticResponseReadiness() kinetic.ResponseReadiness {
	var readiness kinetic.ResponseReadiness
	if s == nil {
		return readiness
	}
	networkMode, _ := s.Modes()
	readiness.NetworkMode = networkMode
	snap := s.Snapshot()
	readiness.ReleasePhase = snap.Release.Phase
	readiness.ReleaseReady = snap.Release.Ready
	readiness.ReleaseEmergencyStop = snap.Release.EmergencyStop
	readiness.ReleaseEnforcing = snap.Release.Phase == ReleasePhaseEnforce && snap.Release.Ready && !snap.Release.EmergencyStop
	if cov, ok := snap.Coverage.Sensors["xdp_ingress"]; ok {
		readiness.IngressSensorPresent = true
		readiness.IngressSensorStatus = cov.Status
		readiness.IngressSensorRequired = cov.Required
	}
	readiness.AllowlistReady = snap.AllowlistReady
	readiness.PolicyVerified = snap.Policy.Verified
	readiness.CoreConnected = snap.CoreConnected
	return readiness
}

// KineticResponseTestMode returns the already-cloned test-mode settings block
// from the runtime settings snapshot; nil stays nil.
func (s *State) KineticResponseTestMode() *testmode.Settings {
	if s == nil {
		return nil
	}
	rt := s.runtimeSettingsSnapshot()
	return rt.TestMode
}

// ReconcileKineticTestModeExpiry emits MODE.TEST_MODE_EXPIRED at most once per
// expires_at value (existing State adapter).
func (s *State) ReconcileKineticTestModeExpiry(now time.Time) {
	s.reconcileTestModeExpiry(now)
}

// NoteKineticTestModeSuppression bumps the test-mode suppression counter.
func (s *State) NoteKineticTestModeSuppression(target, source, ruleID string, now time.Time) uint64 {
	return s.noteTestModeSuppression(target, source, ruleID, now)
}

// RecordKineticTestModeAudit appends the evidence record and matching event
// for a test-mode suppression (existing State adapter).
func (s *State) RecordKineticTestModeAudit(kind, severity, message, target, ruleID, action string, wouldTTL int64, now time.Time) {
	s.recordTestModeAudit(kind, severity, message, target, ruleID, action, wouldTTL, now)
}

// KineticHostSelfIPMatch projects the root GF-004 self-IP guard. The guard
// implementation stays in self_ip_guard.go; the response engine never owns or
// duplicates it. This is the single new root-file edge state.go -> self_ip_guard.go.
func (s *State) KineticHostSelfIPMatch(target string) (bool, string, error) {
	return selfIPGuardMatch(target)
}

// RecordKineticSelfBanPrevented writes the dedicated KINETIC.SELF_BAN_PREVENTED
// evidence/event through the existing State audit method.
func (s *State) RecordKineticSelfBanPrevented(target, ruleID, source, detail string, now time.Time) {
	s.recordSelfBanPrevented(target, ruleID, source, detail, now)
}
