// STATUS: DIAMANT VGT SUPREME
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/deception"
)

// parserCellsRuntime is the narrow engine-local view of the parser-cell manager
// (Welle 3D-4 / S4e): the correlator projects the settings revision, the lineage
// starts the supervisor loop and the security-critical report reads the local
// status snapshot. The concrete *ParserCellManager (root alias) implements it;
// root tests may inject a three-method fake instead of reaching into the
// manager's unexported state.
type parserCellsRuntime interface {
	Configure(settings RuntimeSettings)
	Run(ctx context.Context)
	Status() ParserCellsStatus
}

type protectedObject struct {
	path   string
	digest string
	mode   os.FileMode
	size   int64
}

type evaluationJob struct {
	process ProcessSample
	conns   []NetConnection
	source  string
}

type XDREngine struct {
	cfg              Config
	state            *State
	core             *CoreClient
	feeds            *FeedManager
	policy           *PolicyStore
	settings         *SettingsStore
	release          *ReleaseController
	rules            *XDRRuleEngine
	baseline         *XDRBaseline
	behavior         *BehaviorModel
	logger           *IncidentLogger
	selfPID          int
	execPathOverride func(int) string
	seeded           bool
	seen             map[string]struct{}
	dedupe           map[string]time.Time
	tamperSeen       map[string]string
	forensicFailures map[string]int
	protected        map[string]protectedObject
	cellPolicyEpoch  string
	cellPolicies     map[uint64]uint8
	platformCaps     PlatformCapabilities
	correlator       *IncidentCorrelator
	responses        *ResponseEngine
	deception        *DeceptionEngine
	styx             *StyxEngine
	// POINT 3 / P3-T5: the kernel-side StyX detector and the policy syncer are
	// separate from the Go-side StyxEngine above (which remains a MONITORED
	// userspace evaluator). Their state is reported separately and never folded
	// into the XDR sensor string.
	styxBeacon *StyxBeaconEngine
	styxPolicy *styxPolicySyncer
	// styxFlowMu guards the kernel flow-health sample; the detector keeps its own
	// mutexes and is never accessed through this one. The previous sample, the last
	// successful drain timestamp and the last reported telemetry state are kept
	// here (M2) so drop ratio, drain lag and a "telemetry degraded" transition can
	// be derived from real samples without blocking the core.
	styxFlowMu             sync.Mutex
	styxFlowHealth         CoreStyxFlowHealth
	styxFlowHealthAt       time.Time
	styxFlowHealthErr      string
	styxFlowHealthPrev     CoreStyxFlowHealth
	styxFlowHealthPrevAt   time.Time
	styxFlowLastDrainAt    time.Time
	styxFlowTelemetryState string
	// M2.2: kernel ransomware sensor integration. ransomCore is the subset of the
	// privileged client the freeze/escalation contract needs (interface so the
	// synthetic-answer tests need no socket).
	ransomCore            ransomCore
	ransomMu              sync.Mutex
	ransomStatus          CoreRansomStatus
	ransomStatusAt        time.Time
	ransomStatusErr       string
	ransomCapabilityKnown bool
	ransomSeen            map[string]time.Time
	ransomArmedRequested  bool
	ransomLastOverflow    time.Time
	// M2.4: kernel credential guard integration (same interface pattern as the
	// ransomware sensor, so the synthetic-answer tests need no socket).
	credCore            credGuardCore
	credMu              sync.Mutex
	credStatus          CoreCredGuardStatus
	credStatusAt        time.Time
	credStatusErr       string
	credCapabilityKnown bool
	credSeen            map[string]time.Time
	credArmedRequested  bool
	credLastOverflow    time.Time
	// V6.3.0 AP-0: kernel sensor self-protection (eBPF pin manifest, synthetic
	// canary self-test, bounded self-tamper queue) plus the ring-drop watchdog
	// that turns silent high-priority ring drops into SBC-EVID-08 evidence.
	selfGuardCore            selfGuardCore
	selfGuardMu              sync.Mutex
	selfGuardStatus          CoreSelfGuardStatus
	selfGuardStatusAt        time.Time
	selfGuardStatusErr       string
	selfGuardCapabilityKnown bool
	selfGuardSeen            map[string]time.Time
	selfGuardArmedRequested  bool
	selfGuardObservedArmed   bool
	selfGuardLastOverflow    time.Time
	selfGuardDropBaselines   map[string]uint64
	// V6.3.0 AP-1: executable-inode trust gate. The kernel keys on the real exe
	// inode; this projection only correlates name/path mismatch evidence.
	execInodeCore            execInodeCore
	execInodeMu              sync.Mutex
	execInodeStatus          CoreExecInodeStatus
	execInodeStatusAt        time.Time
	execInodeStatusErr       string
	execInodeCapabilityKnown bool
	execInodeSeen            map[string]time.Time
	execInodeLastOverflow    time.Time
	// V6.3.0 AP-2: attach-time eBPF guard (helper-risk bitmap, observe-only).
	bpfGuardCore            bpfGuardCore
	bpfGuardMu              sync.Mutex
	bpfGuardStatus          CoreBpfGuardStatus
	bpfGuardStatusAt        time.Time
	bpfGuardStatusErr       string
	bpfGuardCapabilityKnown bool
	bpfGuardSeen            map[string]time.Time
	bpfGuardArmedRequested  bool
	bpfGuardLastOverflow    time.Time
	bpfGuardEpoch           string
	// V6.3.0 AP-3: cross-view verifier (independent kernel/userland views).
	crossViewCore            crossViewCore
	crossViewMu              sync.Mutex
	crossViewStatus          CoreCrossViewStatus
	crossViewStatusAt        time.Time
	crossViewStatusErr       string
	crossViewCapabilityKnown bool
	crossViewSeen            map[string]time.Time
	crossViewLastOverflow    time.Time
	// V6.3.0 AP-4: io_uring/LKM hook observations.
	kernelHooksCore            kernelHooksCore
	kernelHooksMu              sync.Mutex
	kernelHooksStatus          CoreKernelHookStatus
	kernelHooksStatusAt        time.Time
	kernelHooksStatusErr       string
	kernelHooksCapabilityKnown bool
	kernelHooksSeen            map[string]time.Time
	kernelHooksArmedRequested  bool
	kernelHooksEpoch           string
	kernelHooksLastOverflow    time.Time
	// V6.3.0 AP-5: persistence/peripheral integrity guard.
	persistenceCore            persistenceCore
	persistenceMu              sync.Mutex
	persistenceStatus          CorePersistenceStatus
	persistenceStatusAt        time.Time
	persistenceStatusErr       string
	persistenceCapabilityKnown bool
	persistenceSeen            map[string]time.Time
	persistenceArmedRequested  bool
	persistenceLastOverflow    time.Time
	// V6.3.0 AP-6: StyX phase-2 (bidirectional PCR, IdleHint coupling), bounded
	// DNS tunnelling capture and the GIEF v1.0 / SBC finding envelopes.
	styxPhase2 *StyxPhase2Engine
	dnsTunnel  *DNSTunnelEngine
	gief       *GIEFEngine
	sbc        *SBCFusionEngine
	// V6.3.0 AP-7: unified PermitV1 broker and the persistent review queue.
	permits     *PermitBroker
	reviewQueue *ReviewQueue
	// V6.3.0 AP-9 (S12): independent high-priority security evidence ring and
	// the aggregated telemetry flood-suppression facts.
	secCrit                *SecCritEngine
	secCritCore            secCritCore
	secCritMu              sync.Mutex
	secCritStatus          CoreSecCritStatus
	secCritStatusAt        time.Time
	secCritStatusErr       string
	secCritCapabilityKnown bool
	secCritSeen            map[string]time.Time
	secCritLastOverflow    time.Time
	probeCore              xdrKernelCore
	probeMu                sync.Mutex
	probeSeen              map[string]time.Time
	// S21: bounded low-and-slow credential/honey read detector. It consumes
	// kernel-probe kind 5 events and small loopback beacon flow events; the
	// egress taint itself is armed in the kernel after repeated opens.
	lowSlow               lowSlowDetector
	styxLastPrune         time.Time
	styxLastOverflowEvent time.Time
	// POINT 1 / P1-T5: the Titan exec-gate policy syncer and the bounded kernel
	// decision drain. The syncer owns its own retry/epoch loop like the StyX one;
	// everything below is the read-only projection behind the API, guarded by
	// titanExecMu so a drain can never hold up a status render.
	titanExec                  *titanExecPolicySyncer
	titanExecMu                sync.Mutex
	titanExecCapability        string
	titanExecDrainErr          string
	titanExecHealth            CoreTitanExecHealth
	titanExecHealthAt          time.Time
	titanExecHealthErr         string
	titanExecHistory           []CoreTitanExecEvent
	titanExecStats             titanExecEventCounters
	titanExecLastOverflowEvent time.Time
	// POINT 2 / P2-T3: the ephemeral parser-cell manager. It owns its own helper
	// client and supervisor loop; the XDR engine only attaches it, starts it with the
	// engine context and projects the settings revision onto it.
	parserCells parserCellsRuntime
	// POINT 5 / P5-T3: the Emergency Lockdown engine observes the incident stream
	// through appendIncident. It is optional: without it the XDR path is unchanged
	// and no lockdown event is ever created.
	lockdown       *LockdownEngine
	morpheus       *MorpheusRASP
	airlock        *AirlockInspector
	l7Recent       *L7CorrelationStore
	chronos        *ChronosScanner
	chronosRunning atomic.Bool
	degraded       bool
	degradeWhy     string
	degradeCauses  map[string]string
	recoveryGate   chan struct{}
	// AP 1.2 (FIND-NEW-02): live synchronization of advanced.allow_processes
	// into the privileged core exec-inode trust map (validated paths only).
	allowSyncMu      sync.Mutex
	allowSyncEntries map[string]allowSyncEntry
	allowSyncStatus  AllowSyncStatus
	// updateWindow is the only sanctioned way to replace this installation's own binaries
	// while XDR runs. It is opened exclusively by BeginSignedUpdateWindow after a signed
	// release manifest verified; see selfTamper/checkProtected.
	updateWindow     *xdrUpdateWindow
	pinnedReleaseKey ed25519.PublicKey
	mu               sync.RWMutex
	highJobs         chan evaluationJob
	normalJobs       chan evaluationJob
	workers          sync.WaitGroup
	drops            atomic.Uint64
	evaluated        atomic.Uint64
	anomalies        atomic.Uint64
}

func (e *XDREngine) SetReleaseController(release *ReleaseController) {
	e.release = release
}

// xdrUpdateWindow is an explicitly authorized, signed window in which this installation's
// own binaries may be replaced.
//
// The baseline comparison cannot tell an approved update from an attacker's replacement:
// both change the bytes. The sanctioned way to replace an own component is therefore an
// operator action that verifies the signed release manifest first and opens this bounded
// window. Outside it, every change to an own component is XDR.SELF_TAMPER plus a
// release-blocking degradation.
type xdrUpdateWindow struct {
	// ManifestSHA256 identifies the signed release manifest that opened the window.
	ManifestSHA256 string
	// ManifestVersion is the release version the verified manifest names. It is
	// annotated by the A/B updater window coordination endpoint after the
	// verification, so finalize can bind the window to the active release slot.
	ManifestVersion string
	// OpenedBy names the coordination caller (bounded, never a credential).
	OpenedBy string
	// CommitToken is a one-time proof issued to the updater worker at open time;
	// finalize must present it, which binds the close/rebaseline to the worker
	// that opened the window instead of any other holder of the operator token.
	CommitToken string
	Reason      string
	GrantedAt   time.Time
	ExpiresAt   time.Time
	// Expected maps the installed artifact path to the SHA-256 the signed manifest requires
	// for it. An observation matching that digest is attributable to the release and is the
	// only change the window permits.
	Expected map[string]string
}

const (
	xdrUpdateWindowDefaultTTL = 15 * time.Minute
	xdrUpdateWindowMaxTTL     = time.Hour
)

// verifySignedReleaseManifest verifies the signed release manifest with the
// engine's pinned release key (or the compile-time pinned registry) and returns
// the authenticated document. Callers use document.Envelope.Version as the
// authoritative release identity instead of trusting a separate VERSION file.
func (e *XDREngine) verifySignedReleaseManifest(manifestPath, publicKeyPath, artifactDir string) (SignedReleaseManifest, error) {
	if e == nil {
		return SignedReleaseManifest{}, errors.New("XDR engine unavailable")
	}
	var pinnedKeys []ed25519.PublicKey
	if len(e.pinnedReleaseKey) > 0 {
		pinnedKeys = []ed25519.PublicKey{e.pinnedReleaseKey}
	} else {
		var keyErr error
		pinnedKeys, keyErr = pinnedReleasePublicKeys()
		if keyErr != nil {
			return SignedReleaseManifest{}, keyErr
		}
	}
	return VerifyPinnedReleaseManifestKeys(manifestPath, publicKeyPath, artifactDir, pinnedKeys)
}

// BeginSignedUpdateWindow verifies a signed release manifest and opens a bounded, attributable
// update window for this installation's own binaries.
//
// The manifest is checked with the same verifier the release pipeline uses: Ed25519 signature
// over the canonical envelope against the pinned release key, and every artifact digest below
// artifactDir. Only a manifest that verifies can open the window, and only the exact bytes it
// names may replace an own component while the window is open. Everything else remains
// tampering.
func (e *XDREngine) BeginSignedUpdateWindow(manifestPath, publicKeyPath, artifactDir, reason string, ttl time.Duration) error {
	if e == nil {
		return errors.New("XDR engine unavailable")
	}
	document, err := e.verifySignedReleaseManifest(manifestPath, publicKeyPath, artifactDir)
	if err != nil {
		return fmt.Errorf("signed update window refused: %w", err)
	}
	manifestDigest, _, err := fileSHA256(manifestPath)
	if err != nil {
		return fmt.Errorf("signed update window refused: manifest digest: %w", err)
	}
	root := productArtifactRoot()
	resolvedCurrentRoot := resolveBaselinePath(root)
	var targetSlotRoot string
	if isABBundleArtifactSet(document.Envelope.Artifacts) {
		releasesDir := ""
		if resolvedReleases, evalErr := filepath.EvalSymlinks(filepath.Dir(artifactDir)); evalErr == nil && filepath.IsAbs(resolvedReleases) {
			releasesDir = filepath.Clean(resolvedReleases)
		}
		if filepath.Base(filepath.Dir(resolvedCurrentRoot)) == "releases" {
			targetSlotRoot = filepath.Join(filepath.Dir(resolvedCurrentRoot), document.Envelope.Version)
		} else if releasesDir != "" && filepath.Base(releasesDir) == "releases" {
			targetSlotRoot = filepath.Join(releasesDir, document.Envelope.Version)
		}
	}
	expected := make(map[string]string)
	for _, path := range productArtifactPaths() {
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		artifact, ok := document.Envelope.Artifacts[relSlash]
		if !ok {
			artifact, ok = document.Envelope.Artifacts[filepath.Base(path)]
		}
		if !ok {
			continue
		}
		targetPath := resolveBaselinePath(path)
		if targetSlotRoot != "" {
			targetPath = filepath.Join(targetSlotRoot, rel)
		}
		expected[targetPath] = strings.ToLower(artifact.SHA256)
	}
	if len(expected) == 0 {
		return errors.New("signed update window refused: the release manifest names none of this installation's executables")
	}
	if ttl <= 0 {
		ttl = xdrUpdateWindowDefaultTTL
	}
	if ttl > xdrUpdateWindowMaxTTL {
		ttl = xdrUpdateWindowMaxTTL
	}
	now := time.Now().UTC()
	window := &xdrUpdateWindow{
		ManifestSHA256: manifestDigest,
		Reason:         strings.TrimSpace(reason),
		GrantedAt:      now,
		ExpiresAt:      now.Add(ttl),
		Expected:       expected,
	}
	openMessage := fmt.Sprintf("Signed package-update window opened for %d own executable(s); manifest=%s reason=%s expires=%s",
		len(expected), manifestDigest, window.Reason, window.ExpiresAt.Format(time.RFC3339))
	if e.state != nil {
		if err := e.state.RecordEvidence(EvidenceRecord{
			Severity: "high", Kind: "xdr.update_window_opened", Source: "integrity",
			Message: openMessage, Target: productArtifactRoot(),
		}); err != nil && !errors.Is(err, errEvidenceBudgetExhausted) {
			return fmt.Errorf("signed update window refused: evidence commit: %w", err)
		}
	}
	e.mu.Lock()
	e.updateWindow = window
	e.mu.Unlock()
	if e.state != nil {
		e.state.AddEvent(Event{
			Severity: "high", Kind: "xdr.update_window_opened", Source: "integrity",
			Message: openMessage,
			Target:  productArtifactRoot(),
		})
	}
	return nil
}

// EndSignedUpdateWindow closes an open window. An operator uses it when an update completed;
// the window also expires by itself.
func (e *XDREngine) EndSignedUpdateWindow(reason string) {
	if e == nil {
		return
	}
	e.mu.Lock()
	open := e.updateWindow != nil
	e.updateWindow = nil
	e.mu.Unlock()
	if open && e.state != nil {
		msg := "Signed package-update window closed: " + strings.TrimSpace(reason)
		_ = e.state.RecordEvidence(EvidenceRecord{
			Severity: "high", Kind: "xdr.update_window_closed", Source: "integrity",
			Message: msg, Target: productArtifactRoot(),
		})
		e.state.AddEvent(Event{Severity: "high", Kind: "xdr.update_window_closed", Source: "integrity", Message: msg})
	}
}

// SignedUpdateWindowActive reports whether a verified update window is currently open.
func (e *XDREngine) SignedUpdateWindowActive() bool {
	if e == nil {
		return false
	}
	e.mu.RLock()
	window := e.updateWindow
	e.mu.RUnlock()
	return window != nil && time.Now().UTC().Before(window.ExpiresAt)
}

// XDRUpdateWindowInfo is the bounded, secret-free projection of the signed
// update window used by the A/B updater coordination endpoints and status API.
type XDRUpdateWindowInfo struct {
	Active         bool      `json:"active"`
	ExpiresAt      time.Time `json:"expires_at,omitempty"`
	GrantedAt      time.Time `json:"granted_at,omitempty"`
	Version        string    `json:"version,omitempty"`
	ManifestSHA256 string    `json:"manifest_sha256,omitempty"`
	OpenedBy       string    `json:"opened_by,omitempty"`
	Reason         string    `json:"reason,omitempty"`
}

// UpdateWindowInfo projects the current window without exposing the expected
// artifact digests or the one-time commit token. An expired window is treated as
// closed and is not mutated by this read-only view.
func (e *XDREngine) UpdateWindowInfo() XDRUpdateWindowInfo {
	if e == nil {
		return XDRUpdateWindowInfo{}
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.updateWindow == nil {
		return XDRUpdateWindowInfo{}
	}
	window := *e.updateWindow
	now := time.Now().UTC()
	if !now.Before(window.ExpiresAt) {
		return XDRUpdateWindowInfo{}
	}
	return XDRUpdateWindowInfo{
		Active:         true,
		ExpiresAt:      window.ExpiresAt,
		GrantedAt:      window.GrantedAt,
		Version:        window.ManifestVersion,
		ManifestSHA256: window.ManifestSHA256,
		OpenedBy:       window.OpenedBy,
		Reason:         window.Reason,
	}
}

// AnnotateUpdateWindow attaches the verified release version, the bounded caller
// name and the one-time commit token to the currently open window. It refuses
// (false) when no unexpired window is open, so metadata can never appear on a
// window that the verification did not open.
func (e *XDREngine) AnnotateUpdateWindow(version, openedBy, commitToken string) bool {
	if e == nil {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.updateWindow == nil || !time.Now().UTC().Before(e.updateWindow.ExpiresAt) {
		return false
	}
	e.updateWindow.ManifestVersion = version
	e.updateWindow.OpenedBy = openedBy
	e.updateWindow.CommitToken = commitToken
	return true
}

// UpdateWindowCommitProof returns the one-time commit token of the open window.
// It is only used server-side during finalize verification and is never
// serialized into an API response other than the open response that issues it.
func (e *XDREngine) updateWindowCommitProof() string {
	if e == nil {
		return ""
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if e.updateWindow == nil || !time.Now().UTC().Before(e.updateWindow.ExpiresAt) {
		return ""
	}
	return e.updateWindow.CommitToken
}

// updateWindowCovers reports whether a change to identity is attributable to the currently
// open, signed update window.
//
// A missing object is covered only while the window expects that exact artifact: an atomic
// package update replaces files by rename and can expose a short gap. A present object is
// covered only when its digest equals the digest the signed manifest requires. An expired
// window permits nothing.
func (e *XDREngine) updateWindowCovers(identity, digest string, missing bool) bool {
	e.mu.Lock()
	window := e.updateWindow
	if window == nil {
		e.mu.Unlock()
		return false
	}
	if !time.Now().UTC().Before(window.ExpiresAt) {
		e.updateWindow = nil
		e.mu.Unlock()
		e.state.AddEvent(Event{Severity: "high", Kind: "xdr.update_window_expired", Source: "integrity",
			Message: "Signed package-update window expired without completing; own-component changes are tampering again"})
		return false
	}
	want, ok := window.Expected[identity]
	if !ok {
		// A file being replaced atomically can be momentarily absent, which makes
		// EvalSymlinks(file) fail and leaves identity as the stable route (for example
		// .../current/bin/gedefense-control) instead of the release path the window recorded.
		// Resolving the parent keeps the transient gap attributable to the same artifact.
		if parent, err := filepath.EvalSymlinks(filepath.Dir(identity)); err == nil {
			want, ok = window.Expected[filepath.Join(parent, filepath.Base(identity))]
		}
	}
	e.mu.Unlock()
	if !ok {
		return false
	}
	if missing {
		return true
	}
	return digest != "" && strings.EqualFold(digest, want)
}

// applyAuthorizedUpdate records a change that the signed update window permitted and moves the
// in-memory baseline to the new bytes, so a completed update does not look like tampering on the
// next check. The window consumes the artifact it expected; when the last expected artifact has
// been observed the window closes on its own.
func (e *XDREngine) applyAuthorizedUpdate(path, identity, digest, observed string, missing bool, updated protectedObject) {
	if !e.claimTamper(identity, observed) {
		return
	}
	e.mu.Lock()
	window := e.updateWindow
	closed := false
	if window != nil {
		if !missing {
			delete(window.Expected, identity)
			if len(window.Expected) == 0 && window.CommitToken == "" {
				e.updateWindow = nil
				closed = true
			}
		}
	}
	if !missing {
		for key, object := range e.protected {
			if resolvedIdentity(key) != identity {
				continue
			}
			// Keep the path the object was enrolled under; only its observed state changes.
			e.protected[key] = protectedObject{path: object.path, digest: updated.digest, mode: updated.mode, size: updated.size}
		}
	}
	e.mu.Unlock()
	if e.state != nil {
		_ = e.state.RecordEvidence(EvidenceRecord{
			Severity: "high", Kind: "xdr.update_window_artifact_applied", Source: "integrity",
			Message: fmt.Sprintf("GeDefense component replaced inside verified update window (sha256=%s)", updated.digest), Target: path,
		})
		e.state.AddEvent(Event{Severity: "high", Kind: "xdr.update_window_artifact_applied", Source: "integrity",
			Message: "GeDefense component replaced inside a verified signed update window", Target: path})
		if closed {
			const closedMsg = "Signed package-update window closed: every artifact named by the manifest was observed"
			_ = e.state.RecordEvidence(EvidenceRecord{
				Severity: "high", Kind: "xdr.update_window_closed", Source: "integrity",
				Message: closedMsg, Target: productArtifactRoot(),
			})
			e.state.AddEvent(Event{Severity: "high", Kind: "xdr.update_window_closed", Source: "integrity", Message: closedMsg})
		}
	}
}

// newProtectedObject re-reads the observed state of path so an authorized update can move the
// in-memory baseline to it.
func newProtectedObject(path, digest string) (protectedObject, bool) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return protectedObject{}, false
	}
	return protectedObject{path: path, digest: digest, mode: st.Mode().Perm(), size: st.Size()}, true
}

// styxStoryIngestor adapts the root *IncidentCorrelator to the Layer-3
// styx.StoryIngestor port. The correlator, the attack-story graph and the
// incident log stay in the composition root; the engines only receive the
// committed nodes and the evidence root. A nil correlator is an honest "no
// story" (ok=false), never a typed-nil interface call. The type lives here in
// xdr.go (an existing SCC member) on purpose: a new root adapter file would
// join the largest SCC.
type styxStoryIngestor struct{ correlator *IncidentCorrelator }

func (s styxStoryIngestor) IngestStory(now time.Time, actor, entityFamily, category string, node AttackStoryNode) ([]AttackStoryNode, string, bool) {
	if s.correlator == nil {
		return nil, "", false
	}
	graph, _, err := s.correlator.IngestEvent(now, actor, entityFamily, category, node)
	if err != nil || graph == nil {
		return nil, "", false
	}
	return graph.CloneNodes(), graph.EvidenceRoot(), true
}

func NewXDREngine(cfg Config, state *State, core *CoreClient, feeds *FeedManager, policy *PolicyStore, settings *SettingsStore, configPath string) (*XDREngine, error) {
	runtime := defaultRuntimeSettings(cfg)
	if settings != nil {
		runtime = settings.Get()
	}
	// Restart-class Fabric settings become the active boot configuration here.
	// They are deliberately not hot-swapped later because worker channels and
	// integrity watch roots are constructed once at engine startup.
	cfg.XDR.WorkerCount = runtime.XDRFabric.WorkerCount
	cfg.XDR.QueueCapacity = runtime.XDRFabric.QueueCapacity
	cfg.XDR.ProtectedPaths = append([]string(nil), runtime.XDRFabric.ProtectedPaths...)
	baseline, err := LoadXDRBaseline(cfg.XDR.BaselineFile)
	if err != nil {
		return nil, fmt.Errorf("xdr baseline: %w", err)
	}
	logger, err := NewIncidentLoggerWithStorage(cfg.XDR.IncidentLog, cfg.XDR.LogKeyFile, cfg.XDR.StorageKeyFile, cfg.Node.Name, cfg.XDR.MaxIncidentLogBytes)
	if err != nil {
		return nil, fmt.Errorf("xdr incident log: %w", err)
	}
	behavior, err := NewBehaviorModel(cfg.XDR, cfg.Node.Name)
	if err != nil {
		return nil, fmt.Errorf("xdr behavior model: %w", err)
	}
	behavior.Configure(runtime.XDRFabric)
	highCap := cfg.XDR.QueueCapacity / 4
	if highCap < 16 {
		highCap = 16
	}
	normalCap := cfg.XDR.QueueCapacity - highCap
	if normalCap < 16 {
		normalCap = 16
	}
	e := &XDREngine{
		cfg: cfg, state: state, core: core, feeds: feeds, policy: policy, settings: settings, rules: NewXDRRuleEngine(), baseline: baseline,
		behavior: behavior, logger: logger, selfPID: os.Getpid(), seen: map[string]struct{}{}, dedupe: map[string]time.Time{},
		tamperSeen: map[string]string{},
		protected:  map[string]protectedObject{}, cellPolicies: map[uint64]uint8{},
		degradeCauses: map[string]string{}, recoveryGate: make(chan struct{}, 1),
		highJobs: make(chan evaluationJob, highCap), normalJobs: make(chan evaluationJob, normalCap),
		titanExecCapability: titanExecCapabilityUnknown,
	}
	e.recoveryGate <- struct{}{}
	// V6.3.0 AP-6/AP-7: the phase-2 analytics, GIEF/SBC envelopes, PermitV1
	// broker and review queue are constructed inert. They enrich evidence and
	// can only suppress/downgrade - never create or escalate - a response.
	e.styxPhase2 = NewStyxPhase2Engine()
	e.dnsTunnel = NewDNSTunnelEngine()
	e.gief = NewGIEFEngine()
	e.sbc = NewSBCFusionEngine()
	e.permits = NewPermitBroker()
	e.reviewQueue = NewReviewQueue()
	// V6.3.0 AP-9 (S12): the high-priority ring engine is inert until the core
	// advertises the family; it can never create or escalate a response.
	e.secCrit = NewSecCritEngine()
	if core != nil {
		// M2.2: the same privileged client implements the RANSOM_* family; the
		// interface keeps the freeze/escalation contract testable without a socket.
		e.ransomCore = core
		// M2.4: the credential guard lives on the same authenticated channel.
		e.credCore = core
		e.probeCore = core
		// V6.3.0: sensor self-protection (AP-0), executable-inode trust (AP-1)
		// and the attach-time eBPF guard (AP-2) ride the same authenticated
		// VGT3 channel; each family keeps its own cadence and retry state.
		e.selfGuardCore = core
		e.execInodeCore = core
		e.bpfGuardCore = core
		// V6.3.0 AP-9 (S12): the high-priority security ring rides the same
		// authenticated channel.
		e.secCritCore = core
		// V6.3.0 AP-3/AP-4/AP-5: cross-view, io_uring/LKM hooks and
		// persistence/peripheral integrity ride the same authenticated channel.
		e.crossViewCore = core
		e.kernelHooksCore = core
		e.persistenceCore = core
	}
	if err := logger.Healthy(); err != nil {
		e.markDegradedCause("incident_log", "incident log integrity failure: "+err.Error())
	} else if err := e.restoreIncidentHistory(); err != nil { // The history could not be restored. Saying so is better than showing an empty
		// forensic view that looks like a host nothing has ever happened to.
		e.markDegradedCause("incident_log", "incident history could not be restored: "+err.Error())
	}
	if summary := behavior.Summary(); cfg.XDR.BehaviorEnabled && !summary.IntegrityOK {
		e.markDegradedCause("behavior", "behavior profile integrity failure: "+summary.Error)
	}
	paths := append([]string{}, cfg.XDR.ProtectedPaths...)
	// Protect only immutable trust anchors. Mutable signed state (policy snapshots and
	// behavior profiles) is authenticated by its own signature/MAC and must not be
	// treated as a self-tamper event when it is legitimately updated.
	paths = append(paths, configPath, cfg.XDR.LogKeyFile, cfg.Core.AuthKeyFile, cfg.Policy.SigningKeyFile, cfg.Policy.PublicKeyFile, cfg.Runtime.StorageKeyFile)
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, exe)
	}
	paths = append(paths, baselineExecutables(baseline)...)
	e.captureProtected(paths)

	e.platformCaps = DetectPlatformCapabilities("/")
	e.correlator = NewIncidentCorrelator(30 * time.Minute)
	e.l7Recent = NewL7CorrelationStore(30*time.Second, 4096)
	respCfg := DefaultResponseConfig()
	e.responses = NewResponseEngine(respCfg, core, func(action, target, details string, ts time.Time) error {
		if state.EvidenceLedger() != nil {
			return state.RecordEvidence(EvidenceRecord{
				Severity: "high",
				Kind:     "xdr.response",
				Source:   "response-engine",
				Message:  fmt.Sprintf("Action=%s Target=%s Details=%s", action, target, details),
				Target:   target,
				Time:     ts,
			})
		}
		return nil
	})
	// GF-004: every automatic ResponseEngine IP containment is routed through
	// the hard host self-IP guard (response_engine.go). Its refusal is audited
	// with the concrete rule/reason code through the state event machinery.
	e.responses.selfIPAudit = func(target, ruleID, detail string, now time.Time) {
		state.recordSelfBanPrevented(target, ruleID, selfBanSourceXDR, detail, now)
	}
	storageDir := filepath.Dir(cfg.XDR.IncidentLog)
	if storageDir == "" || storageDir == "." {
		storageDir = "/var/lib/vgt-gedefense"
	}

	// Derive deception master key using the KMAC256 storage KDF (v2)
	// or fallback to deterministic HMAC bound to storageDir and node identity.
	var deceptionKey []byte
	storageKeyPath := cfg.XDR.StorageKeyFile
	if storageKeyPath == "" {
		storageKeyPath = cfg.Runtime.StorageKeyFile
	}
	if storageKeyPath == "" {
		storageKeyPath = cfg.Policy.StorageKeyFile
	}
	if storageKeyPath != "" {
		if cipher, err := NewStorageCipher(storageKeyPath, cfg.Node.Name); err == nil && cipher != nil {
			if k, err := cipher.DeriveKeyV2("deception-master-key"); err == nil && len(k) >= 16 {
				deceptionKey = k
			}
		}
	}
	if len(deceptionKey) < 16 {
		log.Printf("[VGT-DECEPTION] Fail-closed: authenticated storage root key unavailable, deception engine offline")
	} else {
		// Consumer-side ports: a nil engine/correlator must stay a nil interface
		// (a typed nil would defeat the old nil guards in HandleCanaryAccess).
		var responses deception.ResponsePort
		if e.responses != nil {
			responses = e.responses
		}
		var correlator deception.CorrelatorPort
		if e.correlator != nil {
			correlator = deceptionCorrelatorPort(e.correlator)
		}
		if dec, err := deception.NewEngine(deceptionKey, responses, correlator, func(inc XDRIncident) error {
			e.appendIncident(inc)
			return nil
		}); err == nil {
			// Deception decoys come exclusively from the administrated policy and
			// are deployed by the privileged core. Attach the transport BEFORE the
			// first ApplyPolicy projection (main.go applies the Hardening fabric
			// right after NewXDREngine), otherwise the engine falls back to writing
			// decoys with the unprivileged identity.
			deception.AttachCanaryBroker(dec, core)
			e.deception = &DeceptionEngine{Engine: dec}
		}
	}

	// G-DET-06 (documented limitation): the Go-side StyX engine runs in
	// MONITORED mode on purpose. It provides telemetry, correlation and incident
	// evidence; it is NOT a default-deny egress enforcement point. Kernel-level
	// egress enforcement is owned by the Rust core/eBPF layer (T4). Do not count
	// this engine as enforced egress control.
	// Consumer-side port wiring: a missing correlator stays an untyped nil
	// interface (a typed nil *IncidentCorrelator would defeat the adapter's own
	// nil guard and the engines' single-node fallback).
	var story styxStoryPort
	if e.correlator != nil {
		story = styxStoryIngestor{e.correlator}
	}
	e.styx = NewStyxEngine(EgressModeMonitored, story, func(inc XDRIncident) error {
		e.appendIncident(inc)
		return nil
	})
	if feeds != nil {
		// A typed-nil *ThreatIndex inside the ThreatMatcher interface would be
		// non-nil and panic on ContainsString: only install a live block index.
		if index := feeds.BlockIndex(); index != nil {
			e.styx.SetThreatIndex(index)
		}
	}
	// POINT 3 / P3-T5: the kernel-side StyX detector (aggregated per-cgroup flow
	// telemetry, docs/POINT3-EGRESS-BEACON.md §8.2) and the policy syncer. Both are
	// constructed inert: the detector only runs once the operator namespace enables
	// it and the core proved the capability, and the syncer only pushes what the
	// persisted revision says. The detector's sink is the only path from a beacon
	// finding into XDR.
	e.styxBeacon = NewStyxBeaconEngine(StyxBeaconConfig{
		Enabled:                 false,
		FlowCapabilityKnown:     false,
		DNSObservationAvailable: false,
		DNSAttribution:          e.DNSQueryObservedForPID,
		CanaryCorrelation:       e.styxCanaryCorrelation,
	}, story, e.emitStyxBeaconIncident)
	e.applyStyxBeaconSettings(runtime)
	// A nil core must stay an untyped nil PolicyCore: a typed nil *CoreClient in
	// the interface would defeat the syncer's `s.core == nil` capability guard.
	var styxCore styxPolicyCore
	if core != nil {
		styxCore = core
	}
	e.styxPolicy = NewStyxPolicySyncer(styxCore, state, runtime)
	// POINT 1 / P1-T5: the Titan exec-gate policy syncer is independent of the XDR
	// detection state for the same reason the StyX syncer is: the kernel policy is
	// not an XDR feature, and a slow or absent core must never roll back an
	// operator's settings revision. A nil core stays an honest "no client" fact
	// instead of a typed-nil interface that would panic on first use.
	var titanExecCore titanExecPolicyCore
	if core != nil {
		titanExecCore = core
	}
	e.titanExec = NewTitanExecPolicySyncer(titanExecCore, titanExecEventSink(state), runtime, newTitanExecPlanDeps(state))
	e.morpheus = NewMorpheusRASP("", e.correlator, func(inc XDRIncident) error {
		e.appendIncident(inc)
		return nil
	})
	if e.selfPID > 0 {
		e.morpheus.RegisterProtectedPID(e.selfPID)
	}
	if airlock, err := NewAirlockInspector(filepath.Join(storageDir, "airlock_quarantine"), 100<<20); err == nil {
		e.airlock = airlock
	}
	// The digest inventory is operational state, so the checkpoint is sealed with
	// the same storage cipher the FIM baseline and evidence ledger use.
	var chronosCipher *StorageCipher
	if storageKeyPath != "" {
		if cipher, cipherErr := NewStorageCipher(storageKeyPath, cfg.Node.Name); cipherErr == nil && cipher != nil {
			chronosCipher = cipher
		}
	}
	if chronos, err := NewChronosScanner([]string{"/usr/bin", "/etc"}, filepath.Join(storageDir, "chronos_checkpoint.json"), 100, time.Millisecond, chronosCipher); err == nil {
		e.chronos = chronos
	}

	// Startup digest check: a replaced own component whose baseline was not updated must
	// degrade XDR immediately, not hours later when an exec event happens to surface it.
	// No error return: the engine keeps running degraded so the condition stays visible.
	if e.baseline != nil {
		checks := baselineArtifactMismatches(e.baseline)
		e.reportStartupBaselineMismatches(checks, len(productArtifactPaths()))
	}

	return e, nil
}

// AttachParserCells binds the ephemeral parser-cell manager to the engine lifetime.
// Additive: without wiring the status payload stays byte-identical and no helper
// socket is ever opened.
func (e *XDREngine) AttachParserCells(manager parserCellsRuntime) {
	e.parserCells = manager
}

// ParserCells exposes the wired manager (nil without P2-T3 wiring) to the API and
// to the automatic CellGuard dispatch.
func (e *XDREngine) ParserCells() parserCellsRuntime {
	if e == nil {
		return nil
	}
	return e.parserCells
}

// AttachLockdown binds the Emergency Lockdown engine (POINT 5 / P5-T3). Every
// incident recorded through appendIncident is offered to the engine's closed
// trigger vocabulary; without the wiring the XDR path is byte-identical.
func (e *XDREngine) AttachLockdown(engine *LockdownEngine) {
	e.lockdown = engine
}

// Lockdown exposes the wired engine (nil without POINT 5 wiring) so the settings
// module can report its honest runtime projection.
func (e *XDREngine) Lockdown() *LockdownEngine {
	if e == nil {
		return nil
	}
	return e.lockdown
}

func xdrSensorMode(execOnline, egressOnline, malwareOnline, cellLSMConfigured, cellLSMOnline bool) string {
	mode := "procfs-bounded-fallback"
	switch {
	case execOnline && egressOnline:
		mode = "ebpf-exec+cgroup-egress+procfs-fallback"
	case execOnline:
		mode = "ebpf-exec+procfs-fallback"
	case egressOnline:
		mode = "cgroup-egress+procfs-bounded-fallback"
	}
	if cellLSMConfigured {
		if cellLSMOnline {
			mode = "bpf-lsm-cell+" + mode
		} else {
			mode = "cell-lsm-unavailable+" + mode
		}
	}
	if malwareOnline {
		return "fanotify-exec+" + mode
	}
	return "malware-events-unavailable+" + mode
}
