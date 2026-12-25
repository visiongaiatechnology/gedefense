// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package core

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// Exported constants, variables, types and helpers consumed by root XDR engines
// and tests through control/xdr_core_compat.go.
const (
	MaintenanceMaxArgs      = maintenanceMaxArgs
	MaintenanceMaxPathBytes = maintenanceMaxPathBytes
	MaintenanceMaxAncestry  = maintenanceMaxAncestry
	MaintenanceMaxProcBytes = maintenanceMaxProcBytes
)

type MaintenanceProc = maintenanceProc

var (
	MaintenanceRenameComms      = maintenanceRenameComms
	MaintenanceInterpreterComms = maintenanceInterpreterComms
	MaintenanceSystemdUnits     = maintenanceSystemdUnits
	MaintenanceTrustedRoots     = maintenanceTrustedRoots
	MaintenanceScriptRoots      = maintenanceScriptRoots

	PanelMaintenanceSystemdUnits     = panelMaintenanceSystemdUnits
	PanelMaintenanceRoots            = panelMaintenanceRoots
	PanelMaintenanceInterpreterComms = panelMaintenanceInterpreterComms

	CoreSystemdServiceUnits   = coreSystemdServiceUnits
	SupportedXDRRuleOverrides = supportedXDRRuleOverrides
)

// CommandRuleView exposes one built-in command rule for catalogue inspection
// and root regression tests.
type CommandRuleView struct {
	ID           string
	Category     string
	Summary      string
	Score        int
	KillEligible bool
	Match        func(string) bool
}

func (e *XDRRuleEngine) CommandRules() []CommandRuleView {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]CommandRuleView, 0, len(e.commandRules))
	for _, r := range e.commandRules {
		re := r.re
		out = append(out, CommandRuleView{
			ID: r.id, Category: r.category, Summary: r.summary,
			Score: r.score, KillEligible: r.killEligible,
			Match: re.MatchString,
		})
	}
	return out
}

func (e *XDRRuleEngine) CommandRuleScores() map[string]int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	scores := make(map[string]int, len(e.commandRules))
	for _, r := range e.commandRules {
		scores[r.id] = r.score
	}
	return scores
}

// NewBaselineForTest constructs an XDRBaseline from pre-populated profiles.
func NewBaselineForTest(profiles map[string]BaselineProfile, parents ...map[string]map[string]struct{}) *XDRBaseline {
	compiled := make(map[string]compiledBaseline, len(profiles))
	for k, p := range profiles {
		cb := compiledBaseline{profile: p}
		if len(parents) > 0 && parents[0] != nil {
			cb.parents = parents[0][k]
		}
		compiled[k] = cb
	}
	return &XDRBaseline{compiled: compiled}
}

// Baseline helpers.
func HashFile(path string) (string, error) { return hashFile(path) }
func ProductArtifactPaths() []string       { return productArtifactPaths() }
func IsProductArtifact(exe string) bool    { return isProductArtifact(exe) }
func ResolveBaselinePath(p string) string  { return resolveBaselinePath(p) }
func ProductArtifactRoot() string          { return productArtifactRoot() }
func BaselineExecutables(b *XDRBaseline) []string {
	return baselineExecutables(b)
}

// Rule helpers.
func CommandDigest(s string) string                   { return commandDigest(s) }
func CombineMatches(matches []RuleMatch) XDRDecision  { return combineMatches(matches) }
func CommMatchesExecutable(comm, exeBase string) bool { return commMatchesExecutable(comm, exeBase) }
func PathUnderTemp(path string) bool                  { return pathUnderTemp(path) }
func SuspiciousLineage(parentExe, childExe string) bool {
	return suspiciousLineage(parentExe, childExe)
}
func XDRRuleOverrideIDAllowed(id string) bool { return xdrRuleOverrideIDAllowed(id) }

// Linux /proc helpers.
func ScanLinuxProcesses(maxCmdBytes int) (map[string]ProcessSample, error) {
	return scanLinuxProcesses(maxCmdBytes)
}
func ReadLinuxProcess(pid, maxCmdBytes int) (ProcessSample, error) {
	return readLinuxProcess(pid, maxCmdBytes)
}
func ReadExecProcess(ev coreipc.CoreExecEvent, maxCmdBytes int) (ProcessSample, error) {
	return readExecProcess(ev, maxCmdBytes)
}
func ParseProcStat(s string) (int, uint64, string, error) { return parseProcStat(s) }
func CorrelateLinuxConnections(procs map[string]ProcessSample) (map[string][]NetConnection, int) {
	return correlateLinuxConnections(procs)
}
func DecodeProcAddr(v string, ipv6 bool) (string, uint16, bool) { return decodeProcAddr(v, ipv6) }
func IsPublicIP(raw string) bool                                { return isPublicIP(raw) }

// Maintenance helpers.
func VerifiedMaintenanceChain(pid int) (string, bool) { return ransomMaintenanceProbe(pid) }
func VerifiedMaintenanceChainIn(pid int, table []maintenanceProc) (string, bool) {
	return verifiedMaintenanceChainIn(pid, table)
}
func MaintenanceProcVerified(entry maintenanceProc) bool { return maintenanceProcVerified(entry) }
func ReadMaintenanceProc(pid int) (maintenanceProc, bool) {
	return readMaintenanceProc(pid)
}
func ReadBoundedMaintenanceFile(path string) ([]byte, error) {
	return readBoundedMaintenanceFile(path)
}
func ReadMaintenanceCmdline(pid int) []string { return readMaintenanceCmdline(pid) }
func ReadMaintenanceCgroupPath(pid int) string {
	return readMaintenanceCgroupPath(pid)
}
func MaintenanceUnitFromCgroupPath(path string) string {
	return maintenanceUnitFromCgroupPath(path)
}
func MaintenancePathChainImmutable(path string) bool { return maintenancePathChainImmutable(path) }
func MaintenanceScriptPathAllowed(script string) bool {
	return maintenanceScriptPathAllowed(script)
}
func MaintenanceScriptVerified(pid int, comm string) bool {
	return maintenanceScriptVerified(pid, comm)
}
func VerifiedPanelMaintenanceChain(pid int) (string, bool) { return panelMaintenanceProbe(pid) }
func PanelProcessVerified(pid int, comm, cgroupUnit, exe string) bool {
	return panelProcessVerified(pid, comm, cgroupUnit, exe)
}
func PanelPathAllowed(path string) bool { return panelPathAllowed(path) }
func PanelMaintenanceProcVerified(entry maintenanceProc) bool {
	return panelMaintenanceProcVerified(entry)
}
func VerifiedCoreSystemdService(pid int) (string, bool) { return coreSystemdServiceProbe(pid) }
func CoreSystemdServiceVerified(entry maintenanceProc) bool {
	return coreSystemdServiceVerified(entry)
}
func CleanSystemSlicePath(path, unit string) bool { return cleanSystemSlicePath(path, unit) }
func CoreSystemdServiceEUIDAllowed(unit string, euid uint32) bool {
	return coreSystemdServiceEUIDAllowed(unit, euid)
}

// Test hooks for root maintenance tests.
func SetRansomMaintenanceProbeForTest(fn func(int) (string, bool)) func() {
	prev := ransomMaintenanceProbe
	ransomMaintenanceProbe = fn
	return func() { ransomMaintenanceProbe = prev }
}

func SetRansomProcExeHookForTest(fn func(int) (string, error)) func() {
	prev := ransomProcExeHook
	ransomProcExeHook = fn
	return func() { ransomProcExeHook = prev }
}

func SetPanelMaintenanceProbeForTest(fn func(int) (string, bool)) func() {
	prev := panelMaintenanceProbe
	panelMaintenanceProbe = fn
	return func() { panelMaintenanceProbe = prev }
}

func SetCoreSystemdServiceProbeForTest(fn func(int) (string, bool)) func() {
	prev := coreSystemdServiceProbe
	coreSystemdServiceProbe = fn
	return func() { coreSystemdServiceProbe = prev }
}

func RansomProcExePath(pid int) (string, error) { return ransomProcExeHook(pid) }

// Incident logger & low-slow (S21) exports.
const (
	IncidentRecordVersion = incidentRecordVersion

	LowSlowOpenWindow       = lowSlowOpenWindow
	LowSlowCooldown         = lowSlowCooldown
	LowSlowMinOpens         = lowSlowMinOpens
	LowSlowMinPatterns      = lowSlowMinPatterns
	LowSlowMinFlows         = lowSlowMinFlows
	LowSlowMaxBeaconBytes   = lowSlowMaxBeaconBytes
	LowSlowMaxBeaconPackets = lowSlowMaxBeaconPackets
	LowSlowMaxPIDs          = lowSlowMaxPIDs
	LowSlowRuleID           = lowSlowRuleID
	LowSlowEventKind        = lowSlowEventKind
)

type (
	IncidentRecord           = incidentRecord
	IncidentRecoveryFile     = incidentRecoveryFile
	IncidentRecoveryManifest = incidentRecoveryManifest
	LowSlowHit           = lowSlowHit
	LowSlowDetector      = lowSlowDetector
)

var (
	ErrIncidentRecoveryNotRequired = errIncidentRecoveryNotRequired
	ErrIncidentRecoveryNotAllowed  = errIncidentRecoveryNotAllowed
	ErrIncidentArchiveEmpty        = errIncidentArchiveEmpty
)

func VerifyIncidentRecordMAC(record incidentRecord, masterKey []byte, previous string, payload []byte) error {
	return verifyIncidentRecordMAC(record, masterKey, previous, payload)
}
func VerifyHeadCheckpoint(path, lastHash string) error {
	return verifyHeadCheckpoint(path, lastHash)
}
func WriteHeadCheckpoint(path, hash string) error {
	return writeHeadCheckpoint(path, hash)
}
func VerifyIncidentLog(path string, key []byte) (string, error) {
	return verifyIncidentLog(path, key)
}
func (l *IncidentLogger) PathForTest() string     { return l.path }
func (l *IncidentLogger) HeadPathForTest() string { return l.headPath }
func (l *IncidentLogger) PrevHashForTest() string { return l.prevHash }
func (l *IncidentLogger) SequenceForTest() uint64 { return l.sequence }
func (l *IncidentLogger) KeyForTest() []byte      { return l.key }
func (l *IncidentLogger) ExpectedSizeForTest() int64 {
	return l.expectedSize
}
func (l *IncidentLogger) ResetIntegrityForTest(err error) { l.integrityErr = err }
func (l *IncidentLogger) IntegrityErrForTest() error      { return l.integrityErr }

func (d *LowSlowDetector) ObserveOpen(ev coreipc.CoreKernelProbeEvent, now time.Time) *LowSlowHit {
	return d.observeOpen(ev, now)
}
func (d *LowSlowDetector) ObserveFlows(events []coreipc.CoreStyxFlowEvent, now time.Time) *LowSlowHit {
	return d.observeFlows(events, now)
}
