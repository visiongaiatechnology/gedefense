// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 4 / XDR-S2 pure root facade for control/internal/xdr/core.
//
// Zero root-outbound references: forwards exclusively to internal/xdr/core,
// internal/coreipc, internal/settings and internal/state so root keeps its
// historical package-main names without adding SCC edges.

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
	xdrcore "github.com/visiongaiatechnology/gedefense/control/internal/xdr/core"
)

type (
	ProcessSample      = xdrcore.ProcessSample
	NetConnection      = xdrcore.NetConnection
	RuleMatch          = xdrcore.RuleMatch
	XDRDecision        = xdrcore.XDRDecision
	BaselineProfile    = xdrcore.BaselineProfile
	XDRBaseline        = xdrcore.XDRBaseline
	XDRRuleEngine      = xdrcore.XDRRuleEngine
	AttackStoryGraph   = xdrcore.AttackStoryGraph
	IncidentCorrelator = xdrcore.IncidentCorrelator
	maintenanceProc    = xdrcore.MaintenanceProc
)

const (
	EdgeForkedFrom         = xdrcore.EdgeForkedFrom
	EdgeConnectedTo        = xdrcore.EdgeConnectedTo
	EdgeFileModified       = xdrcore.EdgeFileModified
	EdgeCanaryTriggered    = xdrcore.EdgeCanaryTriggered
	EdgePrivilegeEscalated = xdrcore.EdgePrivilegeEscalated
	EdgeEgressAttempted    = xdrcore.EdgeEgressAttempted
	EdgeMemoryScraped      = xdrcore.EdgeMemoryScraped
	EdgeMalwareDetected    = xdrcore.EdgeMalwareDetected
	EdgeRootCause          = xdrcore.EdgeRootCause

	maintenanceMaxArgs      = xdrcore.MaintenanceMaxArgs
	maintenanceMaxPathBytes = xdrcore.MaintenanceMaxPathBytes
	maintenanceMaxAncestry  = xdrcore.MaintenanceMaxAncestry
	maintenanceMaxProcBytes = xdrcore.MaintenanceMaxProcBytes
)

var (
	ErrCycleDetected       = xdrcore.ErrCycleDetected
	ErrDuplicateNodeID     = xdrcore.ErrDuplicateNodeID
	ErrParentNodeNotFound  = xdrcore.ErrParentNodeNotFound
	ErrInvalidNodePayload  = xdrcore.ErrInvalidNodePayload
	ErrCorrelatorExhausted = xdrcore.ErrCorrelatorExhausted

	errIncidentRecoveryNotRequired = xdrcore.ErrIncidentRecoveryNotRequired
	errIncidentRecoveryNotAllowed  = xdrcore.ErrIncidentRecoveryNotAllowed
	errIncidentArchiveEmpty        = xdrcore.ErrIncidentArchiveEmpty

	supportedXDRRuleOverrides   = xdrcore.SupportedXDRRuleOverrides
	maintenanceRenameComms      = xdrcore.MaintenanceRenameComms
	maintenanceInterpreterComms = xdrcore.MaintenanceInterpreterComms
	maintenanceSystemdUnits     = xdrcore.MaintenanceSystemdUnits
)

func hashFile(path string) (string, error) { return xdrcore.HashFile(path) }

func NewXDRRuleEngine() *XDRRuleEngine { return xdrcore.NewXDRRuleEngine() }
func LoadXDRBaseline(path string) (*XDRBaseline, error) {
	return xdrcore.LoadXDRBaseline(path)
}
func NewAttackStoryGraph(chainID string) *AttackStoryGraph {
	return xdrcore.NewAttackStoryGraph(chainID)
}
func NewIncidentCorrelator(window time.Duration) *IncidentCorrelator {
	return xdrcore.NewIncidentCorrelator(window)
}
func DeriveCorrelationKey(actor, entityFamily, category string) string {
	return xdrcore.DeriveCorrelationKey(actor, entityFamily, category)
}
func SerializeGraph(g *AttackStoryGraph) ([]byte, error) { return xdrcore.SerializeGraph(g) }

func xdrRuleOverrideIDAllowed(id string) bool     { return xdrcore.XDRRuleOverrideIDAllowed(id) }
func commandDigest(s string) string               { return xdrcore.CommandDigest(s) }
func combineMatches(ms []RuleMatch) XDRDecision   { return xdrcore.CombineMatches(ms) }
func commMatchesExecutable(c, b string) bool      { return xdrcore.CommMatchesExecutable(c, b) }
func pathUnderTemp(p string) bool                 { return xdrcore.PathUnderTemp(p) }
func suspiciousLineage(parent, exe string) bool   { return xdrcore.SuspiciousLineage(parent, exe) }
func productArtifactPaths() []string              { return xdrcore.ProductArtifactPaths() }
func isProductArtifact(exe string) bool           { return xdrcore.IsProductArtifact(exe) }
func resolveBaselinePath(path string) string      { return xdrcore.ResolveBaselinePath(path) }
func productArtifactRoot() string                 { return xdrcore.ProductArtifactRoot() }
func baselineExecutables(b *XDRBaseline) []string { return xdrcore.BaselineExecutables(b) }

func scanLinuxProcesses(maxCmdBytes int) (map[string]ProcessSample, error) {
	return xdrcore.ScanLinuxProcesses(maxCmdBytes)
}
func readLinuxProcess(pid, maxCmdBytes int) (ProcessSample, error) {
	return xdrcore.ReadLinuxProcess(pid, maxCmdBytes)
}
func readExecProcess(ev coreipc.CoreExecEvent, maxCmdBytes int) (ProcessSample, error) {
	return xdrcore.ReadExecProcess(ev, maxCmdBytes)
}
func parseProcStat(s string) (int, uint64, string, error) { return xdrcore.ParseProcStat(s) }
func correlateLinuxConnections(p map[string]ProcessSample) (map[string][]NetConnection, int) {
	return xdrcore.CorrelateLinuxConnections(p)
}
func decodeProcAddr(v string, ipv6 bool) (string, uint16, bool) {
	return xdrcore.DecodeProcAddr(v, ipv6)
}
func isPublicIP(raw string) bool { return xdrcore.IsPublicIP(raw) }

func verifiedMaintenanceChain(pid int) (string, bool) {
	return xdrcore.VerifiedMaintenanceChain(pid)
}
func verifiedMaintenanceChainIn(pid int, table []maintenanceProc) (string, bool) {
	return xdrcore.VerifiedMaintenanceChainIn(pid, table)
}
func maintenanceProcVerified(entry maintenanceProc) bool {
	return xdrcore.MaintenanceProcVerified(entry)
}
func readMaintenanceProc(pid int) (maintenanceProc, bool) {
	return xdrcore.ReadMaintenanceProc(pid)
}
func readBoundedMaintenanceFile(path string) ([]byte, error) {
	return xdrcore.ReadBoundedMaintenanceFile(path)
}
func readMaintenanceCmdline(pid int) []string { return xdrcore.ReadMaintenanceCmdline(pid) }
func readMaintenanceCgroupPath(pid int) string {
	return xdrcore.ReadMaintenanceCgroupPath(pid)
}
func maintenanceUnitFromCgroupPath(path string) string {
	return xdrcore.MaintenanceUnitFromCgroupPath(path)
}
func maintenancePathChainImmutable(path string) bool {
	return xdrcore.MaintenancePathChainImmutable(path)
}
func maintenanceScriptPathAllowed(script string) bool {
	return xdrcore.MaintenanceScriptPathAllowed(script)
}
func maintenanceScriptVerified(pid int, comm string) bool {
	return xdrcore.MaintenanceScriptVerified(pid, comm)
}
func verifiedPanelMaintenanceChain(pid int) (string, bool) {
	return xdrcore.VerifiedPanelMaintenanceChain(pid)
}
func panelProcessVerified(pid int, comm, cgroupUnit, exe string) bool {
	return xdrcore.PanelProcessVerified(pid, comm, cgroupUnit, exe)
}
func panelPathAllowed(path string) bool { return xdrcore.PanelPathAllowed(path) }
func panelMaintenanceProcVerified(entry maintenanceProc) bool {
	return xdrcore.PanelMaintenanceProcVerified(entry)
}
func verifiedCoreSystemdService(pid int) (string, bool) {
	return xdrcore.VerifiedCoreSystemdService(pid)
}
func coreSystemdServiceVerified(entry maintenanceProc) bool {
	return xdrcore.CoreSystemdServiceVerified(entry)
}
func cleanSystemSlicePath(path, unit string) bool {
	return xdrcore.CleanSystemSlicePath(path, unit)
}
func coreSystemdServiceEUIDAllowed(unit string, euid uint32) bool {
	return xdrcore.CoreSystemdServiceEUIDAllowed(unit, euid)
}
func ransomProcExePath(pid int) (string, error) { return xdrcore.RansomProcExePath(pid) }

const (
	incidentRecordVersion = xdrcore.IncidentRecordVersion

	lowSlowOpenWindow       = xdrcore.LowSlowOpenWindow
	lowSlowCooldown         = xdrcore.LowSlowCooldown
	lowSlowMinOpens         = xdrcore.LowSlowMinOpens
	lowSlowMinPatterns      = xdrcore.LowSlowMinPatterns
	lowSlowMinFlows         = xdrcore.LowSlowMinFlows
	lowSlowMaxBeaconBytes   = xdrcore.LowSlowMaxBeaconBytes
	lowSlowMaxBeaconPackets = xdrcore.LowSlowMaxBeaconPackets
	lowSlowMaxPIDs          = xdrcore.LowSlowMaxPIDs
	lowSlowRuleID           = xdrcore.LowSlowRuleID
	lowSlowEventKind        = xdrcore.LowSlowEventKind
)

type (
	incidentRecord          = xdrcore.IncidentRecord
	incidentRecoveryFile    = xdrcore.IncidentRecoveryFile
	IncidentLogger          = xdrcore.IncidentLogger
	IncidentIntegrityStatus = xdrcore.IncidentIntegrityStatus
	IncidentRecoveryResult  = xdrcore.IncidentRecoveryResult
	lowSlowHit              = xdrcore.LowSlowHit
	lowSlowDetector         = xdrcore.LowSlowDetector
)

func NewIncidentLogger(path, keyPath string, maxOpt ...int64) (*IncidentLogger, error) {
	return xdrcore.NewIncidentLogger(path, keyPath, maxOpt...)
}
func NewIncidentLoggerWithStorage(path, keyPath, storageKeyPath, nodeName string, maxOpt ...int64) (*IncidentLogger, error) {
	return xdrcore.NewIncidentLoggerWithStorage(path, keyPath, storageKeyPath, nodeName, maxOpt...)
}
func verifyHeadCheckpoint(path, lastHash string) error {
	return xdrcore.VerifyHeadCheckpoint(path, lastHash)
}
func writeHeadCheckpoint(path, hash string) error {
	return xdrcore.WriteHeadCheckpoint(path, hash)
}
func verifyIncidentLog(path string, key []byte) (string, error) {
	return xdrcore.VerifyIncidentLog(path, key)
}
func setXDRSoftwareVersion(v string) { xdrcore.SetSoftwareVersion(v) }

// Keep imports live for clarity.
var (
	_ settings.RuntimeSettings
	_ statecore.AttackStoryNode
)
