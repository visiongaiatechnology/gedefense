// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// Wave 4 / XDR-S1 pure root facade for control/internal/xdr/sensors.
//
// Zero root-outbound references: forwards exclusively to internal/xdr/sensors
// and internal/coreipc so root keeps its historical package-main names without
// adding SCC edges.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	xdrsensors "github.com/visiongaiatechnology/gedefense/control/internal/xdr/sensors"
)

type (
	AirlockException           = xdrsensors.AirlockException
	AirlockValidationException = xdrsensors.AirlockValidationException
	AirlockSecurityException   = xdrsensors.AirlockSecurityException
	AirlockStorageException    = xdrsensors.AirlockStorageException
	AirlockBoundaryException   = xdrsensors.AirlockBoundaryException
	AirlockInspectionResult    = xdrsensors.AirlockInspectionResult
	AirlockInspector           = xdrsensors.AirlockInspector
)

const (
	bpfGuardStatusInterval    = xdrsensors.BpfGuardStatusInterval
	bpfGuardDrainInterval     = xdrsensors.BpfGuardDrainInterval
	bpfGuardDedupeTTL         = xdrsensors.BpfGuardDedupeTTL
	bpfGuardRiskWindow        = xdrsensors.BpfGuardRiskWindow
	bpfGuardSeenLimit         = xdrsensors.BpfGuardSeenLimit
	bpfGuardOverflowMinGap    = xdrsensors.BpfGuardOverflowMinGap
	bpfGuardProcReadBytes     = xdrsensors.BpfGuardProcReadBytes
	bpfGuardReportReasonBytes = xdrsensors.BpfGuardReportReasonBytes

	pqcSSHExecutablePath     = xdrsensors.PQCSSHExecutablePath
	secCritQuarantineReserve = xdrsensors.QuarantineReserveBytes
)

var (
	bpfGuardToleratedComms        = xdrsensors.BpfGuardToleratedComms
	bpfGuardTrustedParentComms    = xdrsensors.BpfGuardTrustedParentComms
	bpfGuardShellComms            = xdrsensors.BpfGuardShellComms
	bpfGuardToleratedPathPrefixes = xdrsensors.BpfGuardToleratedPathPrefixes
	bpfGuardTempPathPrefixes      = xdrsensors.BpfGuardTempPathPrefixes

	scriptCapableExtensions = xdrsensors.ScriptCapableExtensions
	declaredMediaTypes      = xdrsensors.DeclaredMediaTypes
)

func NewAirlockValidationException(msg string, err error) *AirlockValidationException {
	return xdrsensors.NewAirlockValidationException(msg, err)
}

func NewAirlockBoundaryException(msg string, err error) *AirlockBoundaryException {
	return xdrsensors.NewAirlockBoundaryException(msg, err)
}

func NewAirlockSecurityException(msg string, err error) *AirlockSecurityException {
	return xdrsensors.NewAirlockSecurityException(msg, err)
}

func NewAirlockStorageException(msg string, err error) *AirlockStorageException {
	return xdrsensors.NewAirlockStorageException(msg, err)
}

func NewAirlockInspector(quarantineDir string, maxFileSize int64) (*AirlockInspector, error) {
	return xdrsensors.NewAirlockInspector(quarantineDir, maxFileSize)
}

func DetectMagicType(buf []byte) string {
	return xdrsensors.DetectMagicType(buf)
}

func secCritFilesystemFreeBytes(path string) (uint64, error) {
	return xdrsensors.FilesystemFreeBytes(path)
}

func bpfGuardToleratedLoaderComms() []string {
	return xdrsensors.BpfGuardToleratedLoaderComms()
}

func bpfGuardBoundedText(text string, max int) string {
	return xdrsensors.BpfGuardBoundedText(text, max)
}

func bpfGuardPathUnderAny(path string, prefixes []string) bool {
	return xdrsensors.BpfGuardPathUnderAny(path, prefixes)
}

func bpfGuardCommIn(comm string, set map[string]struct{}) bool {
	return xdrsensors.BpfGuardCommIn(comm, set)
}

func bpfGuardParentInfo(pid int) (int, string) {
	return xdrsensors.BpfGuardParentInfo(pid)
}

func bpfGuardReadBounded(path string, limit int64) ([]byte, error) {
	return xdrsensors.BpfGuardReadBounded(path, limit)
}

func bpfGuardActionName(action uint8) string {
	return xdrsensors.BpfGuardActionName(action)
}

func bpfGuardCommandName(command uint8) string {
	return xdrsensors.BpfGuardCommandName(command)
}

func bpfGuardProgTypeName(progType uint8) string {
	return xdrsensors.BpfGuardProgTypeName(progType)
}

func bpfGuardHelperMaskText(mask uint32) string {
	return xdrsensors.BpfGuardHelperMaskText(mask)
}

func bpfGuardHelperIDsText(ids [coreipc.BpfGuardHelperBitsPerEvent]uint32) string {
	return xdrsensors.BpfGuardHelperIDsText(ids)
}

func resolveToleratedPathByInode(comm string, dev uint32, ino uint64) string {
	return xdrsensors.ResolveToleratedPathByInode(comm, dev, ino)
}

func pqcSSHTrustFlags(path string) (uint8, string) {
	return xdrsensors.PQCSSHTrustFlags(path)
}

func ransomProcStartTicks(pid int) (uint64, error) {
	return xdrsensors.RansomProcStartTicks(pid)
}

const (
	defaultSyslogPath        = xdrsensors.DefaultSyslogPath
	syslogGuardPollInterval  = xdrsensors.SyslogGuardPollInterval
	syslogGuardWindow        = xdrsensors.SyslogGuardWindow
	syslogGuardBurstLimit    = xdrsensors.SyslogGuardBurstLimit
	syslogGuardSkewLimit     = xdrsensors.SyslogGuardSkewLimit
	syslogGuardSkewTolerance = xdrsensors.SyslogGuardSkewTolerance
	syslogGuardCooldown      = xdrsensors.SyslogGuardCooldown
	syslogGuardReadLimit     = xdrsensors.SyslogGuardReadLimit
	syslogGuardMaxLine       = xdrsensors.SyslogGuardMaxLine
	syslogGuardMaxTags       = xdrsensors.SyslogGuardMaxTags
	syslogGuardRetry         = xdrsensors.SyslogGuardRetry
	syslogGuardRuleID        = xdrsensors.SyslogGuardRuleID
	syslogGuardEventKind     = xdrsensors.SyslogGuardEventKind
)

type (
	syslogGuardHit      = xdrsensors.SyslogGuardHit
	syslogGuardDetector = xdrsensors.SyslogGuardDetector
)

func newSyslogGuardDetector() *syslogGuardDetector {
	return xdrsensors.NewSyslogGuardDetector()
}
func syslogLineTagAndMessage(line string) (string, string) {
	return xdrsensors.SyslogLineTagAndMessage(line)
}

const (
	dnsCaptureDrainInterval = xdrsensors.DnsCaptureDrainInterval
	dnsCaptureRetryInterval = xdrsensors.DnsCaptureRetryInterval
	dnsWindowBucketCount    = xdrsensors.DnsWindowBucketCount
	dnsWindowBucketWidth    = xdrsensors.DnsWindowBucketWidth
	dnsReportReasonBytes    = xdrsensors.DnsReportReasonBytes
	dnsEventTextBytes       = xdrsensors.DnsEventTextBytes
)

var dnsSignalNames = xdrsensors.DnsSignalNames

type (
	DNSTunnelEngine  = xdrsensors.DNSTunnelEngine
	DNSReport        = xdrsensors.DNSReport
	dnsTunnelTrigger = xdrsensors.DnsTunnelTrigger
)

func NewDNSTunnelEngine() *DNSTunnelEngine           { return xdrsensors.NewDNSTunnelEngine() }
func dnsBoundedText(text string, limit int) string   { return xdrsensors.DnsBoundedText(text, limit) }
func dnsShannonEntropy(text string) float64          { return xdrsensors.DnsShannonEntropy(text) }
func dnsZipfDeviation(d, o int) float64              { return xdrsensors.DnsZipfDeviation(d, o) }
func dnsNormalizeQName(name string) string           { return xdrsensors.DnsNormalizeQName(name) }
func dnsRegistrableDomain(n string) (string, string) { return xdrsensors.DnsRegistrableDomain(n) }
