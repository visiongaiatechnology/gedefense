// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package sensors

import (
	"os"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

// Exported constants, variables and helpers consumed by root XDR sensors and
// the composition root through control/xdr_sensors_compat.go.
const (
	BpfGuardStatusInterval    = bpfGuardStatusInterval
	BpfGuardDrainInterval     = bpfGuardDrainInterval
	BpfGuardDedupeTTL         = bpfGuardDedupeTTL
	BpfGuardRiskWindow        = bpfGuardRiskWindow
	BpfGuardSeenLimit         = bpfGuardSeenLimit
	BpfGuardOverflowMinGap    = bpfGuardOverflowMinGap
	BpfGuardProcReadBytes     = bpfGuardProcReadBytes
	BpfGuardReportReasonBytes = bpfGuardReportReasonBytes

	PQCSSHExecutablePath   = pqcSSHExecutablePath
	RansomProcStartField   = ransomProcStartField
	RansomProcStatMax      = ransomProcStatMaxBytes
	AirlockReportScore     = airlockReportOnlyScore
	AirlockScanChunkBytes  = airlockScanChunkBytes
	AirlockScanBudgetBytes = airlockScanBudgetBytes
)

var (
	BpfGuardToleratedComms        = bpfGuardToleratedComms
	BpfGuardTrustedParentComms    = bpfGuardTrustedParentComms
	BpfGuardShellComms            = bpfGuardShellComms
	BpfGuardToleratedPathPrefixes = bpfGuardToleratedPathPrefixes
	BpfGuardTempPathPrefixes      = bpfGuardTempPathPrefixes

	ScriptCapableExtensions = scriptCapableExtensions
	DeclaredMediaTypes      = declaredMediaTypes
)

func BpfGuardToleratedLoaderComms() []string { return bpfGuardToleratedLoaderComms() }
func BpfGuardBoundedText(text string, max int) string {
	return bpfGuardBoundedText(text, max)
}
func BpfGuardPathUnderAny(path string, prefixes []string) bool {
	return bpfGuardPathUnderAny(path, prefixes)
}
func BpfGuardCommIn(comm string, set map[string]struct{}) bool {
	return bpfGuardCommIn(comm, set)
}
func BpfGuardParentInfo(pid int) (int, string) { return bpfGuardParentInfo(pid) }
func BpfGuardReadBounded(path string, limit int64) ([]byte, error) {
	return bpfGuardReadBounded(path, limit)
}
func BpfGuardActionName(action uint8) string     { return bpfGuardActionName(action) }
func BpfGuardCommandName(command uint8) string   { return bpfGuardCommandName(command) }
func BpfGuardProgTypeName(progType uint8) string { return bpfGuardProgTypeName(progType) }
func BpfGuardHelperMaskText(mask uint32) string  { return bpfGuardHelperMaskText(mask) }
func BpfGuardHelperIDsText(ids [coreipc.BpfGuardHelperBitsPerEvent]uint32) string {
	return bpfGuardHelperIDsText(ids)
}
func ResolveToleratedPathByInode(comm string, dev uint32, ino uint64) string {
	return resolveToleratedPathByInode(comm, dev, ino)
}
func PQCSSHTrustFlags(path string) (uint8, string) { return pqcSSHTrustFlags(path) }
func SetPQCSSHTrustStatForTest(fn func(string) (os.FileInfo, error)) func() {
	prev := pqcSSHTrustStat
	pqcSSHTrustStat = fn
	return func() { pqcSSHTrustStat = prev }
}
func RansomProcStartTicks(pid int) (uint64, error) { return ransomProcStartTicks(pid) }

func OpenJailDestinationForTest(dir, name string) (string, *os.File, error) {
	return openJailDestination(dir, name)
}

// QuarantineDir returns the configured Airlock quarantine directory.
func (a *AirlockInspector) QuarantineDir() string {
	if a == nil {
		return ""
	}
	return a.quarantineDir
}

// Syslog guard (S20) exports.
const (
	DefaultSyslogPath        = defaultSyslogPath
	SyslogGuardPollInterval  = syslogGuardPollInterval
	SyslogGuardWindow        = syslogGuardWindow
	SyslogGuardBurstLimit    = syslogGuardBurstLimit
	SyslogGuardSkewLimit     = syslogGuardSkewLimit
	SyslogGuardSkewTolerance = syslogGuardSkewTolerance
	SyslogGuardCooldown      = syslogGuardCooldown
	SyslogGuardReadLimit     = syslogGuardReadLimit
	SyslogGuardMaxLine       = syslogGuardMaxLine
	SyslogGuardMaxTags       = syslogGuardMaxTags
	SyslogGuardRetry         = syslogGuardRetry
	SyslogGuardRuleID        = syslogGuardRuleID
	SyslogGuardEventKind     = syslogGuardEventKind
)

type (
	SyslogGuardHit      = syslogGuardHit
	SyslogGuardDetector = syslogGuardDetector
)

func NewSyslogGuardDetector() *SyslogGuardDetector { return newSyslogGuardDetector() }
func SyslogLineTagAndMessage(line string) (string, string) {
	return syslogLineTagAndMessage(line)
}
func SyslogLineSkew(message string, now time.Time) (time.Duration, bool) {
	return syslogLineSkew(message, now)
}
func (d *SyslogGuardDetector) Observe(line string, now time.Time) *SyslogGuardHit {
	return d.observe(line, now)
}

// DNS tunnel (AP-6) exports.
const (
	DnsCaptureDrainInterval  = dnsCaptureDrainInterval
	DnsCaptureRetryInterval  = dnsCaptureRetryInterval
	DnsCaptureStatusInterval = dnsCaptureStatusInterval
	DnsWindowBucketCount     = dnsWindowBucketCount
	DnsWindowBucketWidth     = dnsWindowBucketWidth
	DnsMaxObservations       = dnsMaxObservations
	DnsMaxDomains            = dnsMaxDomains
	DnsMaxHourDistinct       = dnsMaxHourDistinct
	DnsHourWindow            = dnsHourWindow
	DnsIncidentDedupeTTL     = dnsIncidentDedupeTTL
	DnsMaxIncidentDomains    = dnsMaxIncidentDomains
	DnsOverflowMinGap        = dnsOverflowMinGap
	DnsEntropySampleCap      = dnsEntropySampleCap
	DnsEntropyThreshold      = dnsEntropyThreshold
	DnsMinEntropyLabels      = dnsMinEntropyLabels
	DnsMinEntropyBytes       = dnsMinEntropyBytes
	DnsZipfRatioThreshold    = dnsZipfRatioThreshold
	DnsZipfMinQueries        = dnsZipfMinQueries
	DnsLongFQDNThreshold     = dnsLongFQDNThreshold
	DnsTXTNULLShareThreshold = dnsTXTNULLShareThreshold
	DnsTXTNULLMinQueries     = dnsTXTNULLMinQueries
	DnsHourlyDistinctLimit   = dnsHourlyDistinctLimit
	DnsMinSignals            = dnsMinSignals
	DnsMaxSampleSubdomains   = dnsMaxSampleSubdomains
	DnsReportReasonBytes     = dnsReportReasonBytes
	DnsEventTextBytes        = dnsEventTextBytes
)

var DnsSignalNames = dnsSignalNames

type (
	DnsTunnelTrigger = dnsTunnelTrigger
	DnsTunnelSignals = dnsTunnelSignals
)

func (s DnsTunnelSignals) Names() []string     { return s.names }
func (s DnsTunnelSignals) Count() int          { return s.count }
func (s DnsTunnelSignals) Distinct() int       { return s.distinct }
func (s DnsTunnelSignals) Entropy() float64    { return s.entropy }
func (s DnsTunnelSignals) ZipfRatio() float64  { return s.zipfRatio }
func (s DnsTunnelSignals) HourlyDistinct() int { return s.hourlyDistinct }
func (s DnsTunnelSignals) TXTShare() float64   { return s.txtShare }
func (s DnsTunnelSignals) FQDNLong() bool      { return s.fqdnLong }

func (tr DnsTunnelTrigger) Domain() string            { return tr.domain }
func (tr DnsTunnelTrigger) Signals() DnsTunnelSignals { return tr.signals }
func (tr DnsTunnelTrigger) Queries() int              { return tr.queries }
func (tr DnsTunnelTrigger) SampleSubs() []string      { return tr.sampleSubs }
func (tr DnsTunnelTrigger) FirstPID() int             { return tr.firstPID }
func (tr DnsTunnelTrigger) FirstUID() uint32          { return tr.firstUID }
func (tr DnsTunnelTrigger) FirstComm() string         { return tr.firstComm }

func DnsBoundedText(text string, limit int) string { return dnsBoundedText(text, limit) }
func DnsShannonEntropy(text string) float64        { return dnsShannonEntropy(text) }
func DnsZipfDeviation(distinct, observations int) float64 {
	return dnsZipfDeviation(distinct, observations)
}
func DnsNormalizeQName(name string) string { return dnsNormalizeQName(name) }
func DnsRegistrableDomain(name string) (string, string) {
	return dnsRegistrableDomain(name)
}

// Keep time import live if future helpers add durations.
var _ = time.Second
