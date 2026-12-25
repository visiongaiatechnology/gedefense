// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: Hardening posture collector, boot/state checks and
// summariser, moved 1:1 from control/hardening_posture.go. The collector reads
// only the root-projected HardeningPostureInputs, the BootTrustReport and the
// shared KernelExposureCache; it imports no state, evidence, release or core
// type and keeps the root's lock-free field set (root, now, exposure).

import (
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	hardeningStateProtected   = "PROTECTED"
	hardeningStatePartial     = "PARTIAL"
	hardeningStateUnprotected = "UNPROTECTED"
	hardeningStateUnavailable = "UNAVAILABLE"
)

type HardeningCheck struct {
	ID             string `json:"id"`
	Domain         string `json:"domain"`
	Title          string `json:"title"`
	State          string `json:"state"`
	Weight         int    `json:"weight"`
	Managed        bool   `json:"managed"`
	Evidence       string `json:"evidence"`
	Recommendation string `json:"recommendation,omitempty"`
}

type HardeningDomain struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Score     int    `json:"score"`
	Protected int    `json:"protected"`
	Total     int    `json:"total"`
}

// hardeningMinimumEvidenceWeight is the weight that must remain measurable before the
// posture may claim more than a basic level. It is deliberately a share of the full
// catalogue rather than an absolute number, so adding checks does not silently weaken it.
const hardeningMinimumEvidenceWeight = 60

type HardeningPosture struct {
	CollectedAt time.Time `json:"collected_at"`
	Score       int       `json:"score"`
	Level       string    `json:"level"`
	// Coverage states what the score is computed from. An unmeasurable check is excluded
	// from both the numerator and the denominator, which is the right treatment for the
	// score but leaves it silently unrepresentative when most checks cannot be read: a
	// host where two of twenty-two checks are readable and both pass would otherwise
	// report HARDENED on almost no evidence. These fields make the basis visible.
	MeasuredChecks     int               `json:"measured_checks"`
	TotalChecks        int               `json:"total_checks"`
	UnavailableChecks  int               `json:"unavailable_checks"`
	CoverageSufficient bool              `json:"coverage_sufficient"`
	CoverageNote       string            `json:"coverage_note,omitempty"`
	Checks             []HardeningCheck  `json:"checks"`
	Domains            []HardeningDomain `json:"domains"`
}

type HardeningCollector struct {
	root string
	now  func() time.Time
	// exposure is optional. A collector without it reports the advisory check as UNAVAILABLE, which
	// the summariser excludes from the score instead of counting it as a pass.
	exposure *KernelExposureCache
}

// AttachKernelExposure gives the posture the same advisory measurement the release gate uses.
func (c *HardeningCollector) AttachKernelExposure(exposure *KernelExposureCache) {
	if exposure == nil {
		return
	}
	c.exposure = exposure
}

// kernelAdvisoryCheck reports the measured kernel-advisory exposure as a posture check, so the
// hardening score reflects a vulnerable kernel instead of only a kernel that does not call itself
// "hardened".
func (c *HardeningCollector) kernelAdvisoryCheck() HardeningCheck {
	check := baseHardeningCheck("kernel.advisory", "kernel", "Kernel advisory exposure", 12, false)
	if c.exposure == nil {
		return unavailableHardening(check)
	}
	exposure := c.exposure.Current()
	check.Evidence = fmt.Sprintf("%s %s (%s), reachability %d%%", exposure.Kernel.Distro, exposure.Kernel.Release, exposure.Kernel.Channel, exposure.Reachability)
	switch exposure.Verdict {
	case KernelVerdictUnaffected:
		check.State = hardeningStateProtected
	case KernelVerdictVulnerable:
		check.State = hardeningStateUnprotected
		check.Recommendation = exposure.Recommendation
	default:
		// Unknown is not a pass. The channel published no fixed build, so the host cannot be called
		// hardened on a version argument - the mitigations are what remains.
		check.State = hardeningStatePartial
		check.Evidence += "; " + exposure.UnknownReason
		check.Recommendation = exposure.Recommendation
	}
	return check
}

func NewHardeningCollector() *HardeningCollector {
	return &HardeningCollector{root: string(filepath.Separator), now: func() time.Time { return time.Now().UTC() }}
}

func newHardeningCollectorForTest(root string, now func() time.Time) *HardeningCollector {
	return &HardeningCollector{root: root, now: now}
}

func (c *HardeningCollector) Collect(inputs HardeningPostureInputs, boot BootTrustReport) HardeningPosture {
	checks := []HardeningCheck{
		c.kernelReleaseCheck(),
		c.kernelAdvisoryCheck(),
		c.phpUploadProgressCheck(),
		c.integerCheck("kernel.aslr", "kernel", "Address Space Layout Randomization", "proc/sys/kernel/randomize_va_space", 2, 10, true, "Set kernel.randomize_va_space=2."),
		c.minimumCheck("kernel.kptr", "kernel", "Kernel pointer restriction", "proc/sys/kernel/kptr_restrict", 2, 8, true, "Set kernel.kptr_restrict=2."),
		c.minimumCheck("kernel.dmesg", "kernel", "Kernel log restriction", "proc/sys/kernel/dmesg_restrict", 1, 7, true, "Set kernel.dmesg_restrict=1."),
		c.minimumCheck("kernel.ptrace", "kernel", "Process tracing boundary", "proc/sys/kernel/yama/ptrace_scope", 1, 8, true, "Set kernel.yama.ptrace_scope to at least 1."),
		c.minimumCheck("kernel.bpf", "kernel", "Unprivileged BPF restriction", "proc/sys/kernel/unprivileged_bpf_disabled", 1, 10, true, "Disable unprivileged BPF."),
		// The unprivileged user namespace is the doorway several local kernel exploit classes need:
		// it is what lets an unprivileged process hold CAP_NET_RAW in a namespace it owns. A host that
		// cannot take the kernel update can still close this door, and the advisory layer scores the
		// difference.
		c.integerCheck("kernel.userns", "kernel", "Unprivileged user namespaces", "proc/sys/kernel/unprivileged_userns_clone", 0, 8, true, "Set kernel.unprivileged_userns_clone=0; rootless containers will stop working."),
		c.pairedMinimumCheck("filesystem.protected-links", "filesystem", "Protected FIFOs and regular files", "proc/sys/fs/protected_fifos", "proc/sys/fs/protected_regular", 2, 7, "Protect privileged FIFO and regular-file creation."),
		c.integerCheck("filesystem.suid-dumps", "filesystem", "SUID core-dump suppression", "proc/sys/fs/suid_dumpable", 0, 7, true, "Disable core dumps for privileged executables."),
		c.integerCheck("network.syn-cookies", "network", "TCP SYN cookie protection", "proc/sys/net/ipv4/tcp_syncookies", 1, 6, true, "Enable TCP SYN cookies."),
		c.redirectCheck("network.ipv4-redirects", "IPv4 redirect rejection", []string{"proc/sys/net/ipv4/conf/all/accept_redirects", "proc/sys/net/ipv4/conf/default/accept_redirects", "proc/sys/net/ipv4/conf/all/send_redirects", "proc/sys/net/ipv4/conf/default/send_redirects"}, 7),
		c.redirectCheck("network.ipv6-redirects", "IPv6 redirect rejection", []string{"proc/sys/net/ipv6/conf/all/accept_redirects", "proc/sys/net/ipv6/conf/default/accept_redirects"}, 6),
		c.moduleSignatureCheck(),
		c.apparmorCheck(),
		c.apparmorProfilesCheck(),
		c.rootEncryptionCheck(),
		c.rootFilesystemCheck(),
		bootPostureCheck(boot, "secure-boot", "boot.secure", "boot", "UEFI Secure Boot", 9, "Enable Secure Boot and enroll the AstraeaOS signing trust chain."),
		bootPostureCheck(boot, "kernel-lockdown", "boot.lockdown", "boot", "Kernel lockdown", 7, "Enable kernel lockdown in integrity or confidentiality mode."),
		bootPostureCheck(boot, "tpm", "crypto.tpm", "encryption", "Trusted Platform Module", 4, "Enable TPM 2.0 for measured boot and sealed-key support."),
		c.firewallCheck(),
		// The FIM health string is produced by fim.go; this check consumes the single source of
		// truth (FIMIntegrityVerified) instead of comparing a second literal, because the two
		// spellings drifted ("HEALTHY" vs "VERIFIED") and a fully verified baseline was scored as
		// unprotected on every posture evaluation.
		statePostureCheck("integrity.fim", "integrity", "File Integrity Monitoring", 8, inputs.FIMEnabled, FIMIntegrityVerified(inputs.FIMHealth), inputs.FIMHealth, "Create and continuously verify the encrypted FIM baseline."),
		statePostureCheck("integrity.evidence", "integrity", "Signed Evidence Ledger", 8, inputs.EvidenceEnabled, inputs.EvidenceHealthy, evidenceHealth(inputs.EvidenceHealthy, inputs.EvidenceError), "Restore the encrypted and signed evidence ledger before mutations."),
	}
	// M5.1: extended CIS/Lynis Level-1 catalogue and the userland baseline checks
	// for the opt-in provisioning profile (read-only measurements).
	checks = append(checks, c.cisSysctlChecks()...)
	checks = append(checks,
		c.sshdBaselineCheck(),
		c.umaskCheck(),
		c.bannerCheck(),
		c.auditdBaselineCheck(),
		c.modprobeBlacklistCheck(),
	)
	return summarizeHardening(c.now(), checks, settings.DefaultHardeningThresholds())
}

func bootPostureCheck(report BootTrustReport, sourceID, id, domain, title string, weight int, recommendation string) HardeningCheck {
	check := baseHardeningCheck(id, domain, title, weight, false)
	for _, item := range report.Items {
		if item.ID != sourceID {
			continue
		}
		check.Evidence = item.Summary
		switch item.State {
		case BootStateEnabled, BootStateObserved:
			check.State = hardeningStateProtected
		case BootStateDisabled:
			check.State = hardeningStateUnprotected
			check.Recommendation = recommendation
		default:
			check.State = hardeningStateUnavailable
		}
		return check
	}
	return unavailableHardening(check)
}

func statePostureCheck(id, domain, title string, weight int, enabled, healthy bool, evidence, recommendation string) HardeningCheck {
	check := baseHardeningCheck(id, domain, title, weight, false)
	check.Evidence = evidence
	switch {
	case enabled && healthy:
		check.State = hardeningStateProtected
	case enabled:
		check.State = hardeningStatePartial
		check.Recommendation = recommendation
	default:
		check.State = hardeningStateUnprotected
		check.Recommendation = recommendation
	}
	return check
}

func evidenceHealth(healthy bool, errText string) string {
	if healthy {
		return "HEALTHY"
	}
	if errText != "" {
		return "DEGRADED"
	}
	return "UNAVAILABLE"
}

func packageIntegrityPostureCheck(status PackageIntegrityStatus) HardeningCheck {
	check := baseHardeningCheck("integrity.packages", "integrity", "Signed package file integrity", 9, false)
	switch {
	case !status.Available:
		return unavailableHardening(check)
	case status.Running:
		check.State = hardeningStatePartial
		check.Evidence = "package verification in progress"
	case status.LastScan == nil:
		check.State = hardeningStateUnprotected
		check.Evidence = "package manifests not yet verified"
		check.Recommendation = "Run the local Pacman MTREE integrity scan."
	case status.Modified == 0 && status.Missing == 0 && status.Errors == 0:
		check.State = hardeningStateProtected
		check.Evidence = "verified files=" + strconv.Itoa(status.Verified)
	default:
		check.State = hardeningStateUnprotected
		check.Evidence = "modified=" + strconv.Itoa(status.Modified) + ", missing=" + strconv.Itoa(status.Missing) + ", errors=" + strconv.Itoa(status.Errors)
		check.Recommendation = "Investigate package deviations and reinstall affected signed packages."
	}
	return check
}

// PackageIntegrityPostureCheck is the W4-I3a export shim for the root facade;
// package-internal callers keep using packageIntegrityPostureCheck.
func PackageIntegrityPostureCheck(status PackageIntegrityStatus) HardeningCheck {
	return packageIntegrityPostureCheck(status)
}
func summarizeHardening(now time.Time, checks []HardeningCheck, thresholds settings.HardeningThresholds) HardeningPosture {
	totalWeight, protectedWeight := 0, 0
	type aggregate struct{ score, total, protected, count int }
	domains := make(map[string]*aggregate)
	unavailable := 0
	for _, check := range checks {
		if check.State == hardeningStateUnavailable {
			unavailable++
			continue
		}
		totalWeight += check.Weight
		value := 0
		switch check.State {
		case hardeningStateProtected:
			value = check.Weight
		case hardeningStatePartial:
			value = check.Weight / 2
		}
		protectedWeight += value
		entry := domains[check.Domain]
		if entry == nil {
			entry = &aggregate{}
			domains[check.Domain] = entry
		}
		entry.score += value
		entry.total += check.Weight
		entry.count++
		if check.State == hardeningStateProtected {
			entry.protected++
		}
	}
	score := 0
	if totalWeight > 0 {
		score = protectedWeight * 100 / totalWeight
	}
	level := "CRITICAL"
	switch {
	case score >= thresholds.Hardened:
		level = "HARDENED"
	case score >= thresholds.Strong:
		level = "STRONG"
	case score >= thresholds.Basic:
		level = "BASIC"
	}

	// A level is a claim about the host, so it has to rest on enough of the host being
	// observable to support it. The floor is expressed in weight, not in check count,
	// because the checks do not carry equal weight in the posture.
	measured := len(checks) - unavailable
	coverageSufficient := unavailable == 0 || totalWeight >= hardeningMinimumEvidenceWeight
	coverageNote := ""
	if !coverageSufficient {
		// The score is left as computed - it is an honest statement about the checks that
		// could be read - but the level is capped, because "HARDENED" asserts the host is
		// hardened and this evidence cannot support that.
		coverageNote = fmt.Sprintf("only %d of %d controls could be measured; the level is capped because this evidence cannot support a stronger claim", measured, len(checks))
		if level == "HARDENED" || level == "STRONG" {
			level = "BASIC"
		}
	}
	domainIDs := make([]string, 0, len(domains))
	for id := range domains {
		domainIDs = append(domainIDs, id)
	}
	sort.Strings(domainIDs)
	summaries := make([]HardeningDomain, 0, len(domainIDs))
	for _, id := range domainIDs {
		entry := domains[id]
		domainScore := 0
		if entry.total > 0 {
			domainScore = entry.score * 100 / entry.total
		}
		summaries = append(summaries, HardeningDomain{
			ID: id, Title: hardeningDomainTitle(id), Score: domainScore,
			Protected: entry.protected, Total: entry.count,
		})
	}
	return HardeningPosture{
		CollectedAt: now, Score: score, Level: level,
		MeasuredChecks: measured, TotalChecks: len(checks), UnavailableChecks: unavailable,
		CoverageSufficient: coverageSufficient, CoverageNote: coverageNote,
		Checks: checks, Domains: summaries,
	}
}

func hardeningDomainTitle(id string) string {
	switch id {
	case "kernel":
		return "Kernel"
	case "application-control":
		return "Application Control"
	case "encryption":
		return "Encryption & Storage"
	case "boot":
		return "Boot Trust"
	case "network":
		return "Network"
	case "filesystem":
		return "Filesystem"
	case "integrity":
		return "Integrity & Evidence"
	case "web":
		return "Web Runtime"
	default:
		return id
	}
}

// SummarizeHardening is the W4-I3a export shim for the root facade;
// package-internal callers keep using summarizeHardening.
func SummarizeHardening(now time.Time, checks []HardeningCheck, thresholds settings.HardeningThresholds) HardeningPosture {
	return summarizeHardening(now, checks, thresholds)
}
