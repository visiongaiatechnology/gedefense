// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

// Boot-trust posture evaluation split out of boot_trust.go (refactoring wave
// 1b, structure-only): the probe pass that collects distro, Secure Boot,
// lockdown, command-line, cgroup, Gaia Cells and kernel-image evidence plus the
// bounded file/hash helpers and the evidence summary. The collector/report types
// stay in boot_trust.go; the TPM/attestation verifiers stay in boot_trust_tpm.go.

package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

func (p bootTrustProbe) collect(now time.Time) BootTrustReport {
	report := BootTrustReport{
		GeneratedAt: now,
		ClaimLevel:  "evidence-only",
		Platform:    runtime.GOOS,
		Items:       make([]BootTrustEvidence, 0, 12),
	}
	if !p.linux {
		report.Items = append(report.Items, BootTrustEvidence{
			ID: "platform", State: BootStateNotAvailable,
			Summary: "Linux boot evidence is unavailable on this platform.",
			Source:  "runtime",
		})
		report.Summary = "Boot evidence unavailable"
		report.Status = BootTrustStatusNotSupported
		report.NotSupportedReasons = []string{"non-linux-platform"}
		return report
	}
	report.Platform = "linux"

	osRelease := p.readOSRelease()
	report.DistroID = osRelease["ID"]
	report.DistroName = osRelease["NAME"]
	report.VersionID = osRelease["VERSION_ID"]
	report.AstraeaOS = strings.EqualFold(report.DistroID, "astraeaos")
	report.Items = append(report.Items, distroEvidence(report))
	report.Items = append(report.Items, p.secureBootEvidence())
	report.Items = append(report.Items, p.lockdownEvidence())
	report.Items = append(report.Items, p.cmdlineEvidence())
	report.Items = append(report.Items, p.tpmEvidence())
	attestation := p.attestationEvidence()
	report.Items = append(report.Items, attestation)
	report.Items = append(report.Items, p.cgroupEvidence())
	report.Items = append(report.Items, p.gaiaCellsEvidence())
	report.Items = append(report.Items, p.kernelImageEvidence())
	localBaseline := p.localBootBaselineEvidence(report.Items)
	report.Items = append(report.Items, localBaseline)
	finishBootTrustReport(&report, attestation, localBaseline)
	report.Summary = summarizeBootEvidence(report.Items)
	return report
}

func distroEvidence(report BootTrustReport) BootTrustEvidence {
	if report.DistroID == "" {
		return BootTrustEvidence{
			ID: "distribution", State: BootStateUnknown,
			Summary: "Distribution identity could not be observed.",
			Source:  "/etc/os-release",
		}
	}
	summary := "Linux distribution identity observed."
	if report.AstraeaOS {
		summary = "AstraeaOS distribution identity observed."
	}
	return BootTrustEvidence{
		ID: "distribution", State: BootStateObserved, Summary: summary,
		Source: "/etc/os-release", Evidence: report.DistroID,
	}
}

func (p bootTrustProbe) readOSRelease() map[string]string {
	data, err := p.readBounded("/etc/os-release", p.policy.Effective().MaxEvidenceText)
	if err != nil {
		return map[string]string{}
	}
	allowed := map[string]bool{"ID": true, "NAME": true, "VERSION_ID": true}
	values := make(map[string]string, len(allowed))
	for _, line := range strings.Split(string(data), "\n") {
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || !allowed[key] {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
			value = strings.ReplaceAll(value[1:len(value)-1], `\"`, `"`)
		}
		if len(value) <= 256 && !strings.ContainsRune(value, '\x00') {
			values[key] = value
		}
	}
	return values
}

func (p bootTrustProbe) secureBootEvidence() BootTrustEvidence {
	candidates := []string{
		"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
		"/sys/firmware/efi/vars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c/data",
	}
	for _, candidate := range candidates {
		data, err := p.readBounded(candidate, 4096)
		if err != nil {
			continue
		}
		var value byte
		switch {
		case strings.Contains(candidate, "/efivars/") && len(data) >= 5:
			value = data[4]
		case len(data) >= 1:
			value = data[0]
		default:
			continue
		}
		state := BootStateDisabled
		summary := "UEFI Secure Boot reports disabled."
		if value == 1 {
			state = BootStateEnabled
			summary = "UEFI Secure Boot variable reports enabled; signature-chain measurement is separate evidence."
		} else if p.policy.Effective().RequireSecureBoot {
			// A disabled anchor the operator declared mandatory is a policy
			// violation, so it is reported as WARNING rather than as a neutral
			// platform observation.
			state = BootStateWarning
			summary = "UEFI Secure Boot is disabled but is required by policy."
		}
		return BootTrustEvidence{
			ID: "secure-boot", State: state, Summary: summary,
			Source: candidate, Evidence: fmt.Sprintf("value=%d", value),
		}
	}
	if p.exists("/sys/firmware/efi") {
		return BootTrustEvidence{
			ID: "secure-boot", State: BootStateUnknown,
			Summary: "UEFI is present, but its Secure Boot variable is unreadable.",
			Source:  "efivarfs",
		}
	}
	return BootTrustEvidence{
		ID: "secure-boot", State: BootStateNotAvailable,
		Summary: "No UEFI firmware evidence is exposed.",
		Source:  "/sys/firmware/efi",
	}
}

func (p bootTrustProbe) lockdownEvidence() BootTrustEvidence {
	data, err := p.readBounded("/sys/kernel/security/lockdown", 4096)
	if err != nil {
		policy := p.policy.Effective()
		if policy.RequireLockdown {
			// The requirement cannot be proven, so it must not be reported as a
			// neutral platform gap.
			return BootTrustEvidence{
				ID: "kernel-lockdown", State: BootStateWarning,
				Summary: "Kernel lockdown is required by policy but its state cannot be observed.",
				Source:  "/sys/kernel/security/lockdown",
			}
		}
		return BootTrustEvidence{
			ID: "kernel-lockdown", State: BootStateUnknown,
			Summary: "Kernel lockdown state is unavailable.",
			Source:  "/sys/kernel/security/lockdown",
		}
	}
	value := strings.TrimSpace(string(data))
	state := BootStateWarning
	summary := "Kernel lockdown runtime state observed."
	if strings.Contains(value, "[integrity]") || strings.Contains(value, "[confidentiality]") {
		state = BootStateEnabled
	} else if p.policy.Effective().RequireLockdown {
		summary = "Kernel lockdown is inactive but is required by policy."
	}
	return BootTrustEvidence{
		ID: "kernel-lockdown", State: state, Summary: summary,
		Source: "/sys/kernel/security/lockdown", Evidence: truncateBootEvidence(value, 128),
	}
}

func (p bootTrustProbe) cmdlineEvidence() BootTrustEvidence {
	data, err := p.readBounded("/proc/cmdline", p.policy.Effective().MaxEvidenceText)
	if err != nil {
		return BootTrustEvidence{
			ID: "kernel-cmdline", State: BootStateUnknown,
			Summary: "Kernel command line is unavailable.",
			Source:  "/proc/cmdline",
		}
	}
	sum := sha256.Sum256(data)
	required := make(map[string]bool, len(p.policy.Effective().RequiredArguments))
	for _, argument := range p.policy.Effective().RequiredArguments {
		required[argument] = false
	}
	for _, token := range strings.Fields(string(data)) {
		if _, ok := required[token]; ok {
			required[token] = true
		}
	}
	present := make([]string, 0, len(required))
	for token, found := range required {
		if found {
			present = append(present, token)
		}
	}
	sort.Strings(present)
	state := BootStateWarning
	if len(present) == len(required) {
		state = BootStateEnabled
	}
	return BootTrustEvidence{
		ID: "kernel-cmdline", State: state,
		Summary: "Security-relevant boot parameters observed; raw command line is intentionally redacted.",
		Source:  "/proc/cmdline", Evidence: strings.Join(present, ","),
		Digest: hex.EncodeToString(sum[:]),
	}
}

func (p bootTrustProbe) cgroupEvidence() BootTrustEvidence {
	data, err := p.readBounded("/sys/fs/cgroup/cgroup.controllers", 4096)
	if err != nil {
		return BootTrustEvidence{
			ID: "cgroup-v2", State: BootStateNotAvailable,
			Summary: "A unified cgroup v2 hierarchy was not observed.",
			Source:  "/sys/fs/cgroup/cgroup.controllers",
		}
	}
	controllers := strings.Fields(string(data))
	sort.Strings(controllers)
	return BootTrustEvidence{
		ID: "cgroup-v2", State: BootStateObserved,
		Summary:  "Unified cgroup v2 isolation substrate observed.",
		Source:   "/sys/fs/cgroup/cgroup.controllers",
		Evidence: strings.Join(controllers, ","),
	}
}

func (p bootTrustProbe) gaiaCellsEvidence() BootTrustEvidence {
	path := p.resolve("/run/gaia-cells/control.sock")
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSocket != 0 {
		return BootTrustEvidence{
			ID: "gaia-cells", State: BootStateObserved,
			Summary: "Gaia Cells runtime socket observed; protocol authentication remains required.",
			Source:  "/run/gaia-cells/control.sock",
		}
	}
	return BootTrustEvidence{
		ID: "gaia-cells", State: BootStateNotAvailable,
		Summary: "Gaia Cells runtime is not installed or has not exposed its versioned control socket.",
		Source:  "/run/gaia-cells/control.sock",
	}
}

func (p bootTrustProbe) kernelImageEvidence() BootTrustEvidence {
	releaseData, _ := p.readBounded("/proc/sys/kernel/osrelease", 4096)
	release := strings.TrimSpace(string(releaseData))
	candidates := []string{"/boot/vmlinuz-linux-hardened", "/boot/vmlinuz-linux"}
	if release != "" && !strings.ContainsAny(release, `/\`+"\x00") {
		// Ubuntu/Debian keep the running image under the versioned name, not
		// behind /boot/vmlinuz (which is a symlink the probe deliberately
		// refuses). Without this candidate a standard Ubuntu host could never
		// produce kernel-image evidence for the operator-signed baseline.
		candidates = append(candidates,
			"/boot/vmlinuz-"+release,
			"/usr/lib/modules/"+release+"/vmlinuz")
	}
	for _, candidate := range candidates {
		digest, size, err := p.hashRegular(candidate, p.policy.Effective().MaxKernelImageBytes)
		if err != nil {
			continue
		}
		return BootTrustEvidence{
			ID: "kernel-image", State: BootStateObserved,
			Summary: "Kernel image digest observed; trust requires comparison with a signed release manifest.",
			Source:  candidate, Evidence: fmt.Sprintf("size=%d", size), Digest: digest,
		}
	}
	return BootTrustEvidence{
		ID: "kernel-image", State: BootStateUnknown,
		Summary: "No bounded regular kernel image could be read.",
		Source:  "/boot or /usr/lib/modules",
	}
}

func (p bootTrustProbe) readBounded(path string, max int64) ([]byte, error) {
	if max <= 0 {
		return nil, errors.New("invalid read limit")
	}
	resolved := p.resolve(path)
	info, err := os.Lstat(resolved)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("evidence source is not a regular non-symlink file")
	}
	file, err := os.Open(resolved)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, errors.New("evidence source exceeds limit")
	}
	return data, nil
}

func (p bootTrustProbe) hashRegular(path string, max int64) (string, int64, error) {
	resolved := p.resolve(path)
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", 0, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > max {
		return "", 0, errors.New("kernel image is outside the regular-file boundary")
	}
	file, err := os.Open(resolved)
	if err != nil {
		return "", 0, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) {
		return "", 0, errors.New("kernel image identity changed")
	}
	hash := sha256.New()
	written, err := io.Copy(hash, io.LimitReader(file, max+1))
	if err != nil {
		return "", 0, err
	}
	if written != info.Size() || written > max {
		return "", 0, errors.New("kernel image changed while hashing")
	}
	return hex.EncodeToString(hash.Sum(nil)), written, nil
}

func (p bootTrustProbe) exists(path string) bool {
	_, err := os.Lstat(p.resolve(path))
	return err == nil
}

func (p bootTrustProbe) resolve(path string) string {
	clean := filepath.Clean(filepath.FromSlash(path))
	if p.root == "" {
		return clean
	}
	volume := filepath.VolumeName(clean)
	clean = strings.TrimPrefix(clean, volume)
	clean = strings.TrimLeft(clean, `/\`)
	return filepath.Join(p.root, clean)
}

func truncateBootEvidence(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}

func summarizeBootEvidence(items []BootTrustEvidence) string {
	observed, warnings, unavailable := 0, 0, 0
	for _, item := range items {
		switch item.State {
		case BootStateEnabled, BootStateObserved:
			observed++
		case BootStateWarning, BootStateDisabled:
			warnings++
		default:
			unavailable++
		}
	}
	return fmt.Sprintf("%d observed/enabled, %d disabled/warning, %d unknown/unavailable; evidence-only", observed, warnings, unavailable)
}

func normalizeBootCommandLine(value string) string {
	return strings.Join(strings.Fields(value), " ")
}

func bootIdentityFromCommandLine(cmdline string) string {
	hasLive := false
	hasRuntime := false
	slot := ""
	for _, token := range strings.Fields(cmdline) {
		switch token {
		case "astraeaos.mode=live":
			hasLive = true
		case "astraeaos.mode=runtime":
			hasRuntime = true
		case "astraeaos.slot=A":
			slot = "A"
		case "astraeaos.slot=B":
			slot = "B"
		}
	}
	switch {
	case hasLive && !hasRuntime:
		return "live"
	case hasRuntime && !hasLive && slot == "A":
		return "runtime-A"
	case hasRuntime && !hasLive && slot == "B":
		return "runtime-B"
	default:
		return ""
	}
}

func validBootUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch index {
		case 8, 13, 18, 23:
			if character != '-' {
				return false
			}
		default:
			if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
				return false
			}
		}
	}
	return true
}
