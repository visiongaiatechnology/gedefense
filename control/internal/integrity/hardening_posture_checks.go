// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: Hardening posture checks and their bounded evidence readers,
// split 1:1 from control/hardening_posture.go (controlled split). Every check
// ID, weight, state, threshold, bound and evidence text is unchanged.

import (
	"bufio"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func (c *HardeningCollector) pairedMinimumCheck(id, domain, title, first, second string, minimum, weight int, recommendation string) HardeningCheck {
	check := baseHardeningCheck(id, domain, title, weight, true)
	firstRaw, firstErr := c.regularText(first, 64)
	secondRaw, secondErr := c.regularText(second, 64)
	firstValue, firstParseErr := strconv.Atoi(firstRaw)
	secondValue, secondParseErr := strconv.Atoi(secondRaw)
	if firstErr != nil || secondErr != nil || firstParseErr != nil || secondParseErr != nil {
		return unavailableHardening(check)
	}
	check.Evidence = "live values=" + strconv.Itoa(firstValue) + "," + strconv.Itoa(secondValue)
	if firstValue >= minimum && secondValue >= minimum {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStateUnprotected
	check.Recommendation = recommendation
	return check
}

func (c *HardeningCollector) redirectCheck(id, title string, paths []string, weight int) HardeningCheck {
	check := baseHardeningCheck(id, "network", title, weight, true)
	values := make([]string, 0, len(paths))
	for _, path := range paths {
		raw, err := c.regularText(path, 64)
		if err != nil || (raw != "0" && raw != "1") {
			return unavailableHardening(check)
		}
		values = append(values, raw)
	}
	check.Evidence = "live values=" + strings.Join(values, ",")
	for _, value := range values {
		if value != "0" {
			check.State = hardeningStateUnprotected
			check.Recommendation = "Reject ICMP redirects on all current and future interfaces."
			return check
		}
	}
	check.State = hardeningStateProtected
	return check
}

func (c *HardeningCollector) path(relative string) string {
	return filepath.Join(c.root, filepath.FromSlash(relative))
}

func (c *HardeningCollector) regularText(relative string, maxBytes int64) (string, error) {
	path := c.path(relative)
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 0 || info.Size() > maxBytes {
		return "", errors.New("hardening evidence is not a bounded regular file")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func (c *HardeningCollector) kernelReleaseCheck() HardeningCheck {
	value, err := c.regularText("proc/sys/kernel/osrelease", 512)
	check := baseHardeningCheck("kernel.release", "kernel", "Hardened kernel", 10, false)
	if err != nil {
		return unavailableHardening(check)
	}
	check.Evidence = "kernel identity measured"
	if strings.Contains(strings.ToLower(value), "hardened") {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStateUnprotected
	check.Recommendation = "Boot the AstraeaOS linux-hardened kernel."
	return check
}

func (c *HardeningCollector) integerCheck(id, domain, title, relative string, expected, weight int, managed bool, recommendation string) HardeningCheck {
	return c.numericCheck(id, domain, title, relative, expected, weight, managed, recommendation, false)
}

func (c *HardeningCollector) minimumCheck(id, domain, title, relative string, minimum, weight int, managed bool, recommendation string) HardeningCheck {
	return c.numericCheck(id, domain, title, relative, minimum, weight, managed, recommendation, true)
}

func (c *HardeningCollector) numericCheck(id, domain, title, relative string, boundary, weight int, managed bool, recommendation string, minimum bool) HardeningCheck {
	check := baseHardeningCheck(id, domain, title, weight, managed)
	raw, err := c.regularText(relative, 64)
	if err != nil {
		return unavailableHardening(check)
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return unavailableHardening(check)
	}
	check.Evidence = "live value=" + strconv.Itoa(value)
	protected := value == boundary
	if minimum {
		protected = value >= boundary
	}
	if protected {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStateUnprotected
	check.Recommendation = recommendation
	return check
}

func (c *HardeningCollector) moduleSignatureCheck() HardeningCheck {
	check := baseHardeningCheck("kernel.module-signatures", "kernel", "Kernel module signature enforcement", 9, true)
	if value, err := c.regularText("proc/sys/kernel/module_sig_enforce", 64); err == nil {
		check.Evidence = "live kernel enforcement measured"
		if value == "1" {
			check.State = hardeningStateProtected
			return check
		}
	}
	cmdline, err := c.regularText("proc/cmdline", 32<<10)
	if err == nil && containsKernelArgument(cmdline, "module.sig_enforce=1") {
		check.State = hardeningStateProtected
		check.Evidence = "boot policy enforcement measured"
		return check
	}
	check.State = hardeningStateUnprotected
	check.Evidence = "signature enforcement not observed"
	check.Recommendation = "Enforce signatures for all loadable kernel modules."
	return check
}

func (c *HardeningCollector) apparmorCheck() HardeningCheck {
	check := baseHardeningCheck("mac.apparmor", "application-control", "AppArmor kernel enforcement", 9, false)
	value, err := c.regularText("sys/module/apparmor/parameters/enabled", 64)
	if err != nil {
		return unavailableHardening(check)
	}
	check.Evidence = "kernel parameter measured"
	if strings.EqualFold(value, "Y") {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStateUnprotected
	check.Recommendation = "Enable AppArmor in the kernel command line and initramfs."
	return check
}

func (c *HardeningCollector) apparmorProfilesCheck() HardeningCheck {
	check := baseHardeningCheck("mac.apparmor-profiles", "application-control", "AppArmor enforced profiles", 7, false)
	raw, err := c.regularText("sys/kernel/security/apparmor/profiles", 4<<20)
	if err != nil {
		return unavailableHardening(check)
	}
	total, enforced := 0, 0
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		total++
		if strings.HasSuffix(strings.TrimSpace(line), "(enforce)") {
			enforced++
		}
	}
	check.Evidence = "profiles=" + strconv.Itoa(total) + ", enforce=" + strconv.Itoa(enforced)
	switch {
	case total > 0 && enforced == total:
		check.State = hardeningStateProtected
	case enforced > 0:
		check.State = hardeningStatePartial
		check.Recommendation = "Move remaining AppArmor profiles from complain to enforce mode."
	default:
		check.State = hardeningStateUnprotected
		check.Recommendation = "Load AstraeaOS AppArmor profiles in enforce mode."
	}
	return check
}

func (c *HardeningCollector) rootEncryptionCheck() HardeningCheck {
	check := baseHardeningCheck("crypto.root", "encryption", "Encrypted root filesystem", 10, false)
	cmdline, err := c.regularText("proc/cmdline", 32<<10)
	if err != nil {
		return unavailableHardening(check)
	}
	protected := false
	for _, token := range strings.Fields(cmdline) {
		if strings.HasPrefix(token, "cryptdevice=") || strings.HasPrefix(token, "rd.luks.") ||
			strings.HasPrefix(token, "root=/dev/mapper/") {
			protected = true
			break
		}
	}
	check.Evidence = "boot storage mapping measured"
	if protected {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStateUnprotected
	check.Recommendation = "Install AstraeaOS with LUKS2 full-disk encryption."
	return check
}

func (c *HardeningCollector) rootFilesystemCheck() HardeningCheck {
	check := baseHardeningCheck("storage.root-fs", "encryption", "Resilient root filesystem", 4, false)
	raw, err := c.regularText("proc/self/mounts", 4<<20)
	if err != nil {
		return unavailableHardening(check)
	}
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 3 && fields[1] == "/" {
			check.Evidence = "root filesystem=" + fields[2]
			if fields[2] == "btrfs" {
				check.State = hardeningStateProtected
			} else {
				check.State = hardeningStatePartial
				check.Recommendation = "Use the AstraeaOS Btrfs layout with isolated snapshots."
			}
			return check
		}
	}
	return unavailableHardening(check)
}

func (c *HardeningCollector) firewallCheck() HardeningCheck {
	check := baseHardeningCheck("network.firewall", "network", "nftables policy", 8, false)
	raw, err := c.regularText("etc/nftables.conf", 4<<20)
	if err != nil {
		return unavailableHardening(check)
	}
	check.Evidence = "bounded nftables policy present"
	if strings.Contains(raw, "table inet") && strings.Contains(raw, "hook input") {
		check.State = hardeningStateProtected
		return check
	}
	check.State = hardeningStatePartial
	check.Recommendation = "Install the AstraeaOS nftables inet input policy."
	return check
}

func baseHardeningCheck(id, domain, title string, weight int, managed bool) HardeningCheck {
	return HardeningCheck{ID: id, Domain: domain, Title: title, State: hardeningStateUnavailable, Weight: weight, Managed: managed}
}

func unavailableHardening(check HardeningCheck) HardeningCheck {
	check.State = hardeningStateUnavailable
	check.Evidence = "evidence unavailable"
	return check
}

func containsKernelArgument(cmdline, expected string) bool {
	for _, token := range strings.Fields(cmdline) {
		if token == expected {
			return true
		}
	}
	return false
}
