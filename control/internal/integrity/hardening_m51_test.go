// STATUS: DIAMANT VGT SUPREME
package integrity

// Welle 4 / W4-I3a: M5.1 catalogue/CIS/posture tests (3) + writeHardeningFixture
// moved 1:1 from control/m51_m52_m13_test.go; M5.2/M1.3/provision tests stay root.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// ------------------------------------------------------------- M5.1 sysctl

func TestM51SysctlCatalogueAndDefaultProfiles(t *testing.T) {
	required := map[string]string{
		"network.rp-filter":              "net.ipv4.conf.all.rp_filter",
		"network.log-martians":           "net.ipv4.conf.all.log_martians",
		"network.icmp-hardening":         "net.ipv4.icmp_echo_ignore_broadcasts",
		"filesystem.protected-hardlinks": "fs.protected_hardlinks",
		"filesystem.protected-symlinks":  "fs.protected_symlinks",
		"kernel.sysrq":                   "kernel.sysrq",
		"kernel.perf-event":              "kernel.perf_event_paranoid",
		"kernel.tty-ldisc":               "dev.tty.ldisc_autoload",
		"memory.swappiness":              "vm.swappiness",
		"network.syn-cookies":            "net.ipv4.tcp_syncookies",
		"kernel.dmesg":                   "kernel.dmesg_restrict",
		"kernel.kptr":                    "kernel.kptr_restrict",
		"kernel.ptrace":                  "kernel.yama.ptrace_scope",
	}
	seenMasks := map[uint32]string{}
	for id, definition := range sysctlControlDefinitions {
		if definition.Mask == 0 {
			t.Fatalf("control %q has a zero identity mask", id)
		}
		if other, duplicate := seenMasks[definition.Mask]; duplicate {
			t.Fatalf("controls %q and %q share mask %#x", id, other, definition.Mask)
		}
		seenMasks[definition.Mask] = id
		for key, value := range definition.Values {
			if !validSysctlKey(key) || !validSysctlToken(value) {
				t.Fatalf("control %q carries an invalid sysctl %q=%q", id, key, value)
			}
		}
	}
	for id, key := range required {
		definition, exists := sysctlControlDefinitions[id]
		if !exists {
			t.Fatalf("required M5.1 control %q is missing", id)
		}
		if _, exists := definition.Values[key]; !exists {
			t.Fatalf("control %q does not manage %q", id, key)
		}
	}
	// The extended catalogue needs more than the old 10-bit mask space.
	for id := range map[string]struct{}{"network.ipv6-disable": {}, "memory.swappiness": {}} {
		if definition := sysctlControlDefinitions[id]; definition.Mask <= 0x03ff {
			t.Fatalf("control %q still fits in the old 10-bit mask space: %#x", id, definition.Mask)
		}
	}
	defaults := defaultHardeningFabricSettings(Config{}, "").Sysctl
	profiles := map[string][]string{}
	for _, profile := range defaults.Profiles {
		profiles[profile.Name] = profile.Controls
		for _, control := range profile.Controls {
			if _, exists := sysctlControlDefinitions[control]; !exists {
				t.Fatalf("profile %q references unknown control %q", profile.Name, control)
			}
		}
	}
	for _, name := range []string{"linux-server-balanced", "astraeaos-workstation-strict", "astraeaos-cis-l1"} {
		if _, exists := profiles[name]; !exists {
			t.Fatalf("M5.1 profile %q is missing", name)
		}
	}
	for _, requiredControl := range []string{"network.rp-filter", "network.log-martians", "network.icmp-hardening", "filesystem.protected-hardlinks", "filesystem.protected-symlinks", "kernel.sysrq", "kernel.perf-event"} {
		if !containsString(profiles["linux-server-balanced"], requiredControl) {
			t.Fatalf("balanced profile does not manage %q", requiredControl)
		}
	}
	// IPv6 disable is context-dependent and must never be applied implicitly.
	for name, controls := range profiles {
		if containsString(controls, "network.ipv6-disable") {
			t.Fatalf("profile %q silently disables IPv6", name)
		}
	}
	if !validHardeningState("astraeaos-cis-l1") {
		t.Fatal("the CIS L1 profile name is not a valid persistent hardening state")
	}
	if !validHardeningState("astraeaos-custom-1fffff") {
		t.Fatal("a custom mask built from the extended catalogue is rejected")
	}
	if validHardeningState("astraeaos-custom-200000") {
		t.Fatal("a custom mask outside the catalogue was accepted")
	}
}

func TestM51CISProfilePreviewApplyVerifyReverse(t *testing.T) {
	core := &memorySysctlCore{values: map[string]string{}, persistent: "absent"}
	settings := defaultHardeningFabricSettings(Config{}, "").Sysctl
	profileCount := 0
	for _, profile := range settings.Profiles {
		if profile.Name != "astraeaos-cis-l1" {
			continue
		}
		profileCount++
		for _, control := range profile.Controls {
			for key := range sysctlControlDefinitions[control].Values {
				if _, exists := core.values[key]; !exists {
					core.values[key] = "0"
				}
			}
		}
	}
	if profileCount != 1 {
		t.Fatalf("CIS L1 profile defined %d times", profileCount)
	}
	applier := NewSysctlTransactionApplier(core)
	plan, before, err := applier.Preview([]byte(`{"profile":"astraeaos-cis-l1"}`))
	if err != nil {
		t.Fatalf("preview failed: %v", err)
	}
	after, err := applier.Apply(plan, before)
	if err != nil {
		t.Fatalf("apply failed: %v", err)
	}
	if err := applier.Verify(plan, after); err != nil {
		t.Fatalf("verify failed: %v", err)
	}
	if core.values["net.ipv4.conf.all.rp_filter"] != "1" || core.values["fs.protected_hardlinks"] != "1" ||
		core.values["kernel.perf_event_paranoid"] != "3" {
		t.Fatalf("CIS values were not applied: %v", core.values)
	}
	if core.persistent != "astraeaos-cis-l1" {
		t.Fatalf("persistent profile is %q", core.persistent)
	}
	if err := applier.Reverse(before, after); err != nil {
		t.Fatalf("reverse failed: %v", err)
	}
	if core.values["net.ipv4.conf.all.rp_filter"] != "0" || core.values["kernel.perf_event_paranoid"] != "0" {
		t.Fatalf("reverse did not restore the previous values: %v", core.values)
	}
	if core.persistent != "absent" {
		t.Fatalf("reverse left persistent state %q", core.persistent)
	}

	// Ad-hoc / legacy profile names with empty afterRaw must still recover via
	// the built-in sysctl catalogue when every key in `before` is known.
	if _, _, err := applier.Preview([]byte(`{"controls":["network.rp-filter","kernel.aslr"]}`)); err != nil {
		t.Fatalf("ad-hoc preview failed: %v", err)
	}
	if err := core.SysctlCompareSet("net.ipv4.conf.all.rp_filter", "0", "1"); err != nil {
		t.Fatal(err)
	}
	if err := core.SysctlCompareSet("net.ipv4.conf.default.rp_filter", "0", "1"); err != nil {
		t.Fatal(err)
	}
	if err := core.SysctlCompareSet("kernel.randomize_va_space", "0", "2"); err != nil {
		t.Fatal(err)
	}
	adHocBefore := []byte(`{"profile":"ad-hoc","values":{"kernel.randomize_va_space":"0","net.ipv4.conf.all.rp_filter":"0","net.ipv4.conf.default.rp_filter":"0"},"persistent":"absent"}`)
	if err := applier.Reverse(adHocBefore, nil); err != nil {
		t.Fatalf("ad-hoc recovery reverse failed: %v", err)
	}
	if core.values["net.ipv4.conf.all.rp_filter"] != "0" || core.values["kernel.randomize_va_space"] != "0" {
		t.Fatalf("ad-hoc recovery did not restore previous values: %v", core.values)
	}
}

func writeHardeningFixture(t *testing.T, root string, values map[string]string) {
	t.Helper()
	for relative, value := range values {
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestM51CISPostureChecksAreMeasurableAndHonest(t *testing.T) {
	root := t.TempDir()
	writeHardeningFixture(t, root, map[string]string{
		"proc/sys/net/ipv4/conf/all/rp_filter":                "1\n",
		"proc/sys/net/ipv4/conf/default/rp_filter":            "1\n",
		"proc/sys/net/ipv4/conf/all/log_martians":             "1\n",
		"proc/sys/net/ipv4/conf/default/log_martians":         "1\n",
		"proc/sys/net/ipv4/icmp_echo_ignore_broadcasts":       "1\n",
		"proc/sys/net/ipv4/icmp_ignore_bogus_error_responses": "1\n",
		"proc/sys/fs/protected_hardlinks":                     "1\n",
		"proc/sys/fs/protected_symlinks":                      "1\n",
		"proc/sys/kernel/sysrq":                               "0\n",
		"proc/sys/kernel/perf_event_paranoid":                 "3\n",
		"proc/sys/dev/tty/ldisc_autoload":                     "0\n",
		"proc/sys/vm/swappiness":                              "10\n",
		"proc/sys/net/ipv6/conf/all/disable_ipv6":             "0\n",
		"proc/sys/net/ipv6/conf/default/disable_ipv6":         "0\n",
		"etc/ssh/sshd_config":                                 "PermitRootLogin prohibit-password\n",
		"etc/ssh/sshd_config.d/99-gedefense.conf":             "MaxAuthTries 3\nAllowTcpForwarding no\nX11Forwarding no\nClientAliveCountMax 2\nLogLevel VERBOSE\n",
		"etc/login.defs":                                      "UMASK 027\nPASS_MAX_DAYS 365\n",
		"etc/issue":                                           "Authorized access only. All activity is monitored.\n",
		"etc/issue.net":                                       "Authorized access only. All activity is monitored.\n",
		"etc/audit/rules.d/gedefense.rules":                   "-w /etc/sudoers -p wa -k sudoers\n-w /etc/ssh/sshd_config -p wa -k sshd\n-e 1\n",
		"etc/modprobe.d/gedefense-blacklist.conf":             "install dccp /bin/true\ninstall sctp /bin/true\ninstall rds /bin/true\ninstall tipc /bin/true\ninstall cramfs /bin/true\ninstall usb-storage /bin/true\n",
	})
	collector := newHardeningCollectorForTest(root, time.Now)
	posture := collector.Collect(HardeningPostureInputs{}, BootTrustReport{})
	for _, id := range []string{
		"network.rp-filter", "network.log-martians", "network.icmp-hardening",
		"filesystem.protected-hardlinks", "filesystem.protected-symlinks",
		"kernel.sysrq", "kernel.perf-event", "kernel.tty-ldisc", "memory.swappiness",
		"web.sshd-baseline", "web.login-umask", "web.legal-banner",
		"integrity.audit-baseline", "kernel.module-blacklist",
	} {
		if check := postureCheck(t, posture, id); check.State != hardeningStateProtected {
			t.Fatalf("check %q reported %s (%s)", id, check.State, check.Evidence)
		}
	}
	// IPv6 is enabled: the context-dependent switch must be partial, not blocked.
	if check := postureCheck(t, posture, "network.ipv6-disable"); check.State != hardeningStatePartial {
		t.Fatalf("IPv6-enabled host reported %s", check.State)
	}
}
