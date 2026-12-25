// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// minimalAdvisoryConfig is the smallest configuration config.LoadConfig accepts,
// so the advisory section can be tested without a host.
const minimalAdvisoryConfig = `[node]
name = "test"
interface = "lo"
mode = "standalone"
[dashboard]
listen = "127.0.0.1:9843"
allow_remote = false
allowed_hosts = "127.0.0.1"
token_file = "/tmp/token"
tls_cert_file = ""
tls_key_file = ""
[core]
socket = "/tmp/core.sock"
[defense]
allowlist = "192.0.2.10"
enforcement = "observe"
default_ttl_seconds = 3600
max_ttl_seconds = 604800
max_block_entries = 1000
strict_asn_drop = false
dpi_enabled = false
[feeds]
enabled = false
auto_apply = false
refresh_minutes = 60
max_download_bytes = 1048576
max_entries = 1000
sources = "https://example.com/list.txt"
`

// TestAdvisoryConfigModeIsParsedAndValidated keeps the two-mode contract honest: a typo in the mode
// must stop the start, not silently fall back to report.
func TestAdvisoryConfigModeIsParsedAndValidated(t *testing.T) {
	write := func(t *testing.T, section string) (config.Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "g.toml")
		if err := os.WriteFile(path, []byte(minimalAdvisoryConfig+section), 0o600); err != nil {
			t.Fatal(err)
		}
		return config.LoadConfig(path)
	}
	cfg, err := write(t, "[advisories]\nenabled = true\nmode = \"strict\"\nmax_exposure = 70\n")
	if err != nil {
		t.Fatalf("valid advisory section rejected: %v", err)
	}
	if !cfg.Advisories.Enabled || cfg.Advisories.Mode != config.AdvisoryModeStrict || cfg.Advisories.MaxExposure != 70 {
		t.Fatalf("parsed advisories = %+v", cfg.Advisories)
	}
	// The defaults must be the conservative ones: measuring, not vetoing.
	defaults := config.DefaultConfig()
	if !defaults.Advisories.Enabled || defaults.Advisories.Mode != config.AdvisoryModeReport {
		t.Fatalf("default advisories = %+v", defaults.Advisories)
	}
	if _, err := write(t, "[advisories]\nmode = \"paranoid\"\n"); err == nil {
		t.Fatal("an unknown advisory mode was accepted")
	}
	if _, err := write(t, "[advisories]\nmax_exposure = 101\n"); err == nil {
		t.Fatal("an exposure limit above 100 was accepted")
	}
}

// TestShippedConfigCarriesTheAdvisorySection keeps the documented sample honest. A section that is
// described in the config file but rejected by the parser is a first-start failure for every operator
// who copies it.
func TestShippedConfigCarriesTheAdvisorySection(t *testing.T) {
	path := filepath.Join("..", "..", "..", "gedefense.toml")
	if _, err := os.Stat(path); err != nil {
		t.Skip("the shipped config is not part of this build context")
	}
	cfg, err := config.LoadConfig(path)
	if err != nil {
		t.Fatalf("the shipped gedefense.toml does not load: %v", err)
	}
	if !cfg.Advisories.Enabled || cfg.Advisories.Mode != config.AdvisoryModeReport {
		t.Fatalf("shipped advisories = %+v", cfg.Advisories)
	}
}

// TestKernelAdvisoryBlockerVetoesPromotionsOnly pins the boundary of the strict mode: it must veto a
// promotion and must never be the reason an already protecting host is degraded.
func TestKernelAdvisoryBlockerVetoesPromotionsOnly(t *testing.T) {
	exposed := KernelExposure{Verdict: KernelVerdictUnknown, Score: 82, Highest: "CVE-2026-99999"}
	strict := config.AdvisoryConfig{Enabled: true, Mode: config.AdvisoryModeStrict, MaxExposure: 80}
	report := config.AdvisoryConfig{Enabled: true, Mode: config.AdvisoryModeReport, MaxExposure: 80}

	if blocker := KernelAdvisoryBlocker("enforce", "degraded", strict, exposed); !strings.Contains(blocker, "strict limit") {
		t.Fatalf("strict mode did not veto a promotion: %q", blocker)
	}
	if blocker := KernelAdvisoryBlocker("canary", "degraded", strict, exposed); blocker == "" {
		t.Fatal("strict mode did not veto a promotion to canary")
	}
	// Evaluating the phase the platform is already in must never demote it.
	if blocker := KernelAdvisoryBlocker("enforce", "enforce", strict, exposed); blocker != "" {
		t.Fatalf("an enforcing host was demoted by an advisory: %q", blocker)
	}
	if blocker := KernelAdvisoryBlocker("enforce", "degraded", report, exposed); blocker != "" {
		t.Fatalf("report mode changed a release decision: %q", blocker)
	}
	if blocker := KernelAdvisoryBlocker("enforce", "degraded", strict, KernelExposure{Verdict: KernelVerdictUnaffected}); blocker != "" {
		t.Fatalf("an unaffected host was vetoed: %q", blocker)
	}
	if blocker := KernelAdvisoryBlocker("enforce", "degraded", strict, KernelExposure{Verdict: KernelVerdictVulnerable, Score: 40}); blocker != "" {
		t.Fatalf("an exposure below the limit was vetoed: %q", blocker)
	}
}

// TestKernelExposureNeverTreatsABlindSpotAsClosed is the lesson from the first live run on the
// production host: PrivateDevices hides /dev from the control plane, and the entry points that live
// there must be reported as unmeasured instead of absent.
func TestKernelExposureNeverTreatsABlindSpotAsClosed(t *testing.T) {
	source := newFakeExposureSource()
	source.files["/proc/sys/kernel/osrelease"] = "7.0.0-31-generic\n"
	source.files["/etc/os-release"] = "ID=ubuntu\nVERSION_CODENAME=noble\n"
	source.files["/usr/bin/docker"] = ""
	source.files["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	source.files["/proc/misc"] = " 10 tun\n232 kvm\n"
	source.dirs["/sys/bus/virtio/devices"] = []string{"virtio0"}
	exposure := evaluateKernelExposure(source, KernelAdvisories(), time.Unix(1_800_000_000, 0).UTC())
	joined := strings.Join(exposure.Unmeasured, ",")
	if !strings.Contains(joined, "tun-writable") || !strings.Contains(joined, "kvm-host") {
		t.Fatalf("unmeasured entry points = %v", exposure.Unmeasured)
	}
	// The measured entry points are all reachable here, so the reachability must be 100 rather than
	// diluted by the two the sandbox cannot see.
	if exposure.Reachability != 100 {
		t.Fatalf("reachability = %d, want 100 of the measured entry points", exposure.Reachability)
	}
	for _, precondition := range exposure.Preconditions {
		if precondition.ID == "tun-writable" && (precondition.Measured || precondition.Present) {
			t.Fatalf("a hidden device was reported as measured/present: %+v", precondition)
		}
	}
}

// TestClosingAnEntryPointMovesTheScore is the end-to-end claim of the mitigation path: the number the
// operator sees must change when a door is actually closed, and it must change for the advisory that
// needs that door.
func TestClosingAnEntryPointMovesTheScore(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	base := newFakeExposureSource()
	base.files["/proc/sys/kernel/osrelease"] = "7.0.0-31-generic\n"
	base.files["/etc/os-release"] = "ID=ubuntu\nVERSION_CODENAME=noble\n"
	base.files["/usr/bin/docker"] = ""
	base.modes["/dev/net/tun"] = 0o600
	base.dirs["/sys/bus/virtio/devices"] = []string{"virtio0"}

	open := newFakeExposureSource()
	open.files = map[string]string{}
	for key, value := range base.files {
		open.files[key] = value
	}
	open.modes = map[string]os.FileMode{}
	for key, value := range base.modes {
		open.modes[key] = value
	}
	open.dirs = base.dirs
	open.files["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	closed := newFakeExposureSource()
	closed.files = map[string]string{}
	for key, value := range base.files {
		closed.files[key] = value
	}
	closed.modes = base.modes
	closed.dirs = base.dirs
	closed.files["/proc/sys/kernel/unprivileged_userns_clone"] = "0\n"

	openExposure := evaluateKernelExposure(open, KernelAdvisories(), now)
	closedExposure := evaluateKernelExposure(closed, KernelAdvisories(), now)
	if closedExposure.Score >= openExposure.Score {
		t.Fatalf("closing the namespace door did not lower the score: open=%d closed=%d",
			openExposure.Score, closedExposure.Score)
	}
	if openExposure.Highest != "CVE-2026-99999" {
		t.Fatalf("highest advisory = %q", openExposure.Highest)
	}
	// The per-advisory reachability must be a statement about *this* advisory's doors: the packet
	// socket is open, the namespace door is what the score reacts to.
	var match KernelAdvisoryMatch
	for _, candidate := range openExposure.Advisories {
		if candidate.ID == "CVE-2026-99999" {
			match = candidate
		}
	}
	if match.Reachability <= 0 || match.Reachability >= 100 {
		t.Fatalf("the advisory reachability = %d, want a partial value", match.Reachability)
	}
	if len(match.EntryPoints) == 0 {
		t.Fatal("the advisory match carries no entry points")
	}
	if openExposure.Reachability <= 0 {
		t.Fatal("the global reachability was not measured")
	}
}

// TestKernelExposureCacheServesOneMeasurement proves the cache is what keeps the release gate from
// re-reading the file system on every evaluation, and that a refresh really re-measures.
func TestKernelExposureCacheServesOneMeasurement(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	reads := 0
	source := newFakeExposureSource()
	source.files["/proc/sys/kernel/osrelease"] = "6.1.190-1\n"
	source.files["/etc/os-release"] = "ID=debian\nVERSION_CODENAME=bookworm\n"
	cache := NewKernelExposureCache(func() time.Time { return now }, func() KernelExposureSource {
		reads++
		return source
	})
	first := cache.Current()
	second := cache.Current()
	if reads != 1 {
		t.Fatalf("cache re-read the host %d times", reads)
	}
	if first.Score != second.Score || first.Kernel.Release != second.Kernel.Release {
		t.Fatal("cache returned two different measurements")
	}
	now = now.Add(time.Minute)
	cache.Current()
	if reads != 2 {
		t.Fatalf("cache did not expire, reads = %d", reads)
	}
	cache.Refresh()
	if reads != 3 {
		t.Fatalf("refresh did not re-measure, reads = %d", reads)
	}
}
