// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeExposureSource is a synthetic host: every fact the engine reads is set explicitly, so a test
// states the host it means instead of depending on the machine that runs the suite.
type fakeExposureSource struct {
	files map[string]string
	dirs  map[string][]string
	modes map[string]os.FileMode
}

func newFakeExposureSource() *fakeExposureSource {
	return &fakeExposureSource{
		files: map[string]string{},
		dirs:  map[string][]string{},
		modes: map[string]os.FileMode{},
	}
}

func (f *fakeExposureSource) ReadFile(path string) ([]byte, error) {
	value, ok := f.files[path]
	if !ok {
		return nil, errors.New("no such file")
	}
	return []byte(value), nil
}

func (f *fakeExposureSource) ReadDir(path string) ([]string, error) {
	names, ok := f.dirs[path]
	if !ok {
		return nil, errors.New("no such directory")
	}
	return names, nil
}

func (f *fakeExposureSource) Exists(path string) bool {
	_, inFiles := f.files[path]
	if inFiles {
		return true
	}
	_, inModes := f.modes[path]
	return inModes
}

func (f *fakeExposureSource) Mode(path string) (os.FileMode, bool) {
	mode, ok := f.modes[path]
	return mode, ok
}

// TestParseKernelVersionStates covers the shapes the engine has to read without guessing: an Ubuntu
// build suffix, a Debian revision, a plain mainline version and input that must be rejected instead
// of defaulted to zero.
func TestParseKernelVersionStates(t *testing.T) {
	cases := []struct {
		raw      string
		major    int
		minor    int
		patch    int
		build    int
		hasBuild bool
		ok       bool
	}{
		{"7.0.0-31-generic", 7, 0, 0, 31, true, true},
		{"6.1.190-1", 6, 1, 190, 1, true, true},
		{"5.15.223", 5, 15, 223, 0, false, true},
		{"7.2.11-1", 7, 2, 11, 1, true, true},
		{"7.0.0-31-generic #31~24.04.1-Ubuntu SMP", 7, 0, 0, 31, true, true},
		{"", 0, 0, 0, 0, false, false},
		{"linux", 0, 0, 0, 0, false, false},
	}
	for _, tc := range cases {
		version, ok := parseKernelVersion(tc.raw)
		if ok != tc.ok {
			t.Fatalf("%q parsed=%v want %v", tc.raw, ok, tc.ok)
		}
		if !ok {
			continue
		}
		if version.Major != tc.major || version.Minor != tc.minor || version.Patch != tc.patch {
			t.Fatalf("%q -> %+v", tc.raw, version)
		}
		if version.Build != tc.build || version.HasBuild != tc.hasBuild {
			t.Fatalf("%q build -> %d/%v", tc.raw, version.Build, version.HasBuild)
		}
	}
}

func TestCompareKernelVersionAcrossBuilds(t *testing.T) {
	order := []string{"6.1.176-1", "6.1.190-1", "6.12.107-1", "6.12.113-1", "7.0.0", "7.0.0-31", "7.0.0-38", "7.3"}
	for index := 1; index < len(order); index++ {
		left, leftOK := parseKernelVersion(order[index-1])
		right, rightOK := parseKernelVersion(order[index])
		if !leftOK || !rightOK {
			t.Fatalf("unparsable fixture %q / %q", order[index-1], order[index])
		}
		if compareKernelVersion(left, right) >= 0 {
			t.Fatalf("%s should sort before %s", order[index-1], order[index])
		}
		if compareKernelVersion(right, left) <= 0 {
			t.Fatalf("%s should sort after %s", order[index], order[index-1])
		}
	}
}

// TestClassifyAdvisoryNeverInventsUnaffected pins the honesty rule: a distribution build without a
// published fixed version is unknown, never "safe", because distributions backport.
func TestClassifyAdvisoryNeverInventsUnaffected(t *testing.T) {
	advisory := KernelAdvisories()[0]
	if advisory.ID != "CVE-2026-99999" {
		t.Fatalf("catalogue order changed, first entry is %q", advisory.ID)
	}
	cases := []struct {
		name     string
		release  string
		channel  string
		expected KernelVerdict
		reason   string
	}{
		{"the fixed debian build is unaffected", "6.1.190-1", "debian-bookworm", KernelVerdictUnaffected, "at or above"},
		{"an older debian build is vulnerable", "6.1.176-1", "debian-bookworm", KernelVerdictVulnerable, "below"},
		{"ubuntu carries no fixed build yet", "7.0.0-31-generic", "ubuntu-noble", KernelVerdictUnknown, "backport cannot be excluded"},
		{"mainline above the fix is unaffected", "7.3.0-1", "mainline", KernelVerdictUnaffected, "mainline fix"},
		{"a build without suffix is not a fixed build", "7.2", "mainline", KernelVerdictUnknown, "backport cannot be excluded"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			match := classifyAdvisory(advisory, KernelIdentity{Release: tc.release, Channel: tc.channel})
			if match.Verdict != tc.expected {
				t.Fatalf("verdict = %q want %q (%s)", match.Verdict, tc.expected, match.Reason)
			}
			if !strings.Contains(match.Reason, tc.reason) {
				t.Fatalf("reason %q does not name %q", match.Reason, tc.reason)
			}
		})
	}
	if _, ok := parseKernelVersion("7.2"); !ok {
		t.Fatal("the fixture for a two-component version is not parsable")
	}
}

// TestCVE202698432Classification pins the version statements for the TCP UAF: the Ubuntu HWE
// build that the vendor has marked unfixed is vulnerable; a build above that bound is unknown, not
// safe; the mainline and Debian fixed builds are unaffected.
func TestCVE202698432Classification(t *testing.T) {
	var advisory KernelAdvisory
	for _, candidate := range KernelAdvisories() {
		if candidate.ID == "CVE-2026-98432" {
			advisory = candidate
		}
	}
	if advisory.ID == "" {
		t.Fatal("CVE-2026-98432 is not in the advisory catalogue")
	}
	cases := []struct {
		name     string
		release  string
		channel  string
		expected KernelVerdict
		reason   string
	}{
		{"ubuntu HWE build marked unfixed", "7.0.0-38-generic", "ubuntu-noble", KernelVerdictVulnerable, "at or below"},
		{"ubuntu HWE last bounded build", "7.0.0-42-generic", "ubuntu-noble", KernelVerdictVulnerable, "at or below"},
		{"above the vendor bound is not declared safe", "7.0.0-43-generic", "ubuntu-noble", KernelVerdictUnknown, "backport cannot be excluded"},
		{"mainline fix release", "7.3.0-1", "mainline", KernelVerdictUnaffected, "mainline fix"},
		{"debian trixie fixed build", "6.12.113-1", "debian-trixie", KernelVerdictUnaffected, "at or above"},
		{"debian trixie previous build", "6.12.112-1", "debian-trixie", KernelVerdictVulnerable, "below"},
		{"debian bookworm backport", "6.1.190-1", "debian-bookworm", KernelVerdictUnaffected, "at or above"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			match := classifyAdvisory(advisory, KernelIdentity{Release: tc.release, Channel: tc.channel})
			if match.Verdict != tc.expected {
				t.Fatalf("verdict = %q want %q (%s)", match.Verdict, tc.expected, match.Reason)
			}
			if !strings.Contains(match.Reason, tc.reason) {
				t.Fatalf("reason %q does not name %q", match.Reason, tc.reason)
			}
		})
	}
}

// TestMPTCPAndTCPListenerProbes proves the two new entry points are measured only from facts the
// process can actually read. Missing proc files stay unmeasured, never "closed".
func TestMPTCPAndTCPListenerProbes(t *testing.T) {
	source := newFakeExposureSource()
	source.files["/proc/sys/net/mptcp/enabled"] = "1\n"
	source.files["/proc/net/tcp"] = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 222 1 0 100 0 0 10 0\n" +
		"   3: 0200007F:1F92 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 444 1 0 100 0 0 10 0\n" +
		"   2: 0100007F:1F91 0100007F:9000 08 00000000:00000000 00:00000000 00000000     0        0 333 1 0 100 0 0 10 0\n"
	byID := map[string]KernelPrecondition{}
	for _, precondition := range readKernelPreconditions(source) {
		byID[precondition.ID] = precondition
	}
	if p := byID["mptcp-enabled"]; !p.Measured || !p.Present {
		t.Fatalf("mptcp-enabled = %+v, want measured and present", p)
	}
	if p := byID["tcp-listener"]; !p.Measured || !p.Present || !strings.Contains(p.Evidence, "3 IPv4 TCP listener") {
		t.Fatalf("tcp-listener = %+v, want three listeners", p)
	}
	if p := byID["tcp-listener"]; !strings.Contains(p.Evidence, "1 bound beyond loopback") {
		t.Fatalf("tcp-listener loopback split = %q", p.Evidence)
	}

	source.files["/proc/sys/net/mptcp/enabled"] = "0\n"
	source.files["/proc/net/tcp"] = "  sl  local_address rem_address   st\n" +
		"   0: 0100007F:1F91 0100007F:9000 08 00000000:00000000 00:00000000 00000000     0        0 333 1 0 100 0 0 10 0\n"
	byID = map[string]KernelPrecondition{}
	for _, precondition := range readKernelPreconditions(source) {
		byID[precondition.ID] = precondition
	}
	if p := byID["mptcp-enabled"]; !p.Measured || p.Present {
		t.Fatalf("disabled MPTCP = %+v, want measured and absent", p)
	}
	if p := byID["tcp-listener"]; !p.Measured || p.Present {
		t.Fatalf("non-listening TCP table = %+v, want measured and absent", p)
	}

	unreadable := newFakeExposureSource()
	byID = map[string]KernelPrecondition{}
	for _, precondition := range readKernelPreconditions(unreadable) {
		byID[precondition.ID] = precondition
	}
	if p := byID["mptcp-enabled"]; p.Measured || p.Present {
		t.Fatalf("unreadable MPTCP became a measurement: %+v", p)
	}
	if p := byID["tcp-listener"]; p.Measured || p.Present {
		t.Fatalf("unreadable TCP table became a measurement: %+v", p)
	}
}

// TestExposureOnServerLikeUbuntuHost is the end-to-end case that matters for the production host:
// Ubuntu 24.04 HWE 7.0.0-38, MPTCP enabled, at least one TCP listener. It must produce a vulnerable
// verdict and a high exposure score, while naming the limitation that no MPTCP listener was proven.
func TestExposureOnServerLikeUbuntuHost(t *testing.T) {
	source := newFakeExposureSource()
	source.files["/proc/sys/kernel/osrelease"] = "7.0.0-38-generic\n"
	source.files["/etc/os-release"] = "ID=ubuntu\nVERSION_CODENAME=noble\nVERSION_ID=\"24.04\"\n"
	source.files["/proc/sys/net/mptcp/enabled"] = "1\n"
	source.files["/proc/net/tcp"] = "  sl  local_address rem_address   st\n" +
		"   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 0 100 0 0 10 0\n"
	exposure := evaluateKernelExposure(source, KernelAdvisories(), time.Unix(1_800_000_000, 0).UTC())
	if exposure.Verdict != KernelVerdictVulnerable {
		t.Fatalf("verdict = %q (%s)", exposure.Verdict, exposure.UnknownReason)
	}
	var match KernelAdvisoryMatch
	for _, candidate := range exposure.Advisories {
		if candidate.ID == "CVE-2026-98432" {
			match = candidate
		}
	}
	if match.Verdict != KernelVerdictVulnerable {
		t.Fatalf("CVE verdict = %q (%s)", match.Verdict, match.Reason)
	}
	if match.Reachability != 100 {
		t.Fatalf("CVE reachability = %d, want 100", match.Reachability)
	}
	if exposure.Score != 100 || exposure.Grade != "EXPOSED" {
		t.Fatalf("exposure score=%d grade=%s, want 100/EXPOSED", exposure.Score, exposure.Grade)
	}
	if !strings.Contains(match.Detects, "cannot detect the internal request-socket race") {
		t.Fatalf("detection limit not stated: %q", match.Detects)
	}
}

func TestKernelReachabilityIsWeighted(t *testing.T) {
	none := readKernelPreconditions(newFakeExposureSource())
	for _, precondition := range none {
		if precondition.Present {
			t.Fatalf("an empty host reported %s as reachable", precondition.ID)
		}
	}
	if reach := kernelReachability(none); reach != 0 {
		t.Fatalf("empty host reachability = %d", reach)
	}
	source := newFakeExposureSource()
	source.files["/usr/bin/docker"] = ""
	source.modes["/dev/net/tun"] = 0o666
	source.files["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	source.dirs["/sys/bus/virtio/devices"] = []string{"virtio0"}
	source.modes["/dev/kvm"] = 0o660
	all := readKernelPreconditions(source)
	if reach := kernelReachability(all); reach != 100 {
		t.Fatalf("fully reachable host = %d, want 100", reach)
	}
	// Disabling the user namespace removes only its share, it does not zero the measurement.
	source.files["/proc/sys/kernel/unprivileged_userns_clone"] = "0\n"
	partial := readKernelReachability(t, source)
	if partial <= 0 || partial >= 100 {
		t.Fatalf("partial reachability = %d, want a value between 1 and 99", partial)
	}
}

func readKernelReachability(t *testing.T, source *fakeExposureSource) int {
	t.Helper()
	return kernelReachability(readKernelPreconditions(source))
}

// TestScoreKernelExposureModulatesAndCaps pins the two scoring rules that keep the number honest:
// reachability modulates instead of gating, and an unknown verdict never scores better than a known
// one at the same reachability.
func TestScoreKernelExposureModulatesAndCaps(t *testing.T) {
	if score := scoreKernelExposure(KernelVerdictUnaffected, "critical", 100); score != 0 {
		t.Fatalf("an unaffected host scored %d", score)
	}
	if score := scoreKernelExposure(KernelVerdictVulnerable, "critical", 100); score != 100 {
		t.Fatalf("fully reachable critical = %d, want 100", score)
	}
	if score := scoreKernelExposure(KernelVerdictVulnerable, "critical", 0); score != 40 {
		t.Fatalf("unreachable critical = %d, want the 40%% floor", score)
	}
	vulnerable := scoreKernelExposure(KernelVerdictVulnerable, "critical", 50)
	unknown := scoreKernelExposure(KernelVerdictUnknown, "critical", 50)
	if unknown > vulnerable {
		t.Fatalf("unknown (%d) scored better than vulnerable (%d)", unknown, vulnerable)
	}
	if capped := scoreKernelExposure(KernelVerdictUnknown, "critical", 100); capped != kernelSeverityBase("critical") {
		t.Fatalf("unknown at full reachability = %d, want the severity base %d", capped, kernelSeverityBase("critical"))
	}
}

// TestEvaluateKernelExposureOnTwoHosts states the two cases an operator has to be able to tell
// apart: a patched, closed host and an unpatchable, wide-open one.
func TestEvaluateKernelExposureOnTwoHosts(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()

	closed := newFakeExposureSource()
	closed.files["/proc/sys/kernel/osrelease"] = "6.1.190-1\n"
	closed.files["/etc/os-release"] = "ID=debian\nVERSION_CODENAME=bookworm\nVERSION_ID=\"12\"\n"
	closed.modes["/dev/net/tun"] = 0o600
	closed.files["/proc/sys/kernel/unprivileged_userns_clone"] = "0\n"
	exposure := evaluateKernelExposure(closed, KernelAdvisories(), now)
	if exposure.Verdict != KernelVerdictUnaffected || exposure.Score != 0 || exposure.Grade != "HARDENED" {
		t.Fatalf("closed host = %s/%d/%s (%s)", exposure.Verdict, exposure.Score, exposure.Grade, exposure.UnknownReason)
	}
	if exposure.Kernel.Channel != "debian-bookworm" {
		t.Fatalf("channel = %q", exposure.Kernel.Channel)
	}

	open := newFakeExposureSource()
	// Above the vendor's last known-unfixed Ubuntu HWE build: still below the mainline fix,
	// so the honest verdict is unknown - not "safe". The 7.0.0-38 case is covered separately.
	open.files["/proc/sys/kernel/osrelease"] = "7.0.0-43-generic\n"
	open.files["/etc/os-release"] = "ID=ubuntu\nVERSION_CODENAME=noble\nVERSION_ID=\"24.04\"\n"
	open.modes["/dev/net/tun"] = 0o666
	open.files["/proc/sys/kernel/unprivileged_userns_clone"] = "1\n"
	open.files["/usr/bin/docker"] = ""
	open.dirs["/sys/bus/virtio/devices"] = []string{"virtio0", "virtio1"}
	open.modes["/dev/kvm"] = 0o660
	exposure = evaluateKernelExposure(open, KernelAdvisories(), now)
	if exposure.Verdict != KernelVerdictUnknown {
		t.Fatalf("unpatched-channel verdict = %q", exposure.Verdict)
	}
	if exposure.Score < 80 || exposure.Grade != "EXPOSED" {
		t.Fatalf("wide-open host scored %d/%s", exposure.Score, exposure.Grade)
	}
	if exposure.Reachability != 100 {
		t.Fatalf("reachability = %d", exposure.Reachability)
	}
	if exposure.UnknownReason == "" || !strings.Contains(exposure.UnknownReason, "CVE-2026-99999") {
		t.Fatalf("unknown reason does not name the advisory: %q", exposure.UnknownReason)
	}
	// The recommendation must be the action that closes the widest door, not a generic "update".
	if !strings.Contains(exposure.Recommendation, "cell") {
		t.Fatalf("recommendation = %q", exposure.Recommendation)
	}
}

// TestKernelAdvisoryCatalogueIsComplete refuses a catalogue entry that cannot be acted on: every
// entry point must be measurable, every mitigation must name a tradeoff, and the guard commit must be
// a real reference. This is what makes "add another CVE" a data edit with a gate instead of prose.
func TestKernelAdvisoryCatalogueIsComplete(t *testing.T) {
	known := map[string]bool{}
	for _, entry := range kernelPreconditionCatalogue() {
		known[entry.ID] = true
	}
	seen := map[string]bool{}
	for _, advisory := range KernelAdvisories() {
		if advisory.ID == "" || seen[advisory.ID] {
			t.Fatalf("duplicate or empty advisory id %q", advisory.ID)
		}
		seen[advisory.ID] = true
		if advisory.Title == "" || advisory.Class == "" {
			t.Fatalf("%s lacks a title or class", advisory.ID)
		}
		switch advisory.Severity {
		case "critical", "high", "medium", "low":
		default:
			t.Fatalf("%s has an unknown severity %q", advisory.ID, advisory.Severity)
		}
		if len(advisory.GuardCommit) < 12 || len(advisory.Reference) == 0 {
			t.Fatalf("%s has no verifiable guard commit or reference", advisory.ID)
		}
		if len(advisory.EntryPoints) == 0 {
			t.Fatalf("%s names no entry point", advisory.ID)
		}
		for _, entryPoint := range advisory.EntryPoints {
			if !known[entryPoint] {
				t.Fatalf("%s names the unmeasurable entry point %q", advisory.ID, entryPoint)
			}
		}
		for channel, bound := range advisory.DistroVulnerableThrough {
			boundVersion, boundOK := parseKernelVersion(bound)
			if !boundOK {
				t.Fatalf("%s has an unparsable known-vulnerable bound %q for %s", advisory.ID, bound, channel)
			}
			if fixed, exists := advisory.DistroFix[channel]; exists {
				fixedVersion, fixedOK := parseKernelVersion(fixed)
				if !fixedOK {
					t.Fatalf("%s has an unparsable fixed version %q for %s", advisory.ID, fixed, channel)
				}
				if compareKernelVersion(boundVersion, fixedVersion) >= 0 {
					t.Fatalf("%s marks %s as unfixed through %s but also as fixed in %s", advisory.ID, channel, bound, fixed)
				}
			}
		}
		if len(advisory.Mitigations) == 0 {
			t.Fatalf("%s has no mitigation", advisory.ID)
		}
		for _, mitigation := range advisory.Mitigations {
			if mitigation.Command == "" || mitigation.Tradeoff == "" {
				t.Fatalf("%s mitigation for %q lacks a command or tradeoff", advisory.ID, mitigation.Precondition)
			}
		}
		if advisory.Detects == "" {
			t.Fatalf("%s does not state what GeDefense can see of it", advisory.ID)
		}
	}
	if ids := sortedAdvisoryIDs(KernelAdvisories()); len(ids) != len(seen) {
		t.Fatalf("catalogue listing is inconsistent: %v", ids)
	}
}
