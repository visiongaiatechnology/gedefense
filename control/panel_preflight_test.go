//go:build linux

// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The panel preflight tests describe a host inside a temporary directory. No
// test reads or writes a real /etc path: every fixture lives below t.TempDir().

func panelPreflightTestWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func panelPreflightTestSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(link), err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func panelPreflightTestFindings(report panelPreflightReport, kind string) []panelPreflightFinding {
	findings := make([]panelPreflightFinding, 0, len(report.Findings))
	for _, finding := range report.Findings {
		if finding.Kind == kind {
			findings = append(findings, finding)
		}
	}
	return findings
}

// panelPreflightNoWaitHTTPDScript is the aaPanel/Ubuntu-style stop path: it kills
// the server and removes the PID file without waiting for the listening socket.
const panelPreflightNoWaitHTTPDScript = `#!/bin/sh
### BEGIN INIT INFO
# Provides:          httpd
### END INIT INFO
set -e
NAME=httpd
case "$1" in
  start)
        /www/server/apache/bin/apachectl start
        ;;
  stop)
        if [ -f /www/server/apache/logs/httpd.pid ]; then
                kill -9 "$(cat /www/server/apache/logs/httpd.pid)"
                rm -f /www/server/apache/logs/httpd.pid
        fi
        ;;
  restart|reload)
        $0 stop
        $0 start
        ;;
  *)
        echo "Usage: $0 {start|stop|restart}" >&2
        exit 3
        ;;
esac
exit 0
`

// panelPreflightWaitingHTTPDScript is the same stop path with a bounded wait: a
// liveness probe loop on the PID plus sleeps, which is exactly what the
// heuristic must accept.
const panelPreflightWaitingHTTPDScript = `#!/bin/sh
case "$1" in
  stop)
        pidfile=/www/server/apache/logs/httpd.pid
        if [ -f "$pidfile" ]; then
                kill -15 "$(cat "$pidfile")" 2>/dev/null || true
                count=0
                while [ "$count" -lt 50 ] && kill -0 "$(cat "$pidfile")" 2>/dev/null; do
                        sleep 0.1
                        count=$((count + 1))
                done
        fi
        ;;
esac
`

func TestPanelPreflightAABootConflict(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/bt"), "#!/bin/sh\n")
	// update-rc.d creates these links; the preflight only matches the rc2.d name.
	panelPreflightTestSymlink(t, "../init.d/bt", panelPreflightJoin(root, "etc/rc2.d/S01bt"))
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/systemd/system/btpanel.service"), "[Unit]\nDescription=aaPanel\n")
	panelPreflightTestSymlink(t, "../../btpanel.service",
		panelPreflightJoin(root, "etc/systemd/system/multi-user.target.wants/btpanel.service"))

	report := panelPreflightAt(root)
	conflicts := panelPreflightTestFindings(report, panelPreflightFindingUnitConflict)
	if len(conflicts) != 1 {
		t.Fatalf("expected one unit conflict, got %d: %+v", len(conflicts), report.Findings)
	}
	conflict := conflicts[0]
	if conflict.Severity != "warning" {
		t.Fatalf("unit conflict severity=%q, want warning", conflict.Severity)
	}
	if conflict.Target != "bt" {
		t.Fatalf("unit conflict target=%q, want bt", conflict.Target)
	}
	if !strings.Contains(conflict.Message, panelPreflightFixUnitConflict) {
		t.Fatalf("unit conflict does not name the canonical fix: %q", conflict.Message)
	}
	if !strings.Contains(conflict.Message, "btpanel.service") {
		t.Fatalf("unit conflict does not name the systemd side: %q", conflict.Message)
	}
	if report.RC2BootScript != "S01bt" {
		t.Fatalf("rc2 boot script=%q, want S01bt", report.RC2BootScript)
	}

	// Only one of the two boot paths is not a double boot and must stay quiet.
	rc2Only := t.TempDir()
	panelPreflightTestSymlink(t, "../init.d/bt", panelPreflightJoin(rc2Only, "etc/rc2.d/S01bt"))
	if conflicts := panelPreflightTestFindings(panelPreflightAt(rc2Only), panelPreflightFindingUnitConflict); len(conflicts) != 0 {
		t.Fatalf("a host with only the SysV link reported a conflict: %+v", conflicts)
	}
	unitOnly := t.TempDir()
	panelPreflightTestSymlink(t, "../../btpanel.service",
		panelPreflightJoin(unitOnly, "etc/systemd/system/multi-user.target.wants/btpanel.service"))
	if conflicts := panelPreflightTestFindings(panelPreflightAt(unitOnly), panelPreflightFindingUnitConflict); len(conflicts) != 0 {
		t.Fatalf("a host with only the systemd unit reported a conflict: %+v", conflicts)
	}
}

// TestPanelPreflightRCBootScriptName pins the name match: the rc2.d entry is a
// boot link for "bt" only when it really is an S<digits>bt start link.
func TestPanelPreflightRCBootScriptName(t *testing.T) {
	t.Parallel()
	cases := map[string]bool{
		"S01bt":      true,
		"S50bt":      true,
		"Sbt":        true,
		"S01btpanel": false,
		"K01bt":      false,
		"S01bt-old":  false,
		"S01nginx":   false,
		"bt":         false,
		"S01b":       false,
		"S-a-bt":     false,
	}
	for name, want := range cases {
		if got := panelPreflightRCBootScript(name); got != want {
			t.Errorf("panelPreflightRCBootScript(%q)=%t, want %t", name, got, want)
		}
	}
}

func TestPanelPreflightHTTPDStopRace(t *testing.T) {
	t.Parallel()

	t.Run("stop without wait is reported", func(t *testing.T) {
		root := t.TempDir()
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"), panelPreflightNoWaitHTTPDScript)
		report := panelPreflightAt(root)
		findings := panelPreflightTestFindings(report, panelPreflightFindingHTTPDStopRace)
		if len(findings) != 1 {
			t.Fatalf("expected one stop-race finding, got %d: %+v", len(findings), report.Findings)
		}
		finding := findings[0]
		if finding.Severity != "warning" {
			t.Fatalf("stop-race severity=%q, want warning", finding.Severity)
		}
		if finding.Target != panelPreflightJoin(root, "etc/init.d/httpd") {
			t.Fatalf("stop-race target=%q", finding.Target)
		}
		for _, anchor := range []string{"unattended-upgrade", "needrestart", "address already in use"} {
			if !strings.Contains(finding.Message, anchor) {
				t.Fatalf("stop-race message misses %q: %q", anchor, finding.Message)
			}
		}
	})

	t.Run("stop with bounded wait is quiet", func(t *testing.T) {
		root := t.TempDir()
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"), panelPreflightWaitingHTTPDScript)
		report := panelPreflightAt(root)
		if findings := panelPreflightTestFindings(report, panelPreflightFindingHTTPDStopRace); len(findings) != 0 {
			t.Fatalf("a waiting stop path was reported: %+v", findings)
		}
	})

	t.Run("same line stop arm is reported", func(t *testing.T) {
		root := t.TempDir()
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"),
			"#!/bin/sh\ncase \"$1\" in\n  \"stop\") kill -TERM \"$(cat /run/httpd.pid)\" ;;\nesac\n")
		if findings := panelPreflightTestFindings(panelPreflightAt(root), panelPreflightFindingHTTPDStopRace); len(findings) != 1 {
			t.Fatalf("one-line stop arm was not reported: %+v", findings)
		}
	})

	t.Run("foreign scripts are quiet", func(t *testing.T) {
		// A script without a stop case arm, a plain text file, a stop arm without a
		// stop action and a delegation to the service manager (which waits for the
		// unit job) are all "not a race" and must stay quiet.
		for name, content := range map[string]string{
			"nginx style without stop arm": "#!/bin/sh\ncase \"$1\" in\n  start) /usr/sbin/nginx ;;\n  restart) /usr/sbin/nginx -s reload ;;\nesac\n",
			"plain text":                   "this is not an init script\n",
			"stop arm without stop action": "#!/bin/sh\ncase \"$1\" in\n  stop) echo stopping ;;\nesac\n",
			"systemd delegated stop":       "#!/bin/sh\ncase \"$1\" in\n  stop) systemctl stop httpd ;;\nesac\n",
			"function definition":          "#!/bin/sh\nstop () {\n  kill -9 \"$(cat /run/httpd.pid)\"\n}\n",
		} {
			root := t.TempDir()
			panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"), content)
			if findings := panelPreflightTestFindings(panelPreflightAt(root), panelPreflightFindingHTTPDStopRace); len(findings) != 0 {
				t.Fatalf("%s: false stop-race finding: %+v", name, findings)
			}
		}
		root := t.TempDir()
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/other"), panelPreflightNoWaitHTTPDScript)
		if findings := panelPreflightTestFindings(panelPreflightAt(root), panelPreflightFindingHTTPDStopRace); len(findings) != 0 {
			t.Fatalf("a missing /etc/init.d/httpd was reported: %+v", findings)
		}
	})

	t.Run("symlinked script is not read", func(t *testing.T) {
		root := t.TempDir()
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "opt/httpd-real"), panelPreflightNoWaitHTTPDScript)
		panelPreflightTestSymlink(t, "../../opt/httpd-real", panelPreflightJoin(root, "etc/init.d/httpd"))
		if findings := panelPreflightTestFindings(panelPreflightAt(root), panelPreflightFindingHTTPDStopRace); len(findings) != 0 {
			t.Fatalf("a symlinked init script was read: %+v", findings)
		}
	})

	t.Run("oversized script is not read", func(t *testing.T) {
		root := t.TempDir()
		padded := panelPreflightNoWaitHTTPDScript + strings.Repeat("# padding\n", panelHTTPDMaxScriptBytes/8)
		panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"), padded)
		if info, err := os.Lstat(panelPreflightJoin(root, "etc/init.d/httpd")); err != nil || info.Size() <= panelHTTPDMaxScriptBytes {
			t.Fatalf("fixture is not oversized: size=%d err=%v", info.Size(), err)
		}
		if findings := panelPreflightTestFindings(panelPreflightAt(root), panelPreflightFindingHTTPDStopRace); len(findings) != 0 {
			t.Fatalf("an oversized init script was read: %+v", findings)
		}
	})
}

func TestPanelPreflightDetectsPanels(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for _, path := range []string{
		"www/server/panel",
		"usr/local/psa",
		"usr/local/cpanel",
		"usr/local/directadmin",
		"usr/local/hestia",
		"usr/local/CyberCP",
		"home/clp",
		"opt/keyhelp",
		"usr/local/ispconfig",
	} {
		if err := os.MkdirAll(panelPreflightJoin(root, path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", path, err)
		}
	}
	report := panelPreflightAt(root)
	if len(report.Panels) != len(panelPreflightPanels) {
		t.Fatalf("detected panels=%v, want all %d", report.Panels, len(panelPreflightPanels))
	}
	detected := panelPreflightTestFindings(report, panelPreflightFindingDetected)
	if len(detected) != len(panelPreflightPanels) {
		t.Fatalf("detected findings=%d, want %d", len(detected), len(panelPreflightPanels))
	}
	for _, finding := range detected {
		if finding.Severity != "info" {
			t.Fatalf("panel detection severity=%q, want info", finding.Severity)
		}
		// The detection is host context: it must never claim or grant a web root.
		if strings.Contains(finding.Message, "webroot") || strings.Contains(finding.Message, "vhost") {
			t.Fatalf("panel detection mentions a web root: %q", finding.Message)
		}
	}
	// A detected panel alone is not operator attention.
	if err := report.operatorAttention(); err != nil {
		t.Fatalf("panel detection alone required operator attention: %v", err)
	}
	// The second Plesk root is the same panel, not a second finding.
	pleskOnly := t.TempDir()
	if err := os.MkdirAll(panelPreflightJoin(pleskOnly, "opt/psa"), 0o755); err != nil {
		t.Fatalf("mkdir opt/psa: %v", err)
	}
	if panels := panelPreflightAt(pleskOnly).Panels; len(panels) != 1 || panels[0] != "Plesk" {
		t.Fatalf("alternate Plesk root panels=%v", panels)
	}
}

// TestPanelPreflightNoFalseAlarms keeps the diagnostic quiet on a host that has
// neither a conflict nor a stop race, and on files that merely look similar.
func TestPanelPreflightNoFalseAlarms(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/rc2.d/S20nginx"), "#!/bin/sh\n")
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/httpd"), "#!/bin/sh\necho httpd placeholder\n")
	// A panel path as a plain file (not a directory) and a similarly named
	// neighbour directory are not a panel installation.
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "opt/keyhelp"), "not a panel directory\n")
	if err := os.MkdirAll(panelPreflightJoin(root, "usr/local/psa-backup"), 0o755); err != nil {
		t.Fatalf("mkdir psa-backup: %v", err)
	}
	if err := os.MkdirAll(panelPreflightJoin(root, "www/server/other"), 0o755); err != nil {
		t.Fatalf("mkdir www/server/other: %v", err)
	}
	report := panelPreflightAt(root)
	if len(report.Findings) != 0 {
		t.Fatalf("quiet host reported findings: %+v", report.Findings)
	}
	if len(report.Panels) != 0 {
		t.Fatalf("quiet host detected panels: %v", report.Panels)
	}
}

func TestPanelPreflightNotifierDeduplicatesAndStaysBounded(t *testing.T) {
	t.Parallel()
	notifier := newPanelPreflightNotifier()
	now := time.Unix(1_800_000_000, 0).UTC()
	notifier.now = func() time.Time { return now }
	emitted := make([]Event, 0, 4)
	emit := func(event Event) { emitted = append(emitted, event) }
	finding := panelPreflightFinding{
		Kind: panelPreflightFindingUnitConflict, Severity: "warning", Target: "bt", Message: "aaPanel is enabled twice",
	}
	if got := notifier.announce([]panelPreflightFinding{finding}, emit); got != 1 {
		t.Fatalf("first announce emitted %d events, want 1", got)
	}
	if len(emitted) != 1 {
		t.Fatalf("first announce delivered %d events, want 1", len(emitted))
	}
	if emitted[0].Kind != panelPreflightFindingUnitConflict || emitted[0].Source != panelPreflightSource ||
		emitted[0].Severity != "warning" || emitted[0].Target != "bt" {
		t.Fatalf("event contract drifted: %+v", emitted[0])
	}
	if got := notifier.announce([]panelPreflightFinding{finding}, emit); got != 0 || len(emitted) != 1 {
		t.Fatalf("a repeated finding was re-emitted inside the cooldown: emitted=%d delivered=%d", got, len(emitted))
	}
	now = now.Add(panelPreflightEventCooldown + time.Second)
	if got := notifier.announce([]panelPreflightFinding{finding}, emit); got != 1 || len(emitted) != 2 {
		t.Fatalf("the finding was not re-emitted after the cooldown: emitted=%d delivered=%d", got, len(emitted))
	}
	// Distinct fingerprints are capped: a changing host layout cannot grow the map.
	distinct := make([]panelPreflightFinding, 0, panelPreflightMaxEventKeys*2)
	for index := 0; index < panelPreflightMaxEventKeys*2; index++ {
		distinct = append(distinct, panelPreflightFinding{
			Kind: panelPreflightFindingDetected, Severity: "info", Target: fmt.Sprintf("panel-%d", index),
		})
	}
	notifier.announce(distinct, emit)
	notifier.mu.Lock()
	tracked := len(notifier.seen)
	notifier.mu.Unlock()
	if tracked > panelPreflightMaxEventKeys {
		t.Fatalf("notifier tracks %d keys, want at most %d", tracked, panelPreflightMaxEventKeys)
	}
}

func TestPanelPreflightProbeReportsOperatorAttention(t *testing.T) {
	t.Parallel()
	// A double-booted aaPanel is an operator decision: the probe must return the
	// warning (which the self-check shows as operator attention) and record event
	// evidence for it.
	root := t.TempDir()
	panelPreflightTestWriteFile(t, panelPreflightJoin(root, "etc/init.d/bt"), "#!/bin/sh\n")
	panelPreflightTestSymlink(t, "../init.d/bt", panelPreflightJoin(root, "etc/rc2.d/S01bt"))
	panelPreflightTestSymlink(t, "../../btpanel.service",
		panelPreflightJoin(root, "etc/systemd/system/multi-user.target.wants/btpanel.service"))
	state := NewState("panel-preflight-test", defaultConfig())
	if err := panelPreflightProbeAt(root, state); err == nil {
		t.Fatal("a double-booted aaPanel did not require operator attention")
	} else if !strings.Contains(err.Error(), panelPreflightFixUnitConflict) {
		t.Fatalf("the probe verdict does not name the canonical fix: %v", err)
	}
	recorded := false
	for _, event := range state.Snapshot().Events {
		if event.Kind == panelPreflightFindingUnitConflict && event.Source == panelPreflightSource {
			recorded = true
			break
		}
	}
	if !recorded {
		t.Fatalf("the probe reported no %s event: %+v", panelPreflightFindingUnitConflict, state.Snapshot().Events)
	}

	// A quiet host and a panel-only host are not operator attention.
	if err := panelPreflightProbeAt(t.TempDir(), nil); err != nil {
		t.Fatalf("an empty host required operator attention: %v", err)
	}
	panelOnly := t.TempDir()
	if err := os.MkdirAll(panelPreflightJoin(panelOnly, "www/server/panel"), 0o755); err != nil {
		t.Fatalf("mkdir aaPanel root: %v", err)
	}
	if err := panelPreflightProbeAt(panelOnly, nil); err != nil {
		t.Fatalf("a detected panel alone required operator attention: %v", err)
	}
}

// TestPanelPreflightStartupModuleContract pins requirement 2: a non-blocking,
// continuous, heal-less module in the startup self-check.
func TestPanelPreflightStartupModuleContract(t *testing.T) {
	t.Parallel()
	module, ok := modulesByName(newStartupModules(StartupDeps{State: NewState("test", defaultConfig())}))["panel_preflight"]
	if !ok {
		t.Fatal("panel_preflight module is missing from the startup self-check")
	}
	if module.blocking {
		t.Fatal("panel_preflight blocks the protection; a panel layout is host context, not a protection module")
	}
	if !module.continuous {
		t.Fatal("panel_preflight is not continuous; a condition that appears after startup would stay invisible")
	}
	if module.heal != nil {
		t.Fatal("panel_preflight has an automatic repair; a panel's boot layout is the administrator's decision")
	}
	if module.description == "" {
		t.Fatal("panel_preflight has no operator-facing description")
	}
}

func TestPanelPreflightTitanUntrustedOwnerDiagnostic(t *testing.T) {
	root := t.TempDir()
	candidate := panelPreflightJoin(root, "www/server/redis/src/redis-server")
	if report := panelPreflightAtMode(root, TitanExecModeUntrusted); len(panelPreflightTestFindings(report, panelPreflightFindingTitanOwner)) != 0 {
		t.Fatal("absent panel binary produced a Titan owner finding")
	}
	if err := os.MkdirAll(filepath.Dir(candidate), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(candidate, []byte("panel-bin"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(candidate, 0o777); err != nil {
		t.Fatal(err)
	}
	report := panelPreflightAtMode(root, TitanExecModeUntrusted)
	findings := panelPreflightTestFindings(report, panelPreflightFindingTitanOwner)
	if len(findings) != 1 || !strings.Contains(findings[0].Message, "allow_paths") {
		t.Fatalf("world-writable panel binary was not diagnosed with the operator fix: %+v", findings)
	}
	// The same writable binary is not a finding outside UNTRUSTED mode.
	if findings := panelPreflightTestFindings(panelPreflightAtMode(root, ""), panelPreflightFindingTitanOwner); len(findings) != 0 {
		t.Fatalf("non-untrusted mode emitted a Titan owner finding: %+v", findings)
	}
	// Symlinked candidates are never followed.
	if err := os.Remove(candidate); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/bin/true", candidate); err != nil {
		t.Fatal(err)
	}
	if findings := panelPreflightTestFindings(panelPreflightAtMode(root, TitanExecModeUntrusted), panelPreflightFindingTitanOwner); len(findings) != 0 {
		t.Fatalf("symlinked panel binary was diagnosed instead of skipped: %+v", findings)
	}
}
