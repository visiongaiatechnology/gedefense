// STATUS: DIAMANT VGT SUPREME
package main

// AP2 (2026-12-09): regression tests for verified hosting-panel maintenance
// chains. Only XDR.RANSOM_RENAME_STORM may release a verified panel process;
// entropy/memfd and non-root/webroot shapes stay fail-closed.

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func withPanelMaintenanceProbe(t *testing.T, reason string, exempt bool) {
	t.Helper()
	previous := panelMaintenanceProbe
	panelMaintenanceProbe = func(int) (string, bool) { return reason, exempt }
	t.Cleanup(func() { panelMaintenanceProbe = previous })
}

func panelProcFixture(unit string, euid uint32, comm, exe string) maintenanceProc {
	return maintenanceProc{
		PID: 4242, PPID: 1, Comm: comm, EUID: euid, Exe: exe,
		CgroupUnit: unit, CgroupPath: "/system.slice/" + unit, PanelVerified: true,
	}
}

func TestPanelPathContractRejectsWebrootsAndSymlinkishPaths(t *testing.T) {
	for _, path := range []string{
		"/www/server/panel/BT-Task",
		"/www/server/panel/pyenv/bin/python3.12",
		"/usr/local/psa/admin/sbin/sw-cp-serverd",
		"/usr/local/cpanel/3rdparty/bin/perl",
		"/usr/local/directadmin/directadmin",
		"/usr/local/hestia/bin/v-add-user",
		"/usr/local/CyberCP/bin/python3",
		"/usr/local/ispconfig/server/server.php",
		"/opt/keyhelp/php/8.3/sbin/php-fpm",
	} {
		if !panelPathAllowed(path) {
			t.Fatalf("panel path rejected: %s", path)
		}
	}
	for _, path := range []string{
		"/www/wwwroot/site/index.php",
		"/var/www/vhosts/example.com/httpdocs/x",
		"/home/user/public_html/x",
		"/home/user/web/x",
		"/home/user/htdocs/x",
		"/home/clp/htdocs/app/bin/console",
		"/www/server/panel/../wwwroot/evil",
		"relative/www/server/panel/BT-Task",
		"",
	} {
		if panelPathAllowed(path) {
			t.Fatalf("webroot/non-clean panel path accepted: %s", path)
		}
	}
}

func TestPanelMaintenanceRequiresRootClosedUnitAndVerifiedProcess(t *testing.T) {
	entry := panelProcFixture("btpanel.service", 0, "python3.12", "/www/server/panel/pyenv/bin/python3.12")
	if !panelMaintenanceProcVerified(entry) {
		t.Fatal("verified root panel maintenance task was not accepted")
	}
	nonRoot := entry
	nonRoot.EUID = 1000
	if panelMaintenanceProcVerified(nonRoot) {
		t.Fatal("non-root panel process gained the maintenance exemption")
	}
	userUnit := entry
	userUnit.CgroupUnit = "user@1000.service"
	if panelMaintenanceProcVerified(userUnit) {
		t.Fatal("user session unit gained the panel maintenance exemption")
	}
	unverified := entry
	unverified.PanelVerified = false
	if panelMaintenanceProcVerified(unverified) {
		t.Fatal("unverified panel facts gained the maintenance exemption")
	}
}

func TestPanelRenameStormReleasesButEntropyStillKills(t *testing.T) {
	withPanelMaintenanceProbe(t, "verified panel maintenance process 4242 (python3.12, unit=btpanel.service)", true)
	withMaintenanceProbe(t, "", false)
	withCoreSystemdProbe(t, "", false)
	previousExe := ransomProcExeHook
	ransomProcExeHook = func(int) (string, error) { return "", errors.New("ptrace denied") }
	t.Cleanup(func() { ransomProcExeHook = previousExe })
	previousTicks := ransomStartTicksHook
	ransomStartTicksHook = func(int) (uint64, error) { return 9911, nil }
	t.Cleanup(func() { ransomStartTicksHook = previousTicks })

	fake := &fakeRansomCore{killCount: 3}
	engine := newRansomTestEngine(fake)
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonRenameStorm)}, time.Now().UTC(), true)
	if len(fake.killed) != 0 || len(fake.resumed) != 1 || fake.resumed[0] != 4242 {
		t.Fatalf("panel rename storm was not released without a kill: killed=%v resumed=%v", fake.killed, fake.resumed)
	}
	incidents := engine.state.Snapshot().Incidents
	if len(incidents) != 1 || incidents[0].Action != "resume" ||
		!strings.Contains(incidents[0].Outcome, "panel maintenance") {
		t.Fatalf("panel release was not explained: %+v", incidents)
	}

	// The exact same panel probe must not suppress an entropy burst.
	fake = &fakeRansomCore{killCount: 2}
	engine = newRansomTestEngine(fake)
	engine.handleRansomEvents([]CoreRansomEvent{syntheticRansomEvent(RansomReasonEntropyBurst)}, time.Now().UTC(), true)
	if len(fake.killed) != 1 || len(fake.resumed) != 0 {
		t.Fatalf("entropy burst was suppressed by the panel rename exemption: killed=%v resumed=%v", fake.killed, fake.resumed)
	}
}
