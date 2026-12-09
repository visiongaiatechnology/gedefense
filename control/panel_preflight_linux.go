//go:build linux

// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The hosting-panel preflight.
//
// A hosting panel (aaPanel, Plesk, cPanel, DirectAdmin, HestiaCP, CyberPanel,
// CloudPanel, KeyHelp, ISPConfig) owns the host's service layout, its package
// scripts and its web roots. GeDefense administers none of that, so the preflight
// is a diagnosis and nothing else: it lists a fixed set of panel install roots
// with Lstat, lists the SysV rc2.d directory for the aaPanel boot link, and reads
// at most one bounded init script. It opens no web root, follows no symlink to
// read a file, runs no shell command and has no repair function - a panel's boot
// configuration is the administrator's decision, not the defense plane's.
//
// Two conditions on such a host are worth an operator's attention:
//
//   - aaPanel dual boot: /etc/rc2.d/S*bt (SysV) and the systemd unit
//     btpanel.service in multi-user.target.wants are both enabled, so the panel
//     is started twice. The finding names the canonical fix, `update-rc.d -f bt
//     remove`; the preflight does not run it.
//   - httpd stop race: /etc/init.d/httpd (aaPanel ships the Ubuntu-style script)
//     stops the web server without waiting for the listening socket to be
//     released. An unattended-upgrade/needrestart restart that follows the
//     package transaction immediately can then race the port and fail to bind
//     the new instance. The finding reports that risk; it does not restart or
//     reconfigure anything.
//
// Every read is bounded and every path is fixed: a directory listing caps at
// panelRCDirMaxEntries entries and the only file read caps at
// panelHTTPDMaxScriptBytes. The root is a parameter so the tests can describe a
// host inside a temporary directory; production passes panelPreflightRoot ("/").
const (
	panelPreflightRoot = "/"

	panelPreflightFindingUnitConflict  = "panel.unit_conflict"
	panelPreflightFindingHTTPDStopRace = "panel.httpd_stop_race"
	panelPreflightFindingDetected      = "panel.detected"
	panelPreflightFindingTitanOwner    = "panel.titan_untrusted_binary"

	panelPreflightSource = "panel-preflight"

	// panelPreflightFixUnitConflict is the canonical repair for the duplicate
	// aaPanel SysV boot link. It is reported, never executed.
	panelPreflightFixUnitConflict = "update-rc.d -f bt remove"

	panelPreflightEventCooldown = time.Hour
	panelPreflightMaxEventKeys  = 64

	panelRCDirMaxEntries        = 512
	panelHTTPDMaxScriptBytes    = 256 * 1024
	panelHTTPDMaxStopBlockLines = 48
)

// panelPreflightFinding is one read-only observation. Findings are data: the
// startup self-check turns them into deduplicated events and reports warning
// findings as operator attention. Nothing in this file acts on a finding.
type panelPreflightFinding struct {
	Kind     string
	Severity string
	Target   string
	Message  string
}

func (f panelPreflightFinding) event() Event {
	return Event{
		Severity: f.Severity,
		Kind:     f.Kind,
		Source:   panelPreflightSource,
		Message:  f.Message,
		Target:   f.Target,
	}
}

// panelPreflightPanel is one hosting panel GeDefense recognises by its install
// root. Only these roots are inspected; a web root, vhost directory or document
// root below one is never opened.
type panelPreflightPanel struct {
	Name  string
	Paths []string
}

// panelPreflightPanels is the fixed detection list. The order is the report order.
var panelPreflightPanels = []panelPreflightPanel{
	{Name: "aaPanel", Paths: []string{"www/server/panel"}},
	{Name: "Plesk", Paths: []string{"usr/local/psa", "opt/psa"}},
	{Name: "cPanel", Paths: []string{"usr/local/cpanel"}},
	{Name: "DirectAdmin", Paths: []string{"usr/local/directadmin"}},
	{Name: "HestiaCP", Paths: []string{"usr/local/hestia"}},
	{Name: "CyberPanel", Paths: []string{"usr/local/CyberCP"}},
	{Name: "CloudPanel", Paths: []string{"home/clp"}},
	{Name: "KeyHelp", Paths: []string{"opt/keyhelp"}},
	{Name: "ISPConfig", Paths: []string{"usr/local/ispconfig"}},
}

// panelPreflightReport is the bounded result of one preflight pass. It carries
// no file content, only names and findings.
type panelPreflightReport struct {
	Root          string
	Panels        []string
	HTTPDScript   string
	RC2BootScript string
	Findings      []panelPreflightFinding
}

// panelTitanBinaryCandidates are the panel service binaries whose packaged
// owner/mode is most often not root (for example redis:redis). The list is
// fixed and read-only; it is only consulted while Titan Exec is in UNTRUSTED
// mode, where a non-root/writable path is a denial ground. It grants nothing.
var panelTitanBinaryCandidates = []string{
	"www/server/redis/src/redis-server",
	"www/server/memcached/bin/memcached",
	"www/server/panel/webserver/sbin/webserver",
	"usr/local/lsws/bin/openlitespeed",
	"usr/sbin/sw-cp-serverd",
	"usr/sbin/httpd",
	"opt/keyhelp/php/8.3/sbin/php-fpm",
}

// panelPreflightAt inspects one host tree without touching it. The root is a
// parameter for the tests; production passes panelPreflightRoot. The default
// mode is empty so existing callers do not invent a Titan finding; the startup
// probe passes the observed mode explicitly.
func panelPreflightAt(root string) panelPreflightReport {
	return panelPreflightAtMode(root, "")
}

// panelPreflightAtMode is the same read-only pass with the observed Titan Exec
// mode. A non-root-owned or writable panel binary is reported only in
// UNTRUSTED mode (the mode whose §4.2 path gates make it a denial ground).
func panelPreflightAtMode(root, titanMode string) panelPreflightReport {
	root = filepath.Clean(strings.TrimSpace(root))
	if root == "" || root == "." {
		root = panelPreflightRoot
	}
	report := panelPreflightReport{Root: root}
	report.Panels = panelPreflightDetectPanels(root)

	if script, conflict := panelPreflightAABootConflict(root); conflict {
		report.RC2BootScript = script
		report.Findings = append(report.Findings, panelPreflightFinding{
			Kind:     panelPreflightFindingUnitConflict,
			Severity: "warning",
			Target:   "bt",
			Message: fmt.Sprintf(
				"aaPanel dual boot: remove the duplicate SysV boot with `%s`; the SysV boot link %s and the systemd unit btpanel.service both start the panel",
				panelPreflightFixUnitConflict, panelPreflightJoin(root, filepath.Join("etc/rc2.d", script))),
		})
	}

	if script, race := panelPreflightHTTPDStopRace(root); race {
		report.HTTPDScript = script
		report.Findings = append(report.Findings, panelPreflightFinding{
			Kind:     panelPreflightFindingHTTPDStopRace,
			Severity: "warning",
			Target:   script,
			Message: "the httpd stop path does not wait for the listening socket to be released; " +
				"an unattended-upgrade/needrestart restart can race the port and fail with 'address already in use' - " +
				"verify the web server is really down before the package transaction restarts it",
		})
	}

	for _, name := range report.Panels {
		report.Findings = append(report.Findings, panelPreflightFinding{
			Kind:     panelPreflightFindingDetected,
			Severity: "info",
			Target:   name,
			Message: fmt.Sprintf(
				"%s is installed on this host; GeDefense keeps panel paths read-only as host context and grants no web-root access",
				name),
		})
	}
	if titanMode == TitanExecModeUntrusted {
		report.Findings = append(report.Findings, panelPreflightTitanOwnerFindings(root)...)
	}
	return report
}

// panelPreflightTitanOwnerFindings reports non-root-owned or group/world-
// writable panel binaries. It is diagnostic only: no allow_paths, chmod or
// restart is performed. The operator decides whether to correct ownership or
// add an explicit reviewed Titan Exec allow_paths entry.
func panelPreflightTitanOwnerFindings(root string) []panelPreflightFinding {
	findings := make([]panelPreflightFinding, 0, 2)
	for _, relative := range panelTitanBinaryCandidates {
		path := panelPreflightJoin(root, relative)
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if stat.Uid == 0 && stat.Mode&0o022 == 0 {
			continue
		}
		owner := fmt.Sprintf("uid=%d", stat.Uid)
		findings = append(findings, panelPreflightFinding{
			Kind:     panelPreflightFindingTitanOwner,
			Severity: "warning",
			Target:   path,
			Message: fmt.Sprintf(
				"panel binary %s is not root-owned and immutable (%s, mode=0%o); in Titan Exec UNTRUSTED mode this is a denial ground - review the binary and either correct its ownership/mode or add an explicit reviewed allow_paths entry; no automatic change was made",
				path, owner, stat.Mode&0o777),
		})
	}
	return findings
}

// operatorAttention is the module verdict: a warning finding is an operator
// decision, a detected panel alone is not a degraded module.
func (r panelPreflightReport) operatorAttention() error {
	warnings := make([]string, 0, 2)
	for _, finding := range r.Findings {
		if finding.Severity == "warning" {
			warnings = append(warnings, finding.Message)
		}
	}
	if len(warnings) == 0 {
		return nil
	}
	detail := strings.Join(warnings, "; ")
	if len(r.Panels) > 0 {
		detail += "; active panels: " + strings.Join(r.Panels, ", ")
	}
	return fmt.Errorf("%s", boundedSummary(detail))
}

// ------------------------------------------------------------------ detection

func panelPreflightJoin(root, relative string) string {
	if relative == "" {
		return root
	}
	return filepath.Join(root, filepath.FromSlash(relative))
}

// panelPreflightDetectPanels reports the panels whose install root is present.
// A root counts only when Lstat sees a real directory: a symlink is not followed
// and a plain file is not a panel installation.
func panelPreflightDetectPanels(root string) []string {
	detected := make([]string, 0, len(panelPreflightPanels))
	for _, panel := range panelPreflightPanels {
		for _, relative := range panel.Paths {
			info, err := os.Lstat(panelPreflightJoin(root, relative))
			if err == nil && info.IsDir() {
				detected = append(detected, panel.Name)
				break
			}
		}
	}
	return detected
}

// ------------------------------------------------------------------ aaPanel boot conflict

// panelPreflightAABootConflict reports the SysV rc2.d start link aaPanel uses
// together with the systemd unit link. Both sides have to be observable; a host
// with only one of them is not in the double-boot state. The rc2.d directory is
// listed (capped) and the unit path is only Lstat'ed - no link target is read.
func panelPreflightAABootConflict(root string) (string, bool) {
	unit := panelPreflightJoin(root, "etc/systemd/system/multi-user.target.wants/btpanel.service")
	if _, err := os.Lstat(unit); err != nil {
		return "", false
	}
	entries, err := os.ReadDir(panelPreflightJoin(root, "etc/rc2.d"))
	if err != nil {
		return "", false
	}
	for index, entry := range entries {
		if index >= panelRCDirMaxEntries {
			break
		}
		if panelPreflightRCBootScript(entry.Name()) {
			return entry.Name(), true
		}
	}
	return "", false
}

// panelPreflightRCBootScript matches the SysV start link name aaPanel installs
// (S<order>bt, e.g. S01bt). It is a pure name check: the entry type and target
// are irrelevant and are never resolved.
func panelPreflightRCBootScript(name string) bool {
	if len(name) < 3 || name[0] != 'S' || !strings.HasSuffix(name, "bt") {
		return false
	}
	for _, digit := range name[1 : len(name)-2] {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}

// ------------------------------------------------------------------ httpd stop race

// panelHTTPDStopAction is the vocabulary that makes a case block a stop path.
// Without one of these words the block is not treated as a stop path at all, so
// an unrelated script cannot trip the heuristic.
var panelHTTPDStopAction = regexp.MustCompile(`\b(?:kill|apachectl|httpd|systemctl|service)\b`)

// panelHTTPDStopWait is the vocabulary of a wait inside the stop block: an
// explicit sleep, the shell wait builtin, a polling loop, a liveness probe on the
// PID, or a delegation to systemd/an init wrapper, which block until the unit
// job finished. The heuristic reports only a direct stop that does none of this,
// so a service-manager stop is never called a race on evidence it does not have.
var panelHTTPDStopWait = regexp.MustCompile(`(?:\bsleep\b|\bwait\b|\bwhile\b|\buntil\b|\bkill\s+-0\b|\bsystemctl\b|\bservice\b)`)

// panelPreflightHTTPDStopRace inspects the immediate stop case arm of
// /etc/init.d/httpd. It reads the script once, bounded, from a regular,
// non-symlink file; a missing, linked or oversized script is not a finding - the
// preflight reports only what it could observe.
func panelPreflightHTTPDStopRace(root string) (string, bool) {
	path := panelPreflightJoin(root, "etc/init.d/httpd")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return path, false
	}
	if info.Size() <= 0 || info.Size() > panelHTTPDMaxScriptBytes {
		return path, false
	}
	// O_NOFOLLOW closes the gap between the Lstat and the open: if the path was
	// replaced by a symlink meanwhile, the read fails instead of following it.
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return path, false
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, panelHTTPDMaxScriptBytes+1))
	if err != nil || len(raw) > panelHTTPDMaxScriptBytes {
		return path, false
	}
	block, ok := panelHTTPDStopBlock(string(raw))
	if !ok || !panelHTTPDStopAction.MatchString(block) || panelHTTPDStopWait.MatchString(block) {
		return path, false
	}
	return path, true
}

// panelHTTPDStopBlock returns the text of the immediate stop case arm: the rest
// of the arm line plus the following lines until the end of the arm (;;), the end
// of the case statement (esac) or panelHTTPDMaxStopBlockLines lines. The bound is
// what keeps a hostile or unusual script from making the heuristic unbounded.
func panelHTTPDStopBlock(script string) (string, bool) {
	lines := strings.Split(script, "\n")
	for index, line := range lines {
		if !panelHTTPDStopArm(line) {
			continue
		}
		var block strings.Builder
		offset := strings.Index(line, ")") + len(")")
		if rest := strings.TrimSpace(line[offset:]); rest != "" {
			if end := strings.Index(rest, ";;"); end >= 0 {
				rest = rest[:end]
			}
			block.WriteString(rest)
			block.WriteString("\n")
		}
		for next := index + 1; next < len(lines) && next <= index+panelHTTPDMaxStopBlockLines; next++ {
			trimmed := strings.TrimSpace(lines[next])
			if trimmed == "esac" || strings.HasPrefix(trimmed, ";;") {
				break
			}
			block.WriteString(lines[next])
			block.WriteString("\n")
		}
		return block.String(), true
	}
	return "", false
}

// panelHTTPDStopArm reports whether the line opens the stop case arm. The arm is
// read up to its closing parenthesis and only an exact `stop` token counts, so
// `stop)`, `"stop")` and a multi-pattern arm such as `start|stop)` match while a
// word that merely ends in "stop" does not.
func panelHTTPDStopArm(line string) bool {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return false
	}
	end := strings.Index(trimmed, ")")
	if end < 0 {
		return false
	}
	// A shell function definition such as `stop () {` is not a case arm.
	if strings.HasPrefix(strings.TrimSpace(trimmed[end+1:]), "{") {
		return false
	}
	pattern := strings.NewReplacer(`"`, "", `'`, "").Replace(trimmed[:end])
	for _, candidate := range strings.Split(pattern, "|") {
		if strings.TrimSpace(candidate) == "stop" {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ events

// panelPreflightNotifier is the process-wide de-duplication for panel events.
// The startup probe runs once per watch pass, and panel findings are static host
// facts, so the same Kind+Target produces one event per cooldown instead of one
// per pass. The map is bounded: expired entries are dropped and a hard cap
// removes the oldest keys, so a changing host layout cannot grow it without end.
type panelPreflightNotifier struct {
	mu   sync.Mutex
	seen map[string]time.Time
	now  func() time.Time
}

func newPanelPreflightNotifier() *panelPreflightNotifier {
	return &panelPreflightNotifier{
		seen: make(map[string]time.Time, 8),
		now:  func() time.Time { return time.Now().UTC() },
	}
}

var processPanelPreflightNotifier = newPanelPreflightNotifier()

// announce emits one event per finding that was not reported inside the cooldown
// and returns the number of emitted events. The sink is called outside the lock,
// so a slow event consumer cannot deadlock the probe.
func (n *panelPreflightNotifier) announce(findings []panelPreflightFinding, emit func(Event)) int {
	if n == nil || emit == nil {
		return 0
	}
	now := n.now()
	fresh := make([]panelPreflightFinding, 0, len(findings))
	n.mu.Lock()
	if n.seen == nil {
		n.seen = make(map[string]time.Time, 8)
	}
	for _, finding := range findings {
		key := finding.Kind + "|" + finding.Target
		if last, ok := n.seen[key]; ok && now.Sub(last) < panelPreflightEventCooldown {
			continue
		}
		n.seen[key] = now
		fresh = append(fresh, finding)
	}
	if len(n.seen) > panelPreflightMaxEventKeys {
		n.pruneLocked(now)
	}
	n.mu.Unlock()
	for _, finding := range fresh {
		emit(finding.event())
	}
	return len(fresh)
}

// pruneLocked drops expired keys and then the oldest keys until the map is back
// inside its cap. It runs under n.mu with at most panelPreflightMaxEventKeys+1
// entries, so the quadratic worst case is bounded by a small constant.
func (n *panelPreflightNotifier) pruneLocked(now time.Time) {
	for key, last := range n.seen {
		if now.Sub(last) >= panelPreflightEventCooldown {
			delete(n.seen, key)
		}
	}
	for len(n.seen) > panelPreflightMaxEventKeys {
		oldestKey, oldest := "", time.Time{}
		for key, last := range n.seen {
			if oldestKey == "" || last.Before(oldest) {
				oldestKey, oldest = key, last
			}
		}
		delete(n.seen, oldestKey)
	}
}

// ------------------------------------------------------------------ startup probe

// probePanelPreflight is the startup self-check probe. It is non-blocking and
// heal-less on purpose: a panel condition is reported, never repaired.
func probePanelPreflight(state *State) error {
	return panelPreflightProbeAt(panelPreflightRoot, state)
}

// panelPreflightProbeAt is the probe with an injectable root for the tests.
func panelPreflightProbeAt(root string, state *State) error {
	titanMode := ""
	if state != nil {
		if snapshot := state.Snapshot(); snapshot.TitanExec != nil {
			titanMode = snapshot.TitanExec.Mode
		}
	}
	report := panelPreflightAtMode(root, titanMode)
	emit := func(Event) {}
	if state != nil {
		emit = state.AddEvent
	}
	processPanelPreflightNotifier.announce(report.Findings, emit)
	return report.operatorAttention()
}
