// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

const testCloudPath = CanaryRootPath + "/.aws_credentials"

func mustRegister(t *testing.T, engine *Engine, path string, canaryType settings.CanaryType, owner uint32, mode uint32) *settings.CanaryToken {
	t.Helper()
	token, err := engine.RegisterCanary(path, canaryType, owner, mode)
	if err != nil {
		t.Fatalf("register canary %s: %v", path, err)
	}
	return token
}

func setPolicy(engine *Engine, enabled bool, containment string, correlateRemoteIP bool) {
	engine.mu.Lock()
	engine.policy = deceptionPolicy{
		enabled: enabled, containment: containment, correlateRemoteIP: correlateRemoteIP,
		unauthorizedScore: 200, systemAccessorScore: 160,
	}
	engine.mu.Unlock()
}

func baseAccessEvent(path string, now time.Time) AccessEvent {
	return AccessEvent{
		CanaryPath: path, AccessorPID: 4412, AccessorStartTicks: 88888, AccessorUID: 1000,
		AccessorComm: "malware.elf", RemoteIP: "203.0.113.99", Timestamp: now,
	}
}

type handleResult struct {
	incident *state.XDRIncident
	response *policy.ResponseRecord
	err      error
}

// handleWithTimeout guards lock-sensitive tests: a lock held across a
// correlator/sink/response callback would deadlock the engine.
func handleWithTimeout(t *testing.T, engine *Engine, ctx context.Context, event AccessEvent) handleResult {
	t.Helper()
	ch := make(chan handleResult, 1)
	go func() {
		incident, response, err := engine.HandleCanaryAccess(ctx, event)
		ch <- handleResult{incident: incident, response: response, err: err}
	}()
	select {
	case result := <-ch:
		return result
	case <-time.After(3 * time.Second):
		t.Fatal("HandleCanaryAccess did not return within 3s (lock held across callback?)")
		return handleResult{}
	}
}

func TestHandleCanaryAccessCriticalFreezeAndBlock(t *testing.T) {
	now := time.Unix(1_700_000_200, 0).UTC()
	respPort := &fakeResponsePort{recordFor: map[policy.ResponseActionType]*policy.ResponseRecord{
		policy.ActionFreezeExecution: {UUID: "resp-freeze", ActionType: policy.ActionFreezeExecution},
		policy.ActionContainIP:       {UUID: "resp-ip", ActionType: policy.ActionContainIP},
	}}
	recorder := &incidentRecorder{}
	engine := newTestEngine(t, respPort, nil, recorder.sink)
	token := mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)

	inc, respRec, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, now))
	if err != nil {
		t.Fatalf("HandleCanaryAccess: %v", err)
	}
	wantID := "INC-NEMESIS-" + token.ID[:8] + "-1700000200"
	if inc.ID != wantID {
		t.Fatalf("incident ID=%q, want %q", inc.ID, wantID)
	}
	if !inc.Time.Equal(now) || inc.Severity != "critical" || inc.Score != 200 || inc.ResponseScore != 200 || inc.KillSignals != 1 {
		t.Fatalf("incident head=%+v", inc)
	}
	if inc.PID != 4412 || inc.UID != 1000 || inc.Process != "malware.elf" {
		t.Fatalf("incident process fields PID=%d UID=%d Process=%q", inc.PID, inc.UID, inc.Process)
	}
	wantPreview := "[CANARY ACCESS] malware.elf accessed decoy " + testCloudPath + " (CANARY_UNAUTHORIZED_PROBE)"
	if inc.CommandPreview != wantPreview {
		t.Fatalf("CommandPreview=%q, want %q", inc.CommandPreview, wantPreview)
	}
	if len(inc.RuleIDs) != 2 || inc.RuleIDs[0] != "KD.LINUX.CANARY_ACCESS" || inc.RuleIDs[1] != "NEMESIS.CLOUD_CRED" {
		t.Fatalf("RuleIDs=%v", inc.RuleIDs)
	}
	if len(inc.Categories) != 2 || inc.Categories[0] != "credential" || inc.Categories[1] != "deception" {
		t.Fatalf("Categories=%v", inc.Categories)
	}
	wantSummary := "Honeypot token triggered: critical access to " + testCloudPath + " by PID 4412 (malware.elf) [CANARY_UNAUTHORIZED_PROBE]"
	if inc.Summary != wantSummary {
		t.Fatalf("Summary=%q, want %q", inc.Summary, wantSummary)
	}
	if inc.Decision != "CONTAIN" || inc.Action != "FREEZE_EXECUTION" || inc.Outcome != "SUSPENDED" || inc.Acknowledged {
		t.Fatalf("incident decision fields=%+v", inc)
	}
	if len(inc.AttackStory) != 1 {
		t.Fatalf("AttackStory=%d nodes, want 1", len(inc.AttackStory))
	}
	node := inc.AttackStory[0]
	wantNodeID := "node-nemesis-" + token.ID[:12]
	if node.NodeID != wantNodeID || inc.ExecutionChainID != wantNodeID {
		t.Fatalf("node ID=%q chain=%q, want %q", node.NodeID, inc.ExecutionChainID, wantNodeID)
	}
	if !node.Timestamp.Equal(now) || node.Sensor != "DECEPTION_GHOST_TRAP" || node.Category != "CREDENTIAL_ACCESS" ||
		node.EventType != "CANARY_HIT" || node.EntityID != testCloudPath || node.Actor != "UID:1000|malware.elf" ||
		node.Severity != "critical" || node.Confidence != 98 || node.CausalEdge != EdgeCanaryTriggered || node.EventUUID != inc.ID {
		t.Fatalf("story node=%+v", node)
	}
	if len(node.Metadata) != 6 || node.Metadata["canary_type"] != "CLOUD_CRED" || node.Metadata["accessor_pid"] != "4412" ||
		node.Metadata["accessor_comm"] != "malware.elf" || node.Metadata["target_path"] != testCloudPath ||
		node.Metadata["trigger_reason"] != "CANARY_UNAUTHORIZED_PROBE" || node.Metadata["confidence"] != "98" {
		t.Fatalf("story metadata=%v", node.Metadata)
	}
	// Correlator fallback: the node is not mutated by ComputeNodeDigest, so its
	// Digest stays empty while the evidence root is the computed digest.
	if node.Digest != "" {
		t.Fatalf("fallback node Digest=%q, want empty", node.Digest)
	}
	wantRoot := node.ComputeNodeDigest()
	if wantRoot == "" || inc.EvidenceRoot != wantRoot {
		t.Fatalf("EvidenceRoot=%q, want node digest %q", inc.EvidenceRoot, wantRoot)
	}

	if len(recorder.snapshot()) != 1 || recorder.snapshot()[0].ID != inc.ID {
		t.Fatalf("incident sink calls=%+v", recorder.snapshot())
	}
	calls := respPort.snapshotCalls()
	if len(calls) != 2 {
		t.Fatalf("response calls=%d, want 2: %+v", len(calls), calls)
	}
	freeze := calls[0]
	if freeze.action != policy.ActionFreezeExecution || freeze.targetType != "PID" || freeze.targetID != "4412:88888" ||
		freeze.confidence != 98 || freeze.reasonCode != "CANARY_UNAUTHORIZED_PROBE" || freeze.incidentUUID != inc.ID ||
		freeze.evidenceRoot != wantRoot || !freeze.now.Equal(now) {
		t.Fatalf("freeze call=%+v", freeze)
	}
	ip := calls[1]
	if ip.action != policy.ActionContainIP || ip.targetType != "IP" || ip.targetID != "203.0.113.99" ||
		ip.confidence != 98 || ip.reasonCode != "CANARY_UNAUTHORIZED_PROBE" || ip.incidentUUID != inc.ID ||
		ip.evidenceRoot != wantRoot || !ip.now.Equal(now) {
		t.Fatalf("IP call=%+v", ip)
	}
	// Only the freeze record is returned; the IP containment record is discarded.
	if respRec == nil || respRec.UUID != "resp-freeze" || respRec.ActionType != policy.ActionFreezeExecution {
		t.Fatalf("response record=%+v, want freeze record", respRec)
	}
}

func TestIsSystemOrScannerAccessor(t *testing.T) {
	trueCases := []struct {
		uid  uint32
		comm string
	}{
		{0, "anything"},
		{1000, "updatedb"},
		{1000, "updatedb.mlocate"},
		{1000, "/usr/bin/updatedb.exe"},
		{1000, "find"},
		{1000, " find --version "},
		{1000, "backup-runner"},
		{1000, "mybackup"},
		{1000, "aide"},
		{1000, "aide.wrapper"},
		{1000, "rsync"},
		{1000, "tar"},
		{1000, "borg"},
		{1000, "restic"},
		{1000, "tripwire"},
		{1000, "clamscan"},
		{1000, "osqueryd"},
	}
	for _, tc := range trueCases {
		if !isSystemOrScannerAccessor(tc.uid, tc.comm) {
			t.Errorf("isSystemOrScannerAccessor(%d,%q)=false, want true", tc.uid, tc.comm)
		}
	}
	falseCases := []struct {
		uid  uint32
		comm string
	}{
		{1000, "malware.elf"},
		{1000, "curl"},
		{1000, "updatedb-helper"},
		{1000, "finder"},
		{1000, "aide2"},
		{1000, ""},
		{1000, "   "},
	}
	for _, tc := range falseCases {
		if isSystemOrScannerAccessor(tc.uid, tc.comm) {
			t.Errorf("isSystemOrScannerAccessor(%d,%q)=true, want false", tc.uid, tc.comm)
		}
	}
}

func TestHandleCanaryAccessSystemScannerCalibration(t *testing.T) {
	cases := []struct {
		name       string
		pid        int
		uid        uint32
		comm       string
		startTicks uint64
		wantTarget string
		wantHigh   bool
		wantFreeze bool
	}{
		{"root", 1050, 0, "cat", 0, "1050", true, true},
		{"updatedb", 2040, 1000, "updatedb", 0, "2040", true, true},
		{"aide", 2041, 988, "aide", 0, "2041", true, true},
		{"backup", 3099, 1001, "backup-runner", 0, "3099", true, true},
		{"updatedb-exe", 4001, 1000, "/usr/bin/updatedb.exe", 55, "4001:55", true, true},
		{"find", 4002, 1000, "  find --x ", 0, "4002", true, true},
		{"untrusted", 4003, 1000, "malware.elf", 0, "4003", false, true},
		{"untrusted-ticks", 4004, 1000, "curl", 99, "4004:99", false, true},
		{"root-pid0", 0, 0, "cat", 0, "", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1_700_000_300, 0).UTC()
			respPort := &fakeResponsePort{}
			recorder := &incidentRecorder{}
			engine := newTestEngine(t, respPort, nil, recorder.sink)
			mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
			event := AccessEvent{
				CanaryPath: testCloudPath, AccessorPID: tc.pid, AccessorStartTicks: tc.startTicks,
				AccessorUID: tc.uid, AccessorComm: tc.comm, Timestamp: now,
			}
			inc, respRec, err := engine.HandleCanaryAccess(context.Background(), event)
			if err != nil {
				t.Fatalf("HandleCanaryAccess: %v", err)
			}
			if tc.wantHigh {
				if inc.Severity != "high" || inc.Score != 160 || inc.AttackStory[0].Confidence != 85 ||
					inc.AttackStory[0].Metadata["trigger_reason"] != "CANARY_SUSPICIOUS_SYSTEM_ACCESS" {
					t.Fatalf("system calibration=%s/%d/%d/%s", inc.Severity, inc.Score, inc.AttackStory[0].Confidence, inc.AttackStory[0].Metadata["trigger_reason"])
				}
			} else if inc.Severity != "critical" || inc.Score != 200 || inc.AttackStory[0].Confidence != 98 ||
				inc.AttackStory[0].Metadata["trigger_reason"] != "CANARY_UNAUTHORIZED_PROBE" {
				t.Fatalf("untrusted calibration=%s/%d/%d/%s", inc.Severity, inc.Score, inc.AttackStory[0].Confidence, inc.AttackStory[0].Metadata["trigger_reason"])
			}
			calls := respPort.snapshotCalls()
			if !tc.wantFreeze {
				if len(calls) != 0 || respRec != nil {
					t.Fatalf("PID<=0: calls=%+v respRec=%+v", calls, respRec)
				}
				return
			}
			if len(calls) != 1 || calls[0].action != policy.ActionFreezeExecution || calls[0].targetID != tc.wantTarget {
				t.Fatalf("freeze calls=%+v, want target %q", calls, tc.wantTarget)
			}
			if respRec == nil || respRec.Confidence != calls[0].confidence || respRec.ReasonCode != calls[0].reasonCode {
				t.Fatalf("response record=%+v call=%+v", respRec, calls[0])
			}
		})
	}
}

func TestHandleCanaryAccessCorrelatorSuccessAndFallback(t *testing.T) {
	now := time.Unix(1_700_000_400, 0).UTC()
	cases := []struct {
		name       string
		corr       *fakeCorrelator
		wantRoot   string
		wantNodes  int
		wantDigest bool
	}{
		{
			name: "success",
			corr: &fakeCorrelator{result: Correlation{
				EvidenceRoot: "corr-evidence-root",
				Nodes: []state.AttackStoryNode{
					{NodeID: "node-a", Severity: "critical", Confidence: 98},
					{NodeID: "node-b", Severity: "high", Confidence: 85},
				},
			}},
			wantRoot: "corr-evidence-root", wantNodes: 2,
		},
		{
			name:      "error-fallback",
			corr:      &fakeCorrelator{err: errors.New("correlator down")},
			wantNodes: 1, wantDigest: true,
		},
		{
			name:      "empty-nodes-fallback",
			corr:      &fakeCorrelator{result: Correlation{EvidenceRoot: "must-be-ignored"}},
			wantNodes: 1, wantDigest: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			respPort := &fakeResponsePort{}
			engine := newTestEngine(t, respPort, tc.corr, nil)
			token := mustRegister(t, engine, testCloudPath, settings.CanaryCloudCred, 1000, 0o600)
			inc, _, err := engine.HandleCanaryAccess(context.Background(), baseAccessEvent(testCloudPath, now))
			if err != nil {
				t.Fatalf("HandleCanaryAccess: %v", err)
			}
			if len(inc.AttackStory) != tc.wantNodes {
				t.Fatalf("AttackStory=%d nodes, want %d", len(inc.AttackStory), tc.wantNodes)
			}
			if tc.wantDigest {
				wantRoot := inc.AttackStory[0].ComputeNodeDigest()
				if inc.EvidenceRoot != wantRoot || inc.EvidenceRoot == "" || inc.AttackStory[0].Digest != "" {
					t.Fatalf("fallback root=%q want=%q nodeDigest=%q", inc.EvidenceRoot, wantRoot, inc.AttackStory[0].Digest)
				}
				if inc.AttackStory[0].NodeID != "node-nemesis-"+token.ID[:12] {
					t.Fatalf("fallback node ID=%q", inc.AttackStory[0].NodeID)
				}
			} else if inc.EvidenceRoot != tc.wantRoot {
				t.Fatalf("EvidenceRoot=%q, want %q", inc.EvidenceRoot, tc.wantRoot)
			}
			calls := tc.corr.snapshotCalls()
			if len(calls) != 1 {
				t.Fatalf("Correlate calls=%d, want 1", len(calls))
			}
			call := calls[0]
			if !call.now.Equal(now) || call.actor != "UID:1000|malware.elf" || call.entityFamily != "HONEYTOKEN" || call.category != "DECEPTION" {
				t.Fatalf("Correlate args=%+v", call)
			}
			wantNodeID := "node-nemesis-" + token.ID[:12]
			if call.node.NodeID != wantNodeID || call.node.EventUUID != inc.ID || call.node.CausalEdge != EdgeCanaryTriggered ||
				call.node.Actor != "UID:1000|malware.elf" || call.node.Severity != "critical" || call.node.Confidence != 98 {
				t.Fatalf("Correlate node=%+v", call.node)
			}
			wantRoot := tc.wantRoot
			if tc.wantDigest {
				wantRoot = inc.EvidenceRoot
			}
			respCalls := respPort.snapshotCalls()
			if len(respCalls) != 2 {
				t.Fatalf("response calls=%d, want 2 (freeze + IP): %+v", len(respCalls), respCalls)
			}
			for i, respCall := range respCalls {
				if respCall.evidenceRoot != wantRoot {
					t.Fatalf("response call[%d] evidence root=%q, want %q", i, respCall.evidenceRoot, wantRoot)
				}
			}
		})
	}
}
