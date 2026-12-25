// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): new port-contract tests for the extracted witness package.
// They pin the consumer-side ports (StatePort composite, Transport,
// CheckpointSource, BootTrust view), the nil semantics of the single
// `state != nil` branch, the exported handler helpers and the empty-posture
// digest vector. The 48 witness tests moved from the root keep their names.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func portContractEngine(t *testing.T, state StatePort, mutate func(*WitnessFabricSettings)) *WitnessEngine {
	t.Helper()
	store, _, _ := witnessStoreFixture(t)
	witnessSettings := defaultWitnessFabricSettings()
	witnessSettings.Enabled = true
	witnessSettings.Mode = witnessModeExport
	if mutate != nil {
		mutate(&witnessSettings)
	}
	current := store.Get()
	current.Witness = &witnessSettings
	if _, err := store.Update(current); err != nil {
		t.Fatalf("enable witness settings: %v", err)
	}
	engine, err := NewWitnessEngine(WitnessEngineConfig{
		NodeID: "test-node", Ledger: newFakeCheckpointSource(t), Settings: store, State: state,
		Storage: witnessTestStorageCipher(t),
		Now:     func() time.Time { return time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("witness engine: %v", err)
	}
	return engine
}

func triggerWitnessFork(engine *WitnessEngine) {
	engine.observeHead(witnessHead{epoch: 0, sequence: 5, headHash: repeatHex("aa", 32)})
	engine.observeHead(witnessHead{epoch: 0, sequence: 5, headHash: repeatHex("bb", 32)})
}

func TestWitnessPortContract(t *testing.T) {
	t.Parallel()

	t.Run("unavailable status and exported handler helpers", func(t *testing.T) {
		status := UnavailableStatus()
		want := WitnessStatus{
			Enabled: false, Mode: witnessModeOff, Wired: false, Healthy: false,
			QuoteKind: QuoteKindNone, KeyBinding: KeyBinding,
		}
		if status != want {
			t.Fatalf("UnavailableStatus() = %+v, want %+v", status, want)
		}
		encoded, err := json.Marshal(status)
		if err != nil {
			t.Fatal(err)
		}
		const golden = `{"enabled":false,"mode":"off","wired":false,"healthy":false,"degraded":false,"outbox":{"depth":0,"bytes":0,"full":false},"challenge_pending":false,"equivocation":false,"quote_kind":"none","key_binding":"software"}`
		if string(encoded) != golden {
			t.Fatalf("unavailable status JSON drifted:\n got %s\nwant %s", encoded, golden)
		}
		if QuoteKindNone != "none" || KeyBinding != "software" || MaxReasonBytes != 200 {
			t.Fatalf("handler constants drifted: quote=%q binding=%q max=%d", QuoteKindNone, KeyBinding, MaxReasonBytes)
		}
		if CheckpointVersion != 1 || CheckpointMaxCounter != 1<<53 || CheckpointMaxBytes != 64<<10 ||
			ReceiptMaxBytes != 8<<10 || CheckpointIDBytes != 16 {
			t.Fatal("exported contract constants do not mirror the internal anchors")
		}
		// The historical helper keeps max-1 payload bytes and appends the
		// three-byte ellipsis rune, so the rune count is MaxReasonBytes and the
		// UTF-8 byte length is MaxReasonBytes+2.
		if got := BoundText("  "+strings.Repeat("a", 210)+"  ", MaxReasonBytes); len([]rune(got)) != MaxReasonBytes || len(got) != MaxReasonBytes+2 || !strings.HasSuffix(got, "…") {
			t.Fatalf("BoundText did not bound to %d runes with an ellipsis: %d runes / %d bytes", MaxReasonBytes, len([]rune(got)), len(got))
		}
		if got := BoundText(" short ", MaxReasonBytes); got != "short" {
			t.Fatalf("BoundText did not trim: %q", got)
		}
		if NodeID("") != "gedefense" || NodeID("../../etc/passwd") != "..-..-etc-passwd" || NodeID("node_1.example:443") != "node_1.example:443" {
			t.Fatalf("NodeID sanitisation drifted: %q %q %q", NodeID(""), NodeID("../../etc/passwd"), NodeID("node_1.example:443"))
		}
		if SBCFamilyEvidence != "SBC-EVID-08" {
			t.Fatalf("SBCFamilyEvidence = %q", SBCFamilyEvidence)
		}
		// Empty posture vector: sha256 of the canonical empty item array ("[]").
		if got := BootPostureDigest(BootTrustReport{}); got != "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945" {
			t.Fatalf("empty boot posture digest = %q", got)
		}
	})

	t.Run("nil state writes nothing", func(t *testing.T) {
		engine := portContractEngine(t, nil, nil)
		triggerWitnessFork(engine)
		status := engine.StatusView()
		if !status.Equivocation || status.EquivocationKind != "fork" {
			t.Fatalf("equivocation with nil state was not reported: %+v", status)
		}
		// The nil state branch must be a silent no-op for every writer.
		engine.recordEvent("info", "witness.port_test", "must not panic")
		engine.recordEventOnce("port-test", "info", "witness.port_test", "must not panic")
		engine.markOutboxFull()
		if !engine.StatusView().Degraded {
			t.Fatal("markOutboxFull did not degrade the engine")
		}
	})

	t.Run("alarm off writes evidence only", func(t *testing.T) {
		state := &fakeWitnessState{}
		engine := portContractEngine(t, state, func(w *WitnessFabricSettings) {
			w.EquivocationAlarm = false
			w.TriggerLockdownOnEquivocation = false
		})
		triggerWitnessFork(engine)
		snapshot := state.Snapshot()
		if len(snapshot.Events) != 0 || len(snapshot.Incidents) != 0 {
			t.Fatalf("alarm off still wrote events/incidents: %+v / %+v", snapshot.Events, snapshot.Incidents)
		}
		records := state.evidenceRecords()
		if len(records) != 1 || records[0].Kind != "witness.equivocation" || records[0].Severity != "critical" || records[0].Source != "witness" {
			t.Fatalf("alarm off did not write exactly one critical evidence record: %+v", records)
		}
		if !strings.Contains(records[0].Message, "Witness checkpoints disagree") {
			t.Fatalf("evidence summary is not the bounded equivocation text: %q", records[0].Message)
		}
	})

	t.Run("alarm on writes event and incident but no evidence record", func(t *testing.T) {
		state := &fakeWitnessState{}
		engine := portContractEngine(t, state, nil) // EquivocationAlarm defaults to true
		triggerWitnessFork(engine)
		snapshot := state.Snapshot()
		if len(snapshot.Events) != 1 || snapshot.Events[0].Kind != "witness.equivocation" ||
			snapshot.Events[0].Severity != "critical" || snapshot.Events[0].Source != "witness" {
			t.Fatalf("alarm on did not write exactly one critical event: %+v", snapshot.Events)
		}
		if len(snapshot.Incidents) != 1 {
			t.Fatalf("alarm on did not write exactly one incident: %+v", snapshot.Incidents)
		}
		incident := snapshot.Incidents[0]
		if len(incident.RuleIDs) != 1 || incident.RuleIDs[0] != "WITNESS.EQUIVOCATION" ||
			len(incident.Categories) != 1 || incident.Categories[0] != "witness" {
			t.Fatalf("incident rule/category set drifted: %+v", incident)
		}
		if incident.ID == "" || incident.Time != time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC) ||
			incident.Severity != "critical" || incident.Score != 100 || incident.Process != "gedefense-control" ||
			incident.Decision != "alert" || incident.Action != "none" || incident.Outcome != "alerted" {
			t.Fatalf("incident shape drifted: %+v", incident)
		}
		if incident.Summary != snapshot.Events[0].Message {
			t.Fatalf("event and incident summary diverged: %q != %q", snapshot.Events[0].Message, incident.Summary)
		}
		if records := state.evidenceRecords(); len(records) != 0 {
			t.Fatalf("alarm on also wrote evidence: %+v", records)
		}
	})

	t.Run("recordEventOnce honours the cooldown and unlocks before the state write", func(t *testing.T) {
		state := &fakeWitnessState{}
		engine := portContractEngine(t, state, nil)
		count := func() int {
			n := 0
			for _, event := range state.Snapshot().Events {
				if event.Kind == "witness.cooldown_test" {
					n++
				}
			}
			return n
		}
		engine.recordEventOnce("cooldown", "warning", "witness.cooldown_test", "first")
		engine.recordEventOnce("cooldown", "warning", "witness.cooldown_test", "second within cooldown")
		if got := count(); got != 1 {
			t.Fatalf("recordEventOnce wrote %d events inside the cooldown, want 1", got)
		}
		engine.now = func() time.Time { return time.Date(2026, 11, 15, 12, 6, 0, 0, time.UTC) }
		engine.recordEventOnce("cooldown", "warning", "witness.cooldown_test", "after cooldown")
		if got := count(); got != 2 {
			t.Fatalf("recordEventOnce wrote %d events after the cooldown, want 2", got)
		}
	})
}
