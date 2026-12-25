// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func TestThreatIntelExceptionHierarchy(t *testing.T) {
	t.Parallel()
	cause := errors.New("root cause")
	validation := NewThreatIntelValidationException("validation failed", cause)
	if validation.Error() != "validation failed: root cause" {
		t.Fatalf("validation Error() = %q", validation.Error())
	}
	if !errors.Is(validation, cause) {
		t.Fatal("validation exception does not unwrap to its cause")
	}
	var concrete *ThreatIntelValidationException
	if !errors.As(fmt.Errorf("wrapped: %w", validation), &concrete) || concrete != validation {
		t.Fatal("errors.As did not recover the validation exception through a wrap")
	}
	if validation.Message != "validation failed" || validation.Err != cause {
		t.Fatalf("embedded ThreatIntelException fields = %+v", validation.ThreatIntelException)
	}

	security := NewThreatIntelSecurityException("security refused", nil)
	if security.Error() != "security refused" || security.Unwrap() != nil {
		t.Fatalf("security exception = %q / unwrap %v", security.Error(), security.Unwrap())
	}
	lock := NewThreatIntelLockException("lock held", nil)
	if lock.Error() != "lock held" {
		t.Fatalf("lock exception = %q", lock.Error())
	}
	syncErr := NewThreatIntelKernelSyncException("kernel divergence", nil)
	if syncErr.Error() != "kernel divergence" {
		t.Fatalf("kernel-sync exception = %q", syncErr.Error())
	}
	var target *ThreatIntelSecurityException
	if !errors.As(error(security), &target) || target != security {
		t.Fatal("security exception identity lost")
	}
}

func TestFeedGenerationStateJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	state := FeedGenerationState{
		ID:                   "feodo-c2",
		Name:                 "Feodo Tracker C2",
		Action:               config.FeedActionBlock,
		LastGoodItems:        []string{"203.0.113.4/32"},
		LastGoodCount:        1,
		LastGoodGen:          2,
		LastGoodAt:           at,
		LastAttemptAt:        at.Add(time.Hour),
		LastError:            "upstream timeout",
		ConsecutiveFails:     1,
		Status:               "STALE",
		LastGoodFingerprint:  "abc",
		ManifestVersion:      3,
		ManifestValidUntil:   at.Add(24 * time.Hour),
		ManifestVerified:     true,
		ManifestAuthenticity: "SIGNED",
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatalf("marshal FeedGenerationState: %v", err)
	}
	want := `{"id":"feodo-c2","name":"Feodo Tracker C2","action":"BLOCK","last_good_items":["203.0.113.4/32"],"last_good_count":1,"last_good_gen":2,"last_good_at":"2026-12-24T00:00:00Z","last_attempt_at":"2026-12-24T01:00:00Z","last_error":"upstream timeout","consecutive_fails":1,"status":"STALE","last_good_fingerprint":"abc","manifest_version":3,"manifest_valid_until":"2026-12-25T00:00:00Z","manifest_verified":true,"manifest_authenticity":"SIGNED"}`
	if string(raw) != want {
		t.Fatalf("FeedGenerationState JSON\n got: %s\nwant: %s", raw, want)
	}
	var roundTrip FeedGenerationState
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatalf("unmarshal FeedGenerationState: %v", err)
	}
	if roundTrip.ID != state.ID || roundTrip.Action != state.Action || len(roundTrip.LastGoodItems) != 1 || !roundTrip.LastGoodAt.Equal(at) {
		t.Fatalf("round-trip mismatch: %+v", roundTrip)
	}
}

func TestThreatIntelPersistentStateJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	doc := ThreatIntelPersistentState{
		Schema:                      ThreatIntelStateSchema,
		OverallStatus:               "DEGRADED",
		LastAttemptAt:               at,
		LastSuccessfulSyncAt:        at,
		LastPartialSuccessfulSyncAt: at,
		LastFullySuccessfulSyncAt:   at,
		KernelApplyLastAt:           at,
		KernelApplyStatus:           KernelApplyApplied,
		KernelGeneration:            2,
		LastKernelAdded:             1,
		LastKernelDeleted:           0,
		LastKernelError:             "",
		Generation:                  3,
		Fingerprint:                 "fp",
		Feeds:                       map[string]*FeedGenerationState{"feodo-c2": nil},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("marshal ThreatIntelPersistentState: %v", err)
	}
	want := `{"schema":"vgt-gedefense-threat-intel-state-v3","overall_status":"DEGRADED","last_attempt_at":"2026-12-24T00:00:00Z","last_successful_sync_at":"2026-12-24T00:00:00Z","last_partial_successful_sync_at":"2026-12-24T00:00:00Z","last_fully_successful_sync_at":"2026-12-24T00:00:00Z","kernel_apply_last_at":"2026-12-24T00:00:00Z","kernel_apply_status":"APPLIED","kernel_generation":2,"last_kernel_added":1,"last_kernel_deleted":0,"generation":3,"fingerprint":"fp","feeds":{"feodo-c2":null}}`
	if string(raw) != want {
		t.Fatalf("ThreatIntelPersistentState JSON\n got: %s\nwant: %s", raw, want)
	}
}

func TestStateEnvelopeAndIntegrityEventJSONContract(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	envelope := ThreatIntelStateEnvelope{Schema: "s", Mode: "m", Payload: "p", Manifest: "mf", PublicKey: "pk", Signature: "sig"}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	if want := `{"schema":"s","mode":"m","payload":"p","manifest":"mf","public_key":"pk","signature":"sig"}`; string(raw) != want {
		t.Fatalf("envelope JSON = %s, want %s", raw, want)
	}
	event := ThreatIntelStateIntegrityEvent{At: at, Kind: "quarantined", Detail: "signature mismatch"}
	raw, err = json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal integrity event: %v", err)
	}
	if want := `{"at":"2026-12-24T00:00:00Z","kind":"quarantined","detail":"signature mismatch"}`; string(raw) != want {
		t.Fatalf("integrity-event JSON = %s, want %s", raw, want)
	}
}

func TestThreatIntelStateConstantsAndSignatureDomain(t *testing.T) {
	t.Parallel()
	if ThreatIntelStateSchemaV1 != "vgt-gedefense-threat-intel-state-v1" ||
		ThreatIntelStateSchemaV2 != "vgt-gedefense-threat-intel-state-v2" ||
		ThreatIntelStateSchemaV3 != "vgt-gedefense-threat-intel-state-v3" {
		t.Fatal("state schema version strings changed")
	}
	if ThreatIntelStateSchema != ThreatIntelStateSchemaV3 {
		t.Fatal("current state schema is not v3")
	}
	if ThreatIntelStateEnvelopeSchema != "vgt-gedefense-threat-intel-state-envelope-v1" {
		t.Fatalf("envelope schema = %q", ThreatIntelStateEnvelopeSchema)
	}
	if ThreatIntelStateModeSigned != "ed25519" || ThreatIntelStateModeAnchor != "manifest-anchor" {
		t.Fatalf("state modes = %q / %q", ThreatIntelStateModeSigned, ThreatIntelStateModeAnchor)
	}
	if ThreatIntelStateSignatureTag != "vgt-gedefense/threat-intel-state/v1\x00" {
		t.Fatalf("signature domain tag = %q", ThreatIntelStateSignatureTag)
	}
	if MaxThreatIntelStateBytes != 96<<20 || ThreatIntelStateIntegrityEventLimit != 32 || ThreatIntelStateQuarantineSuffix != ".untrusted-" {
		t.Fatal("state bounds/constants changed")
	}
	if ThreatIntelDefaultStateDir != "/var/lib/vgt/gedefense" || ThreatIntelCronKey != "vis_threat_intel_cron_sync" || ThreatIntelLockKey != "vis_threat_intel_sync_lock" {
		t.Fatal("default state dir or lock/cron keys changed")
	}
	if KernelApplyNotApplied != "NOT_APPLIED" || KernelApplyApplied != "APPLIED" || KernelApplyError != "ERROR" || KernelApplyDivergent != "DIVERGENT" {
		t.Fatal("kernel apply status constants changed")
	}

	payload := []byte(`{"schema":"vgt-gedefense-threat-intel-state-v3"}`)
	message := ThreatIntelStateSignatureMessage(payload)
	if len(message) != len(ThreatIntelStateSignatureTag)+len(payload) {
		t.Fatalf("signature message length = %d", len(message))
	}
	if !bytes.HasPrefix(message, []byte(ThreatIntelStateSignatureTag)) {
		t.Fatal("signature message lacks the domain-separation tag")
	}
	if !bytes.Equal(message, append([]byte(ThreatIntelStateSignatureTag), payload...)) {
		t.Fatal("signature message is not tag||payload")
	}
	if bytes.Equal(message, payload) {
		t.Fatal("signature message is not domain-separated from the raw payload")
	}
	payload[0] = 'X'
	if message[len(ThreatIntelStateSignatureTag)] != '{' {
		t.Fatal("signature message aliases the caller's payload buffer")
	}
	if again := ThreatIntelStateSignatureMessage([]byte("x")); !bytes.Equal(again, []byte(ThreatIntelStateSignatureTag+"x")) {
		t.Fatal("signature message is not deterministic")
	}
}

func TestComputeFeedStatusTransitions(t *testing.T) {
	t.Parallel()
	if got := ComputeFeedStatus(nil, settings.ThreatIntelFabricSettings{}); got != "NEVER_SYNCED" {
		t.Fatalf("nil state status = %q", got)
	}
	if got := ComputeFeedStatus(&FeedGenerationState{}, settings.ThreatIntelFabricSettings{}); got != "NEVER_SYNCED" {
		t.Fatalf("zero attempt status = %q", got)
	}

	now := time.Now().UTC()
	cfg := settings.ThreatIntelFabricSettings{StaleWarningMinutes: 60, StaleCriticalMinutes: 120}
	fresh := func() *FeedGenerationState {
		return &FeedGenerationState{LastAttemptAt: now, LastGoodAt: now, LastGoodGen: 1}
	}

	if got := ComputeFeedStatus(fresh(), cfg); got != "OK" {
		t.Fatalf("fresh feed status = %q, want OK", got)
	}
	stale := fresh()
	stale.LastGoodAt = now.Add(-90 * time.Minute)
	if got := ComputeFeedStatus(stale, cfg); got != "STALE" {
		t.Fatalf("90m-old feed status = %q, want STALE", got)
	}
	critical := fresh()
	critical.LastGoodAt = now.Add(-3 * time.Hour)
	if got := ComputeFeedStatus(critical, cfg); got != "CRITICAL" {
		t.Fatalf("3h-old feed status = %q, want CRITICAL", got)
	}

	expired := fresh()
	expired.ManifestValidUntil = now.Add(-time.Minute)
	if got := ComputeFeedStatus(expired, cfg); got != "CRITICAL" {
		t.Fatalf("expired manifest status = %q, want CRITICAL", got)
	}
	valid := fresh()
	valid.ManifestValidUntil = now.Add(time.Hour)
	if got := ComputeFeedStatus(valid, cfg); got != "OK" {
		t.Fatalf("valid manifest status = %q, want OK", got)
	}

	errState := &FeedGenerationState{LastAttemptAt: now, LastError: "upstream failed"}
	if got := ComputeFeedStatus(errState, cfg); got != "ERROR" {
		t.Fatalf("failed feed without last-good status = %q, want ERROR", got)
	}
	errState.ConsecutiveFails = 2
	if got := ComputeFeedStatus(errState, cfg); got != "ERROR" {
		t.Fatalf("consecutive-fail feed status = %q, want ERROR", got)
	}
	withGood := fresh()
	withGood.LastError = "upstream failed"
	withGood.ConsecutiveFails = 1
	if got := ComputeFeedStatus(withGood, cfg); got != "STALE" {
		t.Fatalf("failed feed with last-good status = %q, want STALE", got)
	}

	// Staleness is evaluated before manifest expiry and before the error branch.
	staleExpired := fresh()
	staleExpired.LastGoodAt = now.Add(-90 * time.Minute)
	staleExpired.ManifestValidUntil = now.Add(-time.Minute)
	staleExpired.LastError = "upstream failed"
	if got := ComputeFeedStatus(staleExpired, cfg); got != "STALE" {
		t.Fatalf("stale+expired+error status = %q, want STALE", got)
	}
	criticalError := fresh()
	criticalError.LastGoodAt = now.Add(-3 * time.Hour)
	criticalError.LastError = "upstream failed"
	if got := ComputeFeedStatus(criticalError, cfg); got != "CRITICAL" {
		t.Fatalf("critical+error status = %q, want CRITICAL", got)
	}

	// Zero thresholds disable the staleness checks.
	disabled := fresh()
	disabled.LastGoodAt = now.Add(-24 * time.Hour)
	if got := ComputeFeedStatus(disabled, settings.ThreatIntelFabricSettings{}); got != "OK" {
		t.Fatalf("zero-threshold status = %q, want OK", got)
	}
	neverAttempted := &FeedGenerationState{LastGoodAt: now.Add(-24 * time.Hour)}
	if got := ComputeFeedStatus(neverAttempted, cfg); got != "NEVER_SYNCED" {
		t.Fatalf("zero LastAttemptAt status = %q, want NEVER_SYNCED", got)
	}
}
