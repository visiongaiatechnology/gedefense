// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
	titanintegrity "github.com/visiongaiatechnology/gedefense/control/internal/titan/integrity"
)

// Compile-time type identity pins between root aliases, internal/state and
// internal/titan/integrity.
var (
	_ TitanStatus                   = statecore.TitanStatus{}
	_ statecore.TitanStatus         = TitanStatus{}
	_ TitanEvent                    = titanintegrity.Event{}
	_ titanintegrity.Event          = TitanEvent{}
	_ TitanEngine                   = titanintegrity.Engine{}
	_ titanintegrity.Engine         = TitanEngine{}
	_ TitanDeps                     = titanintegrity.Deps{}
	_ titanintegrity.Deps           = TitanDeps{}
	_ titanintegrity.BaselineLookup = newTitanIntegrityBaselineLookup(nil)
)

func TestTitanCompatFacadePins(t *testing.T) {
	t.Parallel()
	if newTitanIntegrityBaselineLookup(nil) != nil {
		t.Fatal("nil FIMEngine must produce untyped nil BaselineLookup interface")
	}
	if got, err := validateTitanReason("short"); err == nil || got != "" {
		t.Fatalf("expected short reason rejection, got (%q, %v)", got, err)
	}
	if got, err := validateTitanReason("operator approved valid reason"); err != nil || got != "operator approved valid reason" {
		t.Fatalf("valid reason rejected: (%q, %v)", got, err)
	}
	if got := boundedTitanText("abcdef", 3); got != "abc" {
		t.Fatalf("boundedTitanText = %q, want abc", got)
	}
	event := TitanEvent{
		ID: "evt-12345678", ObservedUTC: time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC),
		Path: "/etc/test.conf", ChangeType: TitanChangeModified, TrustState: TitanTrustUnexpected,
		AuthorizationReason: "no baseline", Response: TitanResponseObserved,
		CorrelationQuality: TitanCorrelationNone, Severity: "medium", Sensor: "test",
	}
	encoded, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("marshal TitanEvent: %v", err)
	}
	for _, key := range []string{`"id"`, `"observed_utc"`, `"path"`, `"change_type"`, `"trust_state"`, `"authorization_reason"`, `"response"`, `"correlation_quality"`, `"severity"`, `"sensor"`, `"sha256"`, `"size"`, `"journal_sequence"`} {
		if !strings.Contains(string(encoded), key) {
			t.Fatalf("TitanEvent JSON missing %s: %s", key, encoded)
		}
	}
	var nilEngine *TitanEngine
	if status := nilEngine.Status(); status.Sensor.State != "disabled" {
		t.Fatalf("nil TitanEngine status = %+v", status)
	}
	if verifier := newTitanPackageVerifier(); verifier == nil {
		t.Fatal("newTitanPackageVerifier returned nil")
	}
}
