// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

// TestLevelVocabulary guards the honest status vocabulary and its validity
// predicate (used by EvaluateFramework to fail closed on unknown levels).
func TestLevelVocabulary(t *testing.T) {
	t.Parallel()
	valid := map[Level]bool{
		LevelVerified: true, LevelDegraded: true, LevelPartial: true,
		LevelOrgRequired: true, LevelUnavailable: true,
	}
	for level, want := range valid {
		if got := level.Valid(); got != want {
			t.Fatalf("Level(%q).Valid()=%t want %t", level, got, want)
		}
	}
	for _, level := range []Level{"", "verified ", "VERIFIED", "unknown", "orgrequired"} {
		if level.Valid() {
			t.Fatalf("Level(%q).Valid()=true want false", level)
		}
	}
	if LevelVerified != "verified" || LevelDegraded != "degraded" || LevelPartial != "partial" ||
		LevelOrgRequired != "org_required" || LevelUnavailable != "unavailable" {
		t.Fatalf("level wire values drifted: %q %q %q %q %q", LevelVerified, LevelDegraded, LevelPartial, LevelOrgRequired, LevelUnavailable)
	}
}

// TestSchemaConstantsAndLegalBoundary pins the stable schema identifiers, the
// response bounds and the verbatim legal boundary text.
func TestSchemaConstantsAndLegalBoundary(t *testing.T) {
	t.Parallel()
	if StatusSchema != "vgt.gedefense.compliance.status.v1" ||
		DossierSchema != "vgt.gedefense.compliance.dossier.v1" ||
		IncidentReportSchema != "vgt.gedefense.compliance.incident-report.v1" {
		t.Fatalf("schema identifiers drifted: %q %q %q", StatusSchema, DossierSchema, IncidentReportSchema)
	}
	if MaxExportBytes != 4<<20 || MaxResponseBytes != 1<<20 {
		t.Fatalf("response bounds drifted: export=%d response=%d", MaxExportBytes, MaxResponseBytes)
	}
	for _, marker := range []string{
		"Technische Controls und kryptografische Nachweise",
		"Zertifizierung des ISMS (ISO/IEC 27001:2022)",
		"§ 30/§ 38 BSIG",
		"Verantwortung des Betreibers",
	} {
		if !strings.Contains(ScopeBanner, marker) {
			t.Fatalf("scope banner lost legal boundary marker %q", marker)
		}
	}
}

// TestDTOJSONTagsAreStable pins every exported JSON field name and its order.
// These tags are the wire contract shared with the root compatibility DTOs,
// the API responses and already signed dossiers; they must never drift.
func TestDTOJSONTagsAreStable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		value any
		want  []string
	}{
		{ControlRef{}, []string{"Label:label", "View:view"}},
		{Control{}, []string{
			"ID:id", "Framework:framework", "Reference:reference", "Requirement:requirement",
			"Controls:controls", "Status:status", "Reason:reason",
		}},
		{FrameworkResult{}, []string{
			"ID:id", "Name:name", "Scope:scope", "Verified:verified", "Degraded:degraded",
			"Partial:partial", "OrgRequired:org_required", "Unavailable:unavailable",
			"Technical:technical_total", "ScorePercent:technical_score_percent", "Controls:controls",
		}},
		{Totals{}, []string{"Verified:verified", "Degraded:degraded", "Partial:partial", "OrgRequired:org_required", "Unavailable:unavailable"}},
		{StatusResponse{}, []string{
			"Schema:schema", "GeneratedAt:generated_at", "Version:version", "ScopeBanner:scope_banner",
			"Frameworks:frameworks", "Totals:totals",
		}},
		{Dossier{}, []string{
			"Schema:schema", "GeneratedAt:generated_at", "Version:version", "Host:host",
			"Matrix:matrix", "Totals:totals", "Evidence:evidence", "Posture:posture",
			"Updates:updates", "SupplyChain:supply_chain", "Obligations:obligations",
			"HumanReview:human_review_required",
		}},
		{HostIdentity{}, []string{"NodeName:node_name", "Version:version"}},
		{EvidenceProjection{}, []string{
			"Healthy:healthy", "VerifyScope:verify_scope,omitempty", "Records:records",
			"HeadHash:head_hash,omitempty", "LedgerEpoch:ledger_epoch,omitempty",
			"PublicKeyFingerprint:public_key_fingerprint,omitempty", "WitnessConfigured:witness_configured",
		}},
		{PostureProjection{}, []string{
			"ProtectionLevel:protection_level", "Effective:effective", "Gaps:gaps,omitempty",
			"AP0State:ap0_state", "BPFFSOK:bpffs_ok", "PinsOK:pins_ok", "CanaryOK:canary_ok",
			"FIMHealth:fim_health", "BootStatus:boot_status", "XDRDegraded:xdr_degraded",
			"XDRReason:xdr_reason,omitempty",
		}},
		{UpdateProjection{}, []string{
			"Current:current_slot,omitempty", "Previous:previous_slot,omitempty",
			"LastResult:last_result,omitempty", "WindowsSupported:signed_update_window_supported",
			"RollbackSupported:rollback_supported", "ManifestAvailable:release_manifest_available",
		}},
		{SupplyChainProjection{}, []string{
			"PackageIntegrityAvailable:package_integrity_available",
			"PackageIntegritySupported:package_integrity_supported",
			"PackagesModified:packages_modified", "PackagesMissing:packages_missing",
			"SBOMSHA256:sbom_sha256,omitempty", "ProvenanceSHA256:provenance_sha256,omitempty",
			"TUFLastFullSync:tuf_last_full_sync,omitempty",
		}},
		{Obligation{}, []string{"Reference:reference", "Obligation:obligation", "Owner:owner"}},
		{DossierEnvelope{}, []string{
			"Schema:schema", "Version:version", "GeneratedAt:generated_at", "Payload:payload",
			"PayloadSHA256:payload_sha256", "SignatureAlgorithm:signature_algorithm",
			"PublicKeyFingerprint:public_key_fingerprint", "Signature:signature",
		}},
		{IncidentNotice{}, []string{
			"Schema:schema", "GeneratedAt:generated_at", "IncidentID:incident_id,omitempty",
			"CaseID:case_id,omitempty", "Title:title", "Classification:classification",
			"FirstSeen:first_seen", "Deadlines:deadlines", "Timeline:timeline",
			"Measures:measures_taken", "EvidenceRoot:evidence_root,omitempty",
			"EvidenceHead:evidence_head,omitempty", "HumanReview:human_review_required",
			"PayloadSHA256:payload_sha256,omitempty", "SignatureAlgorithm:signature_algorithm,omitempty",
			"Signature:signature,omitempty", "PublicKeyFingerprint:public_key_fingerprint,omitempty",
		}},
		{ReportingDeadline{}, []string{
			"Stage:stage", "LegalBasis:legal_basis", "DueAt:due_at", "Remaining:remaining", "Overdue:overdue",
		}},
		{TimelineEntry{}, []string{"Time:time", "Source:source", "Summary:summary"}},
	}
	for _, tc := range cases {
		typ := reflect.TypeOf(tc.value)
		got := make([]string, 0, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			got = append(got, field.Name+":"+field.Tag.Get("json"))
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s JSON tags/order drifted:\n got=%v\nwant=%v", typ.Name(), got, tc.want)
		}
	}
}

func sampleDossier() Dossier {
	generated := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	return Dossier{
		Schema:      DossierSchema,
		GeneratedAt: generated,
		Version:     "6.4.5",
		Host:        HostIdentity{NodeName: "compliance-node", Version: "6.4.5"},
		Matrix:      []FrameworkResult{EvaluateFramework(NIS2BSIGFramework(), Facts{Version: "6.4.5"})},
		Totals:      Totals{Partial: 8, OrgRequired: 1, Unavailable: 1},
		Evidence: EvidenceProjection{
			Healthy: true, VerifyScope: "all", Records: 128, HeadHash: "head-hash",
			LedgerEpoch: 4, PublicKeyFingerprint: "audit-fingerprint", WitnessConfigured: true,
		},
		Posture: PostureProjection{
			ProtectionLevel: "HARDENED", Effective: true, Gaps: []string{"none"},
			AP0State: "active", BPFFSOK: true, PinsOK: true, CanaryOK: true,
			FIMHealth: "VERIFIED", BootStatus: "verified", XDRDegraded: false,
		},
		Updates: UpdateProjection{
			Current: "slot-a", Previous: "slot-b", LastResult: "verified",
			WindowsSupported: true, RollbackSupported: true, ManifestAvailable: true,
		},
		SupplyChain: SupplyChainProjection{
			PackageIntegrityAvailable: true, PackageIntegritySupported: true,
			PackagesModified: 0, PackagesMissing: 0, SBOMSHA256: "sbom-digest",
			ProvenanceSHA256: "provenance-digest", TUFLastFullSync: generated.Format(time.RFC3339),
		},
		Obligations: []Obligation{{Reference: "§ 38 BSIG", Obligation: "Management oversight", Owner: "Operator"}},
		HumanReview: []string{"Human review required before submission."},
	}
}

// TestDossierJSONRoundTrip covers the signed export payload type: all fields
// serialise with their stable names and survive a round trip unchanged.
func TestDossierJSONRoundTrip(t *testing.T) {
	t.Parallel()
	dossier := sampleDossier()
	raw, err := json.Marshal(dossier)
	if err != nil {
		t.Fatalf("marshal dossier: %v", err)
	}
	for _, key := range []string{
		`"schema":"vgt.gedefense.compliance.dossier.v1"`, `"human_review_required"`,
		`"supply_chain"`, `"technical_total"`, `"technical_score_percent"`,
		`"package_integrity_available"`, `"signed_update_window_supported"`,
	} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("dossier JSON lacks %s: %s", key, raw)
		}
	}
	var decoded Dossier
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal dossier: %v", err)
	}
	again, err := json.Marshal(decoded)
	if err != nil {
		t.Fatalf("re-marshal dossier: %v", err)
	}
	if string(raw) != string(again) {
		t.Fatalf("dossier JSON changed across round trip:\n%s\n%s", raw, again)
	}
	if !reflect.DeepEqual(dossier, decoded) {
		t.Fatalf("dossier lost data across round trip:\nwant=%+v\ngot=%+v", dossier, decoded)
	}
}

// TestEnvelopeAndIncidentNoticeRoundTrip covers the two signed export
// documents: the dossier envelope and the § 32 / Art. 23 reporting template.
func TestEnvelopeAndIncidentNoticeRoundTrip(t *testing.T) {
	t.Parallel()
	generated := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	envelope := DossierEnvelope{
		Schema: DossierSchema, Version: 1, GeneratedAt: generated,
		Payload:       []byte(`{"schema":"vgt.gedefense.compliance.dossier.v1"}`),
		PayloadSHA256: "payload-digest", SignatureAlgorithm: "ed25519(evidence-audit-key)/sha256",
		PublicKeyFingerprint: "audit-fingerprint", Signature: "signature",
	}
	rawEnvelope, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	var decodedEnvelope DossierEnvelope
	if err := json.Unmarshal(rawEnvelope, &decodedEnvelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	if !reflect.DeepEqual(envelope, decodedEnvelope) {
		t.Fatalf("envelope lost data across round trip: %+v", decodedEnvelope)
	}

	notice := IncidentNotice{
		Schema: IncidentReportSchema, GeneratedAt: generated,
		IncidentID: "inc-1", CaseID: "case-1", Title: "Security incident",
		Classification: "critical; rules=XDR.SELF_TAMPER; decision=degrade",
		FirstSeen:      generated.Add(-25 * time.Hour),
		Deadlines: []ReportingDeadline{
			{Stage: "24h Frühwarnung (Early Warning)", LegalBasis: "§ 32 Abs. 1 BSIG / Art. 23(4)(a) NIS2", DueAt: generated.Add(-time.Hour), Remaining: "OVERDUE 1h0m0s", Overdue: true},
			{Stage: "72h Vorfallsbewertung (Incident Notification)", LegalBasis: "§ 32 Abs. 1 BSIG / Art. 23(4)(b) NIS2", DueAt: generated.Add(47 * time.Hour), Remaining: "47h0m0s"},
		},
		Timeline: []TimelineEntry{
			{Time: generated.Add(-25 * time.Hour), Source: "xdr-incident", Summary: "component digest differs"},
			{Time: generated.Add(-24 * time.Hour), Source: "case", Summary: "triage started"},
		},
		Measures: []string{"action=disable-response"}, EvidenceRoot: "root", EvidenceHead: "head",
		HumanReview: []string{"Human review required before submission."},
	}
	rawNotice, err := json.Marshal(notice)
	if err != nil {
		t.Fatalf("marshal incident notice: %v", err)
	}
	var decodedNotice IncidentNotice
	if err := json.Unmarshal(rawNotice, &decodedNotice); err != nil {
		t.Fatalf("unmarshal incident notice: %v", err)
	}
	again, err := json.Marshal(decodedNotice)
	if err != nil {
		t.Fatalf("re-marshal incident notice: %v", err)
	}
	if string(rawNotice) != string(again) {
		t.Fatalf("incident notice JSON changed across round trip:\n%s\n%s", rawNotice, again)
	}
	for _, key := range []string{`"deadlines"`, `"timeline"`, `"measures_taken"`, `"human_review_required"`, `"first_seen"`} {
		if !strings.Contains(string(rawNotice), key) {
			t.Fatalf("incident notice JSON lacks %s: %s", key, rawNotice)
		}
	}
}

// TestStatusResponseBuiltFromEvaluation ensures the evaluated framework matrix
// serialises under the public status wire schema and keeps ORG_REQUIRED out of
// the technical count.
func TestStatusResponseBuiltFromEvaluation(t *testing.T) {
	t.Parallel()
	facts := Facts{Version: "6.4.5"}
	response := StatusResponse{
		Schema: StatusSchema, GeneratedAt: time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		Version: facts.Version, ScopeBanner: ScopeBanner,
		Frameworks: []FrameworkResult{EvaluateFramework(BSIGrundschutzFramework(), facts)},
	}
	result := response.Frameworks[0]
	response.Totals = Totals{
		Verified: result.Verified, Degraded: result.Degraded, Partial: result.Partial,
		OrgRequired: result.OrgRequired, Unavailable: result.Unavailable,
	}
	raw, err := json.Marshal(response)
	if err != nil {
		t.Fatalf("marshal status response: %v", err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal status response: %v", err)
	}
	for _, key := range []string{"schema", "generated_at", "version", "scope_banner", "frameworks", "totals"} {
		if _, ok := decoded[key]; !ok {
			t.Fatalf("status response JSON lacks %q: %s", key, raw)
		}
	}
	if result.Technical != result.Verified+result.Degraded+result.Partial+result.Unavailable {
		t.Fatalf("technical_total does not cover technical controls: %+v", result)
	}
	if result.Technical+result.OrgRequired != len(result.Controls) {
		t.Fatalf("status counts do not add up: %+v", result)
	}
	if got := result.Verified + result.Degraded + result.Partial + result.OrgRequired + result.Unavailable; got != len(result.Controls) {
		t.Fatalf("level counts=%d controls=%d", got, len(result.Controls))
	}
}
