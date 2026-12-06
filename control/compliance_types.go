// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// V6.4.1 AP A/B/C: live technical-control mapping for NIS2/§ 30 BSIG,
// ISO/IEC 27001:2022 Annex A and a compact BSI IT-Grundschutz view.
//
// The compliance surface never claims a certification. It maps the technical
// controls GeDefense actually runs on this host to the normative requirements,
// reports gaps honestly, and keeps organisational duties explicitly marked as
// ORG_REQUIRED (the operator owns them). No catalogue text is fetched at
// runtime: the definitions below are static and deterministic.

import "time"

const (
	complianceStatusSchema         = "vgt.gedefense.compliance.status.v1"
	complianceDossierSchema        = "vgt.gedefense.compliance.dossier.v1"
	complianceIncidentReportSchema = "vgt.gedefense.compliance.incident-report.v1"
	// complianceScopeBanner is shown verbatim by the API and the dashboard. It
	// states the legal boundary so no auditor or operator can read the mapping as
	// a certification.
	complianceScopeBanner = "Technische Controls und kryptografische Nachweise werden durch GeDefense live bereitgestellt. " +
		"Die Zertifizierung des ISMS (ISO/IEC 27001:2022), die organisatorischen Pflichten nach § 30/§ 38 BSIG " +
		"(NIS2UmsuCG) sowie physische und vertragliche Maßnahmen verbleiben in der Verantwortung des Betreibers."
	complianceMaxExportBytes   = 4 << 20
	complianceMaxResponseBytes = 1 << 20
)

// ComplianceLevel is the honest status of one mapped control.
type ComplianceLevel string

const (
	complianceVerified    ComplianceLevel = "verified"
	complianceDegraded    ComplianceLevel = "degraded"
	compliancePartial     ComplianceLevel = "partial"
	complianceOrgRequired ComplianceLevel = "org_required"
	complianceUnavailable ComplianceLevel = "unavailable"
)

func (level ComplianceLevel) valid() bool {
	switch level {
	case complianceVerified, complianceDegraded, compliancePartial, complianceOrgRequired, complianceUnavailable:
		return true
	default:
		return false
	}
}

// complianceControlRef links one requirement to the dashboard view that shows
// the underlying live evidence.
type complianceControlRef struct {
	Label string `json:"label"`
	View  string `json:"view"`
}

// complianceControl is one normative requirement with its live mapping.
type complianceControl struct {
	ID          string                 `json:"id"`
	Framework   string                 `json:"framework"`
	Reference   string                 `json:"reference"`
	Requirement string                 `json:"requirement"`
	Controls    []complianceControlRef `json:"controls"`
	Status      ComplianceLevel        `json:"status"`
	Reason      string                 `json:"reason"`
}

// complianceFrameworkResult aggregates one framework.
type complianceFrameworkResult struct {
	ID           string              `json:"id"`
	Name         string              `json:"name"`
	Scope        string              `json:"scope"`
	Verified     int                 `json:"verified"`
	Degraded     int                 `json:"degraded"`
	Partial      int                 `json:"partial"`
	OrgRequired  int                 `json:"org_required"`
	Unavailable  int                 `json:"unavailable"`
	Technical    int                 `json:"technical_total"`
	ScorePercent int                 `json:"technical_score_percent"`
	Controls     []complianceControl `json:"controls"`
}

// complianceTotals is the bounded cross-framework summary.
type complianceTotals struct {
	Verified    int `json:"verified"`
	Degraded    int `json:"degraded"`
	Partial     int `json:"partial"`
	OrgRequired int `json:"org_required"`
	Unavailable int `json:"unavailable"`
}

// complianceStatusResponse is the authenticated status document.
type complianceStatusResponse struct {
	Schema      string                      `json:"schema"`
	GeneratedAt time.Time                   `json:"generated_at"`
	Version     string                      `json:"version"`
	ScopeBanner string                      `json:"scope_banner"`
	Frameworks  []complianceFrameworkResult `json:"frameworks"`
	Totals      complianceTotals            `json:"totals"`
}

// complianceDossier is the deterministic, secret-free payload that gets signed.
type complianceDossier struct {
	Schema      string                          `json:"schema"`
	GeneratedAt time.Time                       `json:"generated_at"`
	Version     string                          `json:"version"`
	Host        complianceHostIdentity          `json:"host"`
	Matrix      []complianceFrameworkResult     `json:"matrix"`
	Totals      complianceTotals                `json:"totals"`
	Evidence    complianceEvidenceProjection    `json:"evidence"`
	Posture     compliancePostureProjection     `json:"posture"`
	Updates     complianceUpdateProjection      `json:"updates"`
	SupplyChain complianceSupplyChainProjection `json:"supply_chain"`
	Obligations []complianceObligation          `json:"obligations"`
	HumanReview []string                        `json:"human_review_required"`
}

type complianceHostIdentity struct {
	NodeName string `json:"node_name"`
	Version  string `json:"version"`
}

type complianceEvidenceProjection struct {
	Healthy              bool   `json:"healthy"`
	VerifyScope          string `json:"verify_scope,omitempty"`
	Records              uint64 `json:"records"`
	HeadHash             string `json:"head_hash,omitempty"`
	LedgerEpoch          uint64 `json:"ledger_epoch,omitempty"`
	PublicKeyFingerprint string `json:"public_key_fingerprint,omitempty"`
	WitnessConfigured    bool   `json:"witness_configured"`
}

type compliancePostureProjection struct {
	ProtectionLevel string   `json:"protection_level"`
	Effective       bool     `json:"effective"`
	Gaps            []string `json:"gaps,omitempty"`
	AP0State        string   `json:"ap0_state"`
	BPFFSOK         bool     `json:"bpffs_ok"`
	PinsOK          bool     `json:"pins_ok"`
	CanaryOK        bool     `json:"canary_ok"`
	FIMHealth       string   `json:"fim_health"`
	BootStatus      string   `json:"boot_status"`
	XDRDegraded     bool     `json:"xdr_degraded"`
	XDRReason       string   `json:"xdr_reason,omitempty"`
}

type complianceUpdateProjection struct {
	Current           string `json:"current_slot,omitempty"`
	Previous          string `json:"previous_slot,omitempty"`
	LastResult        string `json:"last_result,omitempty"`
	WindowsSupported  bool   `json:"signed_update_window_supported"`
	RollbackSupported bool   `json:"rollback_supported"`
	ManifestAvailable bool   `json:"release_manifest_available"`
}

type complianceSupplyChainProjection struct {
	PackageIntegrityAvailable bool   `json:"package_integrity_available"`
	PackageIntegritySupported bool   `json:"package_integrity_supported"`
	PackagesModified          int    `json:"packages_modified"`
	PackagesMissing           int    `json:"packages_missing"`
	SBOMSHA256                string `json:"sbom_sha256,omitempty"`
	ProvenanceSHA256          string `json:"provenance_sha256,omitempty"`
	TUFLastFullSync           string `json:"tuf_last_full_sync,omitempty"`
}

// complianceObligation marks a duty that stays with the operator.
type complianceObligation struct {
	Reference  string `json:"reference"`
	Obligation string `json:"obligation"`
	Owner      string `json:"owner"`
}

// complianceDossierEnvelope is the signed export document. The signature is an
// Ed25519 signature (evidence/audit key) over the SHA-256 of the exact Payload
// JSON bytes, so an auditor can verify it offline.
type complianceDossierEnvelope struct {
	Schema               string    `json:"schema"`
	Version              int       `json:"version"`
	GeneratedAt          time.Time `json:"generated_at"`
	Payload              []byte    `json:"payload"`
	PayloadSHA256        string    `json:"payload_sha256"`
	SignatureAlgorithm   string    `json:"signature_algorithm"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint"`
	Signature            string    `json:"signature"`
}

// complianceIncidentNotice is the § 32 BSIG / Art. 23 NIS2 reporting aid. It is
// deliberately a template: every field a human must verify is marked.
type complianceIncidentNotice struct {
	Schema               string                        `json:"schema"`
	GeneratedAt          time.Time                     `json:"generated_at"`
	IncidentID           string                        `json:"incident_id,omitempty"`
	CaseID               string                        `json:"case_id,omitempty"`
	Title                string                        `json:"title"`
	Classification       string                        `json:"classification"`
	FirstSeen            time.Time                     `json:"first_seen"`
	Deadlines            []complianceReportingDeadline `json:"deadlines"`
	Timeline             []complianceTimelineEntry     `json:"timeline"`
	Measures             []string                      `json:"measures_taken"`
	EvidenceRoot         string                        `json:"evidence_root,omitempty"`
	EvidenceHead         string                        `json:"evidence_head,omitempty"`
	HumanReview          []string                      `json:"human_review_required"`
	PayloadSHA256        string                        `json:"payload_sha256,omitempty"`
	SignatureAlgorithm   string                        `json:"signature_algorithm,omitempty"`
	Signature            string                        `json:"signature,omitempty"`
	PublicKeyFingerprint string                        `json:"public_key_fingerprint,omitempty"`
}

type complianceReportingDeadline struct {
	Stage      string    `json:"stage"`
	LegalBasis string    `json:"legal_basis"`
	DueAt      time.Time `json:"due_at"`
	Remaining  string    `json:"remaining"`
	Overdue    bool      `json:"overdue"`
}

type complianceTimelineEntry struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Summary string    `json:"summary"`
}
