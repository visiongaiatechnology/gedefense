// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package compliance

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
	StatusSchema         = "vgt.gedefense.compliance.status.v1"
	DossierSchema        = "vgt.gedefense.compliance.dossier.v1"
	IncidentReportSchema = "vgt.gedefense.compliance.incident-report.v1"
	// ScopeBanner is shown verbatim by the API and the dashboard. It
	// states the legal boundary so no auditor or operator can read the mapping as
	// a certification.
	ScopeBanner = "Technische Controls und kryptografische Nachweise werden durch GeDefense live bereitgestellt. " +
		"Die Zertifizierung des ISMS (ISO/IEC 27001:2022), die organisatorischen Pflichten nach § 30/§ 38 BSIG " +
		"(NIS2UmsuCG) sowie physische und vertragliche Maßnahmen verbleiben in der Verantwortung des Betreibers."
	MaxExportBytes   = 4 << 20
	MaxResponseBytes = 1 << 20
)

// Level is the honest status of one mapped control.
type Level string

const (
	LevelVerified    Level = "verified"
	LevelDegraded    Level = "degraded"
	LevelPartial     Level = "partial"
	LevelOrgRequired Level = "org_required"
	LevelUnavailable Level = "unavailable"
)

// Valid reports whether level is one of the five honest status values.
func (level Level) Valid() bool {
	switch level {
	case LevelVerified, LevelDegraded, LevelPartial, LevelOrgRequired, LevelUnavailable:
		return true
	default:
		return false
	}
}

// ControlRef links one requirement to the dashboard view that shows
// the underlying live evidence.
type ControlRef struct {
	Label string `json:"label"`
	View  string `json:"view"`
}

// Control is one normative requirement with its live mapping.
type Control struct {
	ID          string       `json:"id"`
	Framework   string       `json:"framework"`
	Reference   string       `json:"reference"`
	Requirement string       `json:"requirement"`
	Controls    []ControlRef `json:"controls"`
	Status      Level        `json:"status"`
	Reason      string       `json:"reason"`
}

// FrameworkResult aggregates one framework.
type FrameworkResult struct {
	ID           string    `json:"id"`
	Name         string    `json:"name"`
	Scope        string    `json:"scope"`
	Verified     int       `json:"verified"`
	Degraded     int       `json:"degraded"`
	Partial      int       `json:"partial"`
	OrgRequired  int       `json:"org_required"`
	Unavailable  int       `json:"unavailable"`
	Technical    int       `json:"technical_total"`
	ScorePercent int       `json:"technical_score_percent"`
	Controls     []Control `json:"controls"`
}

// Totals is the bounded cross-framework summary.
type Totals struct {
	Verified    int `json:"verified"`
	Degraded    int `json:"degraded"`
	Partial     int `json:"partial"`
	OrgRequired int `json:"org_required"`
	Unavailable int `json:"unavailable"`
}

// StatusResponse is the authenticated status document.
type StatusResponse struct {
	Schema      string            `json:"schema"`
	GeneratedAt time.Time         `json:"generated_at"`
	Version     string            `json:"version"`
	ScopeBanner string            `json:"scope_banner"`
	Frameworks  []FrameworkResult `json:"frameworks"`
	Totals      Totals            `json:"totals"`
}

// Dossier is the deterministic, secret-free payload that gets signed.
type Dossier struct {
	Schema      string                `json:"schema"`
	GeneratedAt time.Time             `json:"generated_at"`
	Version     string                `json:"version"`
	Host        HostIdentity          `json:"host"`
	Matrix      []FrameworkResult     `json:"matrix"`
	Totals      Totals                `json:"totals"`
	Evidence    EvidenceProjection    `json:"evidence"`
	Posture     PostureProjection     `json:"posture"`
	Updates     UpdateProjection      `json:"updates"`
	SupplyChain SupplyChainProjection `json:"supply_chain"`
	Obligations []Obligation          `json:"obligations"`
	HumanReview []string              `json:"human_review_required"`
}

// HostIdentity names the node and version that produced a dossier.
type HostIdentity struct {
	NodeName string `json:"node_name"`
	Version  string `json:"version"`
}

// EvidenceProjection is the bounded, secret-free evidence-chain snapshot.
type EvidenceProjection struct {
	Healthy              bool   `json:"healthy"`
	VerifyScope          string `json:"verify_scope,omitempty"`
	Records              uint64 `json:"records"`
	HeadHash             string `json:"head_hash,omitempty"`
	LedgerEpoch          uint64 `json:"ledger_epoch,omitempty"`
	PublicKeyFingerprint string `json:"public_key_fingerprint,omitempty"`
	WitnessConfigured    bool   `json:"witness_configured"`
}

// PostureProjection is the protection/posture snapshot carried by a dossier.
type PostureProjection struct {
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

// UpdateProjection is the signed A/B update and rollback snapshot.
type UpdateProjection struct {
	Current           string `json:"current_slot,omitempty"`
	Previous          string `json:"previous_slot,omitempty"`
	LastResult        string `json:"last_result,omitempty"`
	WindowsSupported  bool   `json:"signed_update_window_supported"`
	RollbackSupported bool   `json:"rollback_supported"`
	ManifestAvailable bool   `json:"release_manifest_available"`
}

// SupplyChainProjection is the bounded package/SBOM/provenance/TUF snapshot.
type SupplyChainProjection struct {
	PackageIntegrityAvailable bool   `json:"package_integrity_available"`
	PackageIntegritySupported bool   `json:"package_integrity_supported"`
	PackagesModified          int    `json:"packages_modified"`
	PackagesMissing           int    `json:"packages_missing"`
	SBOMSHA256                string `json:"sbom_sha256,omitempty"`
	ProvenanceSHA256          string `json:"provenance_sha256,omitempty"`
	TUFLastFullSync           string `json:"tuf_last_full_sync,omitempty"`
}

// Obligation marks a duty that stays with the operator.
type Obligation struct {
	Reference  string `json:"reference"`
	Obligation string `json:"obligation"`
	Owner      string `json:"owner"`
}

// DossierEnvelope is the signed export document. The signature is an
// Ed25519 signature (evidence/audit key) over the SHA-256 of the exact Payload
// JSON bytes, so an auditor can verify it offline.
type DossierEnvelope struct {
	Schema               string    `json:"schema"`
	Version              int       `json:"version"`
	GeneratedAt          time.Time `json:"generated_at"`
	Payload              []byte    `json:"payload"`
	PayloadSHA256        string    `json:"payload_sha256"`
	SignatureAlgorithm   string    `json:"signature_algorithm"`
	PublicKeyFingerprint string    `json:"public_key_fingerprint"`
	Signature            string    `json:"signature"`
}

// IncidentNotice is the § 32 BSIG / Art. 23 NIS2 reporting aid. It is
// deliberately a template: every field a human must verify is marked.
type IncidentNotice struct {
	Schema               string              `json:"schema"`
	GeneratedAt          time.Time           `json:"generated_at"`
	IncidentID           string              `json:"incident_id,omitempty"`
	CaseID               string              `json:"case_id,omitempty"`
	Title                string              `json:"title"`
	Classification       string              `json:"classification"`
	FirstSeen            time.Time           `json:"first_seen"`
	Deadlines            []ReportingDeadline `json:"deadlines"`
	Timeline             []TimelineEntry     `json:"timeline"`
	Measures             []string            `json:"measures_taken"`
	EvidenceRoot         string              `json:"evidence_root,omitempty"`
	EvidenceHead         string              `json:"evidence_head,omitempty"`
	HumanReview          []string            `json:"human_review_required"`
	PayloadSHA256        string              `json:"payload_sha256,omitempty"`
	SignatureAlgorithm   string              `json:"signature_algorithm,omitempty"`
	Signature            string              `json:"signature,omitempty"`
	PublicKeyFingerprint string              `json:"public_key_fingerprint,omitempty"`
}

// ReportingDeadline is one § 32 BSIG / Art. 23 NIS2 reporting window.
type ReportingDeadline struct {
	Stage      string    `json:"stage"`
	LegalBasis string    `json:"legal_basis"`
	DueAt      time.Time `json:"due_at"`
	Remaining  string    `json:"remaining"`
	Overdue    bool      `json:"overdue"`
}

// TimelineEntry is one bounded incident/case timeline item.
type TimelineEntry struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Summary string    `json:"summary"`
}
