// STATUS: DIAMANT VGT SUPREME
//
// Security case status contracts, Wave 3/State-Hub S3a (Layer 2c).
//
// The three case DTOs moved verbatim from the root composition
// (control/cases.go). Field names, JSON tags, field order and omitempty are
// unchanged; they carry no methods, no unexported fields and no type dependency
// beyond time.Time. The historical package-main names stay type aliases in
// control/cases.go itself (alias anchor A): one struct, byte-identical JSON wire
// format, no copy. caseStore, CaseEngine and all case helpers stay in the root
// composition.
package state

import "time"

type CaseObservation struct {
	At      time.Time `json:"at"`
	Source  string    `json:"source"`
	Message string    `json:"message"`
	Target  string    `json:"target,omitempty"`
}

type SecurityCase struct {
	ID              string            `json:"id"`
	Fingerprint     string            `json:"fingerprint"`
	Title           string            `json:"title"`
	Status          string            `json:"status"`
	Severity        string            `json:"severity"`
	Confidence      string            `json:"confidence"`
	CreatedAt       time.Time         `json:"created_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	Observations    []CaseObservation `json:"observations"`
	EvidenceIDs     []string          `json:"evidence_ids"`
	RuleIDs         []string          `json:"rule_ids"`
	Categories      []string          `json:"categories"`
	Recommended     []string          `json:"recommended_actions"`
	Resolution      string            `json:"resolution,omitempty"`
	OccurrenceCount uint64            `json:"occurrence_count"`
}

type CaseStatus struct {
	Healthy  bool           `json:"healthy"`
	Revision uint64         `json:"revision"`
	Count    int            `json:"count"`
	Open     int            `json:"open"`
	Cases    []SecurityCase `json:"cases"`
	Repaired int            `json:"repaired,omitempty"`
	Error    string         `json:"error,omitempty"`
}
