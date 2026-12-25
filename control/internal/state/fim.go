// STATUS: DIAMANT VGT SUPREME
//
// FIM status contracts, Wave 3/State-Hub S3b (Layer 2c); Welle 4 W4-I1 moved
// the FIM engine itself to internal/integrity.
//
// The three FIM status DTOs moved verbatim from the root composition
// (control/fim.go, now control/internal/integrity/fim.go). Field names, JSON
// tags, field order and omitempty are unchanged; they carry no methods, no
// unexported fields and no type dependency beyond time.Time. The historical
// package-main names stay type aliases (internal/integrity/fim.go and the root
// facade control/integrity_compat.go): one struct, byte-identical JSON wire
// format, no copy. The FIM health constants, FIMIntegrityVerified, FIMEngine,
// FIMRecord/FIMBaseline and all scan/rebaseline/clone helpers now live in
// internal/integrity.
package state

import "time"

type FIMFinding struct {
	Path    string `json:"path"`
	Status  string `json:"status"`
	Size    int64  `json:"size,omitempty"`
	Mode    string `json:"mode,omitempty"`
	Message string `json:"message,omitempty"`
}

type FIMScanSummary struct {
	StartedAt  time.Time    `json:"started_at"`
	FinishedAt time.Time    `json:"finished_at"`
	Total      int          `json:"total"`
	Verified   int          `json:"verified"`
	Tampered   int          `json:"tampered"`
	Missing    int          `json:"missing"`
	New        int          `json:"new"`
	Errors     int          `json:"errors"`
	Findings   []FIMFinding `json:"findings"`
}

type FIMStatus struct {
	Enabled       bool            `json:"enabled"`
	Health        string          `json:"health"`
	BaselineCount int             `json:"baseline_count"`
	Generation    uint64          `json:"generation"`
	Roots         []string        `json:"roots"`
	LastScan      *FIMScanSummary `json:"last_scan,omitempty"`
	Error         string          `json:"error,omitempty"`
}
