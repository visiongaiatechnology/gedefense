package main

// FIND-007 regression: the compliance export GET must record at most one audit
// entry per cooldown window, keyed on a stable target rather than on the
// per-export payload digest.

import (
	"testing"
	"time"
)

func TestComplianceExportDedupeUsesStableTarget(t *testing.T) {
	complianceEvidenceMu.Lock()
	complianceEvidenceSeen = make(map[string]time.Time)
	complianceEvidenceMu.Unlock()

	server := &APIServer{}
	// A nil state is safe for recordComplianceEvidence; the dedupe map is still
	// populated before the ledger write attempt.
	server.recordComplianceEvidenceOnce("compliance.exported", "dossier", complianceExportDedupeTarget, nil)
	server.recordComplianceEvidenceOnce("compliance.exported", "dossier", complianceExportDedupeTarget, nil)
	key := "compliance.exported\x00" + complianceExportDedupeTarget

	complianceEvidenceMu.Lock()
	defer complianceEvidenceMu.Unlock()
	if len(complianceEvidenceSeen) != 1 {
		t.Fatalf("dedupe map holds %d entries, want 1", len(complianceEvidenceSeen))
	}
	if _, ok := complianceEvidenceSeen[key]; !ok {
		t.Fatalf("dedupe key is not the stable target: %v", complianceEvidenceSeen)
	}
}
