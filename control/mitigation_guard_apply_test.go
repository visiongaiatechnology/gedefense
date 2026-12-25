// STATUS: PLATIN
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// Welle 4 / W4-I3b: the 11 mitigation-guard engine tests and their fixtures moved
// to control/internal/integrity. The API handler confirmation helper stays root.

// TestMitigationConfirmationIsDerivedFromTheTarget pins the intent proof used by the API.
func TestMitigationConfirmationIsDerivedFromTheTarget(t *testing.T) {
	t.Parallel()
	if got := expectedMitigationConfirmation("APPLY", "kernel.userns"); got != "APPLY kernel.userns" {
		t.Fatalf("confirmation = %q", got)
	}
	if got := expectedMitigationConfirmation("ROLLBACK", "kernel.userns"); got != "ROLLBACK kernel.userns" {
		t.Fatalf("confirmation = %q", got)
	}
}
