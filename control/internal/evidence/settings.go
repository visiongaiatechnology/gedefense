// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: GOLD
package evidence

// FabricSettings is the neutral administration DTO for the Evidence block of
// the Integrity Fabric namespace. The Wave-0 composition root keeps its
// historical EvidenceFabricSettings struct and converts at its adapter
// boundary; the field set and JSON contract are identical, so the settings
// document needs no migration.
//
// The ledger consumes MaxBytes only; the remaining fields are carried so the
// adapter round-trips the policy unchanged (Status().MaxBytes and Policy() must
// report exactly the administrable document).
type FabricSettings struct {
	MaxBytes              int64 `json:"max_bytes"`
	VerifyIntervalSeconds int   `json:"verify_interval_seconds"`
	APIRecentDefault      int   `json:"api_recent_default"`
	APIRecentMax          int   `json:"api_recent_max"`
	// V6.4.1 AP E3: administrable archive hygiene. 0/unset means the documented
	// default (30 days / 2 GiB / 24 archives); values below the safe floor are
	// rejected by validation.
	ArchiveMaxAgeDays int   `json:"archive_max_age_days,omitempty"`
	ArchiveMaxBytes   int64 `json:"archive_max_bytes,omitempty"`
	ArchiveMaxCount   int   `json:"archive_max_count,omitempty"`
}
