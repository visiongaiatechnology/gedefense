// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

// archiveRetentionFromIntegrity projects the root settings document onto the
// evidence retention policy. The settings document itself stays in the root.
func ApplyArchiveRetentionFromIntegrity(settings *IntegrityFabricSettings) {
	if settings == nil {
		evidence.SetArchiveRetentionPolicy(evidence.DefaultArchiveRetentionPolicy())
		return
	}
	evidence.SetArchiveRetentionPolicy(evidence.ArchiveRetentionPolicy{
		MaxAgeDays: settings.Evidence.ArchiveMaxAgeDays,
		MaxBytes:   settings.Evidence.ArchiveMaxBytes,
		MaxCount:   settings.Evidence.ArchiveMaxCount,
	})
}
