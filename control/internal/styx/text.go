// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

import (
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// BoundedText renders an error as one bounded status-text line: trimmed,
// whitespace-collapsed and capped at settings.StyxStatusErrorMaxBytes. It is
// shared by the phase-2 ingress status, the session readers and the policy
// syncer; the root compat facade keeps the historical boundedStyxText wrapper
// (16 root files: 15 non-StyX consumers + styx_policy.go) as a thin delegation.
func BoundedText(err error) string {
	if err == nil {
		return ""
	}
	text := strings.TrimSpace(strings.Join(strings.Fields(err.Error()), " "))
	if len(text) > settings.StyxStatusErrorMaxBytes {
		text = text[:settings.StyxStatusErrorMaxBytes]
	}
	return text
}
