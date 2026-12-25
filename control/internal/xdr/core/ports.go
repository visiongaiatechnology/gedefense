// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package core

// ThreatMatcher is the narrow read-only prefix lookup implemented by
// *feeds.ThreatIndex so internal/xdr/core never imports peer Layer-3 package
// internal/feeds.
type ThreatMatcher interface {
	ContainsString(ip string) bool
}
