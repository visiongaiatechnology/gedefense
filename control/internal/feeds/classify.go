// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import (
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// ThreatLineKind classifies one downloaded line so the validation policy can
// distinguish "the feed is corrupt" from "the feed contains a family this
// deployment does not accept".
type ThreatLineKind int

const (
	ThreatLineAccepted ThreatLineKind = iota
	ThreatLineMalformed
	ThreatLineSkipped
	ThreatLineFiltered
)

// ClassifyThreatLine applies the administrable validation policy on top of the
// unconditional token whitelist and anti-poisoning filter.
func ClassifyThreatLine(line string, policy settings.ThreatIntelValidationSettings) (string, ThreatLineKind) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
		return "", ThreatLineSkipped
	}
	body := trimmed
	if idx := strings.IndexAny(body, "#;"); idx != -1 {
		body = strings.TrimSpace(body[:idx])
		if body == "" {
			return "", ThreatLineSkipped
		}
	}
	tok := strings.TrimRight(strings.Fields(body)[0], ";, ")
	value, ok := ParseThreatToken(tok)
	if !ok {
		return "", ThreatLineMalformed
	}
	if !policy.IPv4Allowed(value) || !policy.IPv6Allowed(value) {
		return "", ThreatLineFiltered
	}
	return value, ThreatLineAccepted
}
