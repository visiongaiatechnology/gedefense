// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package main

// builtinRuleScores reads the catalogue once. A rule's score has exactly one owner - the catalogue -
// so an operator switch can never silently change how loud a detection is.
var builtinRuleScores = func() map[string]int {
	return NewXDRRuleEngine().CommandRuleScores()
}()
