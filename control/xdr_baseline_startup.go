// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Startup digest check against xdr-baseline.json.
//
// The runtime correlation path already classifies an own-component digest mismatch as
// XDR.SELF_TAMPER (unless a verified signed update window covers it), but that path needs a
// process event. A binary replaced while the service was running without its baseline being
// updated therefore stayed invisible until some later exec event happened to hit it - the
// live incident took more than seven hours to surface. The startup check closes that gap: the
// engine compares every product artifact against the approved baseline once, immediately
// raising the same XDR.SELF_TAMPER/degradation evidence instead of waiting for exec.

import (
	"fmt"
	"log"
	"sort"
	"strings"
)

// baselineArtifactCheck is one own component whose bytes differ from the approved baseline.
// Missing is true when the artifact could not be read at all (ProductArtifactMismatch then
// returns an empty observed digest).
type baselineArtifactCheck struct {
	Path     string
	Expected string
	Observed string
	Missing  bool
}

// baselineArtifactMismatches compares every product artifact against the approved baseline.
//
// It returns only real mismatches: a nil baseline, a baseline without a profile/digest for an
// artifact, or an artifact outside the installation's own set does not produce one. The
// result is sorted by path so log/evidence order is deterministic.
func baselineArtifactMismatches(baseline *XDRBaseline) []baselineArtifactCheck {
	if baseline == nil {
		return nil
	}
	paths := productArtifactPaths()
	checks := make([]baselineArtifactCheck, 0, len(paths))
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if _, duplicate := seen[path]; duplicate {
			continue
		}
		seen[path] = struct{}{}
		expected, observed, mismatch := baseline.ProductArtifactMismatch(path)
		if !mismatch {
			continue
		}
		checks = append(checks, baselineArtifactCheck{
			Path:     path,
			Expected: expected,
			Observed: observed,
			Missing:  observed == "",
		})
	}
	sort.Slice(checks, func(i, j int) bool { return checks[i].Path < checks[j].Path })
	return checks
}

// shortBaselineDigest bounds digest text for the aggregated journal line and preflight detail.
func shortBaselineDigest(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "unreadable"
	}
	if len(value) > 12 {
		return value[:12] + "..."
	}
	return value
}

// reportStartupBaselineMismatches applies the one-shot startup decision.
//
// A change covered by the currently open signed update window is expected deployment, not
// tampering: it is counted and named in the aggregated line but produces no incident. Every
// other mismatch is an immediate self-tamper: the same critical XDR.SELF_TAMPER incident,
// degradation cause and state event the runtime path produces, raised here without waiting
// for an exec event. Exactly one aggregated journal line is written per startup; it carries
// counts and at most five bounded paths, never a digest flood.
func (e *XDREngine) reportStartupBaselineMismatches(checks []baselineArtifactCheck, checked int) {
	if e == nil {
		return
	}
	covered := 0
	tampered := 0
	boundedPaths := make([]string, 0, 5)
	for _, check := range checks {
		identity := resolvedIdentity(check.Path)
		if e.updateWindowCovers(identity, check.Observed, check.Missing) {
			covered++
			continue
		}
		observed := check.Observed
		if observed == "" {
			observed = "missing"
		}
		reason := fmt.Sprintf(
			"GeDefense component digest differs from the approved baseline at startup (approved=%s observed=%s); deploy updates only via signed A/B bundle/installer so xdr-baseline.json matches atomically",
			check.Expected, observed,
		)
		e.selfTamper(check.Path, observed, reason)
		tampered++
		if len(boundedPaths) < 5 {
			boundedPaths = append(boundedPaths, check.Path)
		}
	}
	paths := "none"
	if len(boundedPaths) > 0 {
		paths = strings.Join(boundedPaths, ",")
	}
	log.Printf(
		"xdr startup baseline check: checked=%d mismatched=%d covered=%d tampered=%d paths=%s",
		checked, len(checks), covered, tampered, paths,
	)
}
