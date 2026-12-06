// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// Offline preflight projection of the XDR baseline digest check.
//
// The candidate/A-B preflight must show the digest divergence (so an operator sees it before
// the update) without blocking the update: at that moment the installed baseline legitimately
// still describes the old binaries. The check is therefore informational (required=false).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func findPreflightCheck(report PreflightReport, name string) *PreflightCheck {
	for index := range report.Checks {
		if report.Checks[index].Name == name {
			return &report.Checks[index]
		}
	}
	return nil
}

func preflightTestConfig(baselinePath string) (Config, string) {
	cfg := defaultConfig()
	cfg.XDR.BaselineFile = baselinePath
	cfg.Node.Interface = "lo"
	cfg.Defense.Allowlist = []string{"127.0.0.1/32"}
	cfg.Release.EmergencyStopFile = filepath.Join(os.TempDir(), "vgt-ap35-emergency-stop-must-not-exist")
	configPath := filepath.Join(os.TempDir(), "vgt-ap35-preflight-config.json")
	_ = os.Remove(configPath)
	_ = os.WriteFile(configPath, []byte("{}"), 0o600)
	return cfg, configPath
}

func TestPreflightShowsInformationalBaselineMismatch(t *testing.T) {
	_, approved := setupStartupBaselineArtifacts(t)
	baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
	writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
	target := productArtifactPaths()[0]
	if err := os.WriteFile(target, []byte("candidate-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg, configPath := preflightTestConfig(baselinePath)
	report := runPreflight(cfg, configPath, false)
	check := findPreflightCheck(report, "xdr-baseline-artifacts")
	if check == nil {
		t.Fatal("the preflight did not add the xdr-baseline-artifacts check")
	}
	if check.Passed {
		t.Fatalf("a digest divergence was reported as passed: %+v", check)
	}
	if check.Required {
		t.Fatal("the baseline digest check must be informational (required=false)")
	}
	if !strings.Contains(check.Detail, target) || !strings.Contains(check.Detail, "approved=") || !strings.Contains(check.Detail, "observed=") {
		t.Fatalf("the check detail lacks count/path/approved/observed evidence: %s", check.Detail)
	}
	// Adding an informational check must never change the overall verdict: an A/B candidate
	// preflight that runs against the still-installed baseline has to stay unblocked.
	withoutBaseline := cfg
	withoutBaseline.XDR.BaselineFile = ""
	baselineReport := runPreflight(withoutBaseline, configPath, false)
	if report.Passed != baselineReport.Passed {
		t.Fatalf("the informational check changed report.Passed: with=%v without=%v", report.Passed, baselineReport.Passed)
	}
	if baselineReport.Passed && !report.Passed {
		t.Fatal("an informational check blocked an otherwise passing preflight")
	}
}

func TestPreflightBaselineCheckPassesForMatchingArtifacts(t *testing.T) {
	_, approved := setupStartupBaselineArtifacts(t)
	baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
	writeStartupBaseline(t, baselinePath, artifactProfiles(approved))
	cfg, configPath := preflightTestConfig(baselinePath)
	report := runPreflight(cfg, configPath, false)
	check := findPreflightCheck(report, "xdr-baseline-artifacts")
	if check == nil {
		t.Fatal("the preflight did not add the xdr-baseline-artifacts check")
	}
	if !check.Passed || check.Required {
		t.Fatalf("matching artifacts must produce a passing informational check: %+v", check)
	}
}

func TestPreflightBaselineCheckAbsentWithoutBaselineFile(t *testing.T) {
	_, approved := setupStartupBaselineArtifacts(t)
	_ = approved
	cfg, configPath := preflightTestConfig("")
	report := runPreflight(cfg, configPath, false)
	if check := findPreflightCheck(report, "xdr-baseline-artifacts"); check != nil {
		t.Fatalf("a check was added without a configured baseline file: %+v", check)
	}

	missing := filepath.Join(t.TempDir(), "does-not-exist.json")
	cfg.XDR.BaselineFile = missing
	report = runPreflight(cfg, configPath, false)
	if check := findPreflightCheck(report, "xdr-baseline-artifacts"); check != nil {
		t.Fatalf("a check was added for a missing baseline file: %+v", check)
	}
}

func TestPreflightBaselineCheckReportsCorruptBaseline(t *testing.T) {
	baselinePath := filepath.Join(t.TempDir(), "xdr-baseline.json")
	if err := os.WriteFile(baselinePath, []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, configPath := preflightTestConfig(baselinePath)
	report := runPreflight(cfg, configPath, false)
	check := findPreflightCheck(report, "xdr-baseline-artifacts")
	if check == nil {
		t.Fatal("a corrupt baseline file was silently ignored")
	}
	if check.Passed || check.Required || !strings.Contains(check.Detail, "baseline unreadable") {
		t.Fatalf("corrupt baseline check is not informational evidence: %+v", check)
	}
}
