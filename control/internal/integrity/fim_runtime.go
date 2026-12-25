// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package integrity

import (
	"context"
	"fmt"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// RunFIM drives the periodic verification. The interval and the enablement flag
// are re-read from the published Fabric revision on every cycle, so an operator
// change takes effect on the next scheduling decision without a restart.
//
// The runner writes only through the narrow state.EventSink port; *State in the
// composition root satisfies it. Layer 3 never imports the root State hub.
func RunFIM(ctx context.Context, sink state.EventSink, engine *FIMEngine, store *settings.SettingsStore) {
	lastOutcome := ""
	scan := func() {
		if engine.Status().Generation == 0 {
			return
		}
		if !engine.Enabled() {
			return
		}
		summary, err := engine.Scan()
		outcome := fmt.Sprintf(
			"verified=%d tampered=%d missing=%d new=%d errors=%d",
			summary.Verified, summary.Tampered, summary.Missing, summary.New, summary.Errors,
		)
		if err != nil {
			outcome = "scan-error"
		}
		if outcome == lastOutcome {
			return
		}
		lastOutcome = outcome
		switch {
		case err != nil:
			sink.AddEvent(state.Event{
				Severity: "critical", Kind: "fim.scan_failed", Source: "integrity",
				Message: "Protected-path verification failed safely",
			})
		case summary.Tampered > 0 || summary.Missing > 0 || summary.New > 0 || summary.Errors > 0:
			sink.AddEvent(state.Event{
				Severity: "critical", Kind: "fim.deviation", Source: "integrity",
				Message: "Protected-path deviation detected: " + outcome,
			})
		default:
			sink.AddEvent(state.Event{
				Severity: "info", Kind: "fim.verified", Source: "integrity",
				Message: "Encrypted integrity baseline verified: " + outcome,
			})
		}
	}
	scan()
	for {
		interval := time.Duration(settings.DefaultIntegrityFabricSettings(settings.Config{}).FIM.IntervalSeconds) * time.Second
		if store != nil {
			configured := settings.EffectiveIntegritySettings(store.Get()).FIM.IntervalSeconds
			if configured >= 30 {
				interval = time.Duration(configured) * time.Second
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			scan()
		}
	}
}

// RunPackageIntegrity gates the scheduled package-integrity loop on the
// administrable enablement flag. The historical runPackageIntegrity entrypoint
// is kept 1:1 even though the root runtime does not currently start it (it is
// dead code on HEAD and W4-I1 preserves it rather than deleting behaviour).
//
// The runner writes only through the narrow state.EventSink port; *State in the
// composition root satisfies it. Layer 3 never imports the root State hub.
func RunPackageIntegrity(ctx context.Context, sink state.EventSink, scanner *PackageIntegrityScanner, store *settings.SettingsStore) {
	for {
		interval := time.Duration(settings.DefaultIntegrityFabricSettings(settings.Config{}).Packages.IntervalHours) * time.Hour
		run := false
		if store != nil {
			policy := settings.EffectiveIntegritySettings(store.Get()).Packages
			if policy.IntervalHours >= 1 {
				interval = time.Duration(policy.IntervalHours) * time.Hour
			}
			run = policy.Enabled && policy.AutoScan
		}
		if run && scanner != nil && !scanner.Status().Running {
			if err := scanner.Start(nil); err != nil && sink != nil {
				sink.AddEvent(state.Event{Severity: "warning", Kind: "package_integrity.scan_failed", Source: "integrity",
					Message: "Scheduled package integrity verification could not start"})
			}
		}
		if !run {
			// A disabled schedule still re-reads the policy regularly so
			// re-enabling it does not require a restart.
			interval = 60 * time.Second
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}
