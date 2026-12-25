// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

func TestTitanTrustAuthorizationLadder(t *testing.T) {
	t.Parallel()
	t.Run("explicit allowlist authorizes a regular file", func(t *testing.T) {
		var target string
		rig := newTestRig(t, func(rig *testRig) {
			target = filepath.Join(rig.root, "allowed.conf")
			rig.cfg.Allowlist = []string{target}
		})
		path := rig.write("allowed.conf", "content")
		event := rig.observe(path, ChangeModified)
		if event.TrustState != TrustAuthorized || event.Severity != "info" || event.Response != ResponseObserved {
			t.Fatalf("allowlisted change not authorized: %+v", event)
		}
		if event.AuthorizationReason == "" {
			t.Fatal("authorized event has no authorization reason")
		}
	})

	t.Run("approved FIM baseline authorizes matching content", func(t *testing.T) {
		var target string
		rig := newTestRig(t, func(rig *testRig) {
			target = filepath.Join(rig.root, "baseline.conf")
		})
		rig.fim.set(target, "approved-content")
		path := rig.write("baseline.conf", "approved-content")
		event := rig.observe(path, ChangeAttributes)
		if event.TrustState != TrustAuthorized {
			t.Fatalf("baseline match not authorized: %+v", event)
		}
	})

	t.Run("package ownership without approval is tolerated, not authorized", func(t *testing.T) {
		var target string
		rig := newTestRig(t, func(rig *testRig) {})
		target = filepath.Join(rig.root, "package-owned.conf")
		rig.packages.own(target, "dpkg", "openssl")
		path := rig.write("package-owned.conf", "vendor content")
		event := rig.observe(path, ChangeModified)
		if event.TrustState != TrustTolerated || event.Severity != "low" {
			t.Fatalf("package evidence raised trust without approval: %+v", event)
		}
		if !strings.Contains(event.AuthorizationReason, "openssl") {
			t.Fatalf("package evidence missing from reason: %+v", event)
		}
	})

	t.Run("unknown file without evidence is unexpected", func(t *testing.T) {
		rig := newTestRig(t, nil)
		path := rig.write("unknown.bin", "payload")
		event := rig.observe(path, ChangeCreated)
		if event.TrustState != TrustUnexpected || event.Severity != "medium" {
			t.Fatalf("missing evidence did not lower trust: %+v", event)
		}
	})

	t.Run("development root is tolerated, never authorized", func(t *testing.T) {
		var devRoot string
		rig := newTestRig(t, func(rig *testRig) {
			devRoot = filepath.Join(rig.root, "dev")
			rig.cfg.DevelopmentRoots = []string{devRoot}
		})
		path := rig.write("dev/tool.sh", "#!/bin/sh\n")
		event := rig.observe(path, ChangeCreated)
		if event.TrustState != TrustTolerated {
			t.Fatalf("development root was treated as authorization: %+v", event)
		}
	})

	t.Run("protected baseline deviation is unexpected without context", func(t *testing.T) {
		var target, protected string
		rig := newTestRig(t, func(rig *testRig) {
			protected = filepath.Join(rig.root, "protected")
			rig.cfg.ProtectedPaths = []string{protected}
			target = filepath.Join(protected, "sshd_config")
		})
		rig.fim.set(target, "approved")
		path := rig.write("protected/sshd_config", "tampered")
		event := rig.observe(path, ChangeModified)
		if event.TrustState != TrustUnexpected || event.Severity != "high" {
			t.Fatalf("protected deviation not high severity: %+v", event)
		}
	})

	t.Run("protected deviation with temporal XDR context is compromised", func(t *testing.T) {
		var target string
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.ProtectedPaths = []string{filepath.Join(rig.root, "protected")}
			rig.xdrContext.count = 2
		})
		target = filepath.Join(rig.root, "protected", "authorized_keys")
		rig.fim.set(target, "old-key")
		path := rig.write("protected/authorized_keys", "attacker-key")
		event := rig.observe(path, ChangeModified)
		if event.TrustState != TrustCompromised || event.Severity != "critical" {
			t.Fatalf("multi-signal protected deviation not compromised: %+v", event)
		}
		if event.CorrelationQuality != CorrelationTemporal {
			t.Fatalf("temporal context mislabelled: %+v", event)
		}
	})

	t.Run("allowlisted symlink is never authorized", func(t *testing.T) {
		var linkTarget string
		rig := newTestRig(t, func(rig *testRig) {
			linkTarget = filepath.Join(rig.root, "link.conf")
			rig.cfg.Allowlist = []string{linkTarget}
		})
		real := rig.write("real.conf", "data")
		if err := os.Symlink(real, linkTarget); err != nil {
			t.Skipf("symlink not available: %v", err)
		}
		event := rig.observe(linkTarget, ChangeCreated)
		if event.TrustState == TrustAuthorized {
			t.Fatalf("symlink was authorized: %+v", event)
		}
		if !strings.Contains(event.AuthorizationReason, "symlink") {
			t.Fatalf("symlink reason missing: %+v", event)
		}
	})

	t.Run("missing object identity is not authorized", func(t *testing.T) {
		rig := newTestRig(t, nil)
		missing := filepath.Join(rig.root, "never-existed.bin")
		event := rig.observe(missing, ChangeCreated)
		if event.TrustState == TrustAuthorized || event.SHA256 != "" {
			t.Fatalf("missing identity was fabricated: %+v", event)
		}
	})
}

func TestTitanResponseModes(t *testing.T) {
	t.Parallel()
	t.Run("OBSERVE never contains", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.Armed = true
			rig.cfg.AutoContain = true
		})
		event := rig.observe(rig.write("observe.bin", "x"), ChangeCreated)
		if event.TrustState != TrustUnexpected || event.Response != ResponseObserved {
			t.Fatalf("observe mode acted: %+v", event)
		}
		if rig.containment.callCount() != 0 {
			t.Fatal("observe mode called the containment engine")
		}
	})

	t.Run("CONTAIN disarmed takes no action", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.Mode = string(config.TitanModeContain)
			rig.cfg.Armed = false
			rig.cfg.AutoContain = true
		})
		event := rig.observe(rig.write("contain-disarmed.bin", "x"), ChangeCreated)
		if event.Response != ResponseNoAction || rig.containment.callCount() != 0 {
			t.Fatalf("disarmed containment acted: %+v", event)
		}
	})

	t.Run("CONTAIN armed with verification contains", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.Mode = string(config.TitanModeContain)
			rig.cfg.Armed = true
			rig.cfg.AutoContain = true
		})
		event := rig.observe(rig.write("contain.bin", "x"), ChangeCreated)
		if event.Response != ResponseContained || event.Containment != "CONTAINED" || event.QuarantineID == "" {
			t.Fatalf("armed containment did not report verified containment: %+v", event)
		}
		if rig.containment.callCount() != 1 {
			t.Fatalf("containment engine calls = %d, want 1", rig.containment.callCount())
		}
		if got := rig.engine.Status().QuarantineCount; got != 1 {
			t.Fatalf("quarantine count = %d, want 1", got)
		}
	})

	t.Run("CONTAIN failure is never reported as success", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.Mode = string(config.TitanModeContain)
			rig.cfg.Armed = true
			rig.cfg.AutoContain = true
			rig.containment.fail = errors.New("injected privilege failure")
		})
		event := rig.observe(rig.write("contain-fail.bin", "x"), ChangeCreated)
		if event.Response != ResponseContainFailed || event.Containment != "FAILED" {
			t.Fatalf("failed containment was reported as %q: %+v", event.Response, event)
		}
		if !rig.evidence.hasKind("titan.auto_contain.failed") {
			t.Fatal("failed containment was not evidenced")
		}
	})

	t.Run("STRICT requires review for non-contained findings", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.cfg.Mode = string(config.TitanModeStrict)
			rig.cfg.Armed = false
		})
		target := filepath.Join(rig.root, "strict-tolerated.conf")
		rig.packages.own(target, "rpm", "vendor-tool")
		event := rig.observe(rig.write("strict-tolerated.conf", "x"), ChangeModified)
		if event.TrustState != TrustTolerated || event.Response != ResponseReviewRequired {
			t.Fatalf("strict tolerated change was not escalated for review: %+v", event)
		}
	})
}

func TestTitanManualContainment(t *testing.T) {
	t.Parallel()
	t.Run("verified containment is recorded and viewable", func(t *testing.T) {
		rig := newTestRig(t, nil)
		event := rig.observe(rig.write("manual-contain.bin", "evil"), ChangeCreated)
		response, err := rig.engine.Contain(context.Background(), event.ID, "operator contains a suspicious dropped file")
		if err != nil {
			t.Fatalf("containment failed: %v", err)
		}
		if response.Status != "CONTAINED" || response.Action != "QUARANTINE" || response.QuarantineID == "" {
			t.Fatalf("containment response is not honest: %+v", response)
		}
		if rig.containment.lastPath != event.Path {
			t.Fatalf("containment path = %q, want %q", rig.containment.lastPath, event.Path)
		}
		quarantine := rig.engine.Quarantine()
		if quarantine.Count != 1 || quarantine.Items[0].EventID != event.ID {
			t.Fatalf("quarantine view incomplete: %+v", quarantine)
		}
		updated, exists := rig.eventByID(event.ID)
		if !exists || updated.Containment != "CONTAINED" {
			t.Fatalf("contained event not updated: %+v", updated)
		}
	})

	t.Run("authorized changes are not contained", func(t *testing.T) {
		var target string
		rig := newTestRig(t, func(rig *testRig) {
			target = filepath.Join(rig.root, "authorized.bin")
			rig.cfg.Allowlist = []string{target}
		})
		event := rig.observe(rig.write("authorized.bin", "ok"), ChangeModified)
		response, err := rig.engine.Contain(context.Background(), event.ID, "operator tries to contain an authorized file")
		if err != nil {
			t.Fatal(err)
		}
		if response.Status != "REJECTED" || rig.containment.callCount() != 0 {
			t.Fatalf("authorized file was contained: %+v", response)
		}
	})

	t.Run("unavailable quarantine core fails closed", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) { rig.containment = nil })
		event := rig.observe(rig.write("unavailable.bin", "x"), ChangeCreated)
		response, err := rig.engine.Contain(context.Background(), event.ID, "operator requests unavailable containment")
		if err != nil {
			t.Fatal(err)
		}
		if response.Status != "UNAVAILABLE" || response.Action != "NONE" || response.Detail == "" {
			t.Fatalf("unavailable containment was not fail-closed: %+v", response)
		}
	})

	t.Run("transaction failure fails closed", func(t *testing.T) {
		rig := newTestRig(t, func(rig *testRig) {
			rig.containment.fail = errors.New("privileged core rejected the transaction")
		})
		event := rig.observe(rig.write("tx-fail.bin", "x"), ChangeCreated)
		response, err := rig.engine.Contain(context.Background(), event.ID, "operator requests containment that will fail")
		if err != nil {
			t.Fatal(err)
		}
		if response.Status != "UNAVAILABLE" || strings.Contains(response.Status, "CONTAINED") {
			t.Fatalf("transaction failure was reported as success: %+v", response)
		}
	})

	t.Run("unsafe paths are refused", func(t *testing.T) {
		rig := newTestRig(t, nil)
		outside := filepath.Join(t.TempDir(), "outside.bin")
		if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		event := rig.observe(outside, ChangeCreated)
		response, _ := rig.engine.Contain(context.Background(), event.ID, "operator requests containment of an outside path")
		if response.Status != "UNAVAILABLE" {
			t.Fatalf("outside-root containment not refused: %+v", response)
		}
		link := filepath.Join(rig.root, "unsafe-link")
		real := rig.write("unsafe-real.bin", "x")
		if err := os.Symlink(real, link); err == nil {
			linkEvent := rig.observe(link, ChangeCreated)
			linkResponse, _ := rig.engine.Contain(context.Background(), linkEvent.ID, "operator requests containment of a symlink")
			if linkResponse.Status == "CONTAINED" {
				t.Fatalf("symlink containment reported success: %+v", linkResponse)
			}
		}
		if err := rig.engine.validateContainSafePath(rig.cfg.PolicyFile); err == nil {
			// Policy file is outside the roots in this fixture, so either guard is
			// acceptable; the important part is that it is refused.
			t.Fatal("state document was accepted for containment")
		}
	})
}
