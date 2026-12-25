// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// fabricBootID is a valid lower-case RFC 4122 UUID so it satisfies the signed
// attestation contract while remaining a synthetic fixture value.
const fabricBootID = "018f1f4e-3362-7d02-b6b9-1eebbc15f0a1"

// bootTrustProbeFixture lays out a synthetic boot evidence tree under a temporary
// root so the administrable requirements can be exercised without a real TPM. A
// non-nil attestationPCRs selection provisions the fully signed attestation
// fixture (Ed25519 signature, live TPM PCR files and signed fs-verity manifest).
func bootTrustProbeFixture(t *testing.T, attestationPCRs []int) (*BootTrustCollector, string) {
	t.Helper()
	root := t.TempDir()
	write := func(relative string, data []byte) {
		path := filepath.Join(root, filepath.FromSlash(relative))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("etc/os-release", []byte("ID=astraeaos\nNAME=\"AstraeaOS\"\nVERSION_ID=\"4.2\"\n"))
	write("proc/cmdline", []byte("quiet init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on module.sig_enforce=1\n"))
	write("proc/sys/kernel/random/boot_id", []byte(fabricBootID+"\n"))
	write("sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
		append([]byte{0x06, 0x00, 0x00, 0x00}, 0x01))
	write("sys/kernel/security/lockdown", []byte("none [integrity] confidentiality\n"))
	if attestationPCRs != nil {
		writeBootTrustAttestationEvidence(t, root, fabricBootID, time.Unix(1700000000, 0).UTC(), attestationPCRs)
	}
	collector := NewBootTrustCollectorForTest(root, true, func() time.Time { return time.Unix(1700000000, 0).UTC() })
	return collector, root
}

func bootTrustItem(t *testing.T, report BootTrustReport, id string) BootTrustEvidence {
	t.Helper()
	for _, item := range report.Items {
		if item.ID == id {
			return item
		}
	}
	t.Fatalf("boot evidence item %q is missing from the report", id)
	return BootTrustEvidence{}
}

// TestBootTrustPCRPolicyDecidesTheAttestationVerdict proves the administrable PCR
// selection is the authority: an attestation that matches the compiled-in default
// is accepted, and the same document is rejected once the requirement narrows.
func TestBootTrustPCRPolicyDecidesTheAttestationVerdict(t *testing.T) {
	t.Parallel()
	collector, _ := bootTrustProbeFixture(t, []int{0, 2, 4, 7, 9, 11, 12})

	report := collector.Collect()
	if item := bootTrustItem(t, report, "measured-boot-attestation"); item.State != BootStateEnabled {
		t.Fatalf("baseline attestation was not accepted: %+v", item)
	}
	if report.ClaimLevel != "local-attestation" {
		t.Fatalf("claim level was not raised: %q", report.ClaimLevel)
	}

	// Narrowing the required selection must invalidate the same document, because
	// the attestation reports a different register set.
	settings := settings.DefaultBootTrustFabricSettings()
	settings.RequiredPCRSelection = []int{0, 1, 2}
	if err := collector.ApplyPolicy(settings); err != nil {
		t.Fatal(err)
	}
	report = collector.Collect()
	item := bootTrustItem(t, report, "measured-boot-attestation")
	if item.State != BootStateWarning {
		t.Fatalf("an attestation outside the required PCR policy was accepted: %+v", item)
	}
	if report.ClaimLevel == "local-attestation" {
		t.Fatal("claim level stayed raised after the PCR policy rejected the attestation")
	}

	// Widening it back is accepted again, proving the policy is live in both
	// directions rather than latched.
	settings.RequiredPCRSelection = []int{0, 2, 4, 7, 9, 11, 12}
	if err := collector.ApplyPolicy(settings); err != nil {
		t.Fatal(err)
	}
	if item := bootTrustItem(t, collector.Collect(), "measured-boot-attestation"); item.State != BootStateEnabled {
		t.Fatalf("restoring the PCR policy did not restore the verdict: %+v", item)
	}
}

// TestBootTrustDeclaredAnchorsBecomeViolations covers the three requirement
// switches: a missing anchor the operator declared mandatory must not be reported
// as a neutral platform property.
func TestBootTrustDeclaredAnchorsBecomeViolations(t *testing.T) {
	t.Parallel()
	collector, root := bootTrustProbeFixture(t, nil)
	baseline := collector.Collect()
	if item := bootTrustItem(t, baseline, "measured-boot-attestation"); item.State != BootStateNotAvailable {
		t.Fatalf("absent attestation was misreported: %+v", item)
	}

	settings := settings.DefaultBootTrustFabricSettings()
	settings.RequireAttestation = true
	settings.RequiredKernelArguments = []string{"init_on_alloc=1", "locking_not_present=1"}
	if err := collector.ApplyPolicy(settings); err != nil {
		t.Fatal(err)
	}
	report := collector.Collect()
	if item := bootTrustItem(t, report, "measured-boot-attestation"); item.State != BootStateWarning {
		t.Fatalf("required-but-absent attestation was not flagged: %+v", item)
	}
	cmdline := bootTrustItem(t, report, "kernel-cmdline")
	if cmdline.State != BootStateWarning {
		t.Fatalf("a required boot argument that is absent was not flagged: %+v", cmdline)
	}
	if cmdline.Evidence != "init_on_alloc=1" {
		t.Fatalf("kernel command line evidence leaked or mismatched: %q", cmdline.Evidence)
	}

	// Removing the unobtainable requirement restores ENABLED.
	settings.RequiredKernelArguments = []string{"init_on_alloc=1", "init_on_free=1", "randomize_kstack_offset=on", "module.sig_enforce=1"}
	if err := collector.ApplyPolicy(settings); err != nil {
		t.Fatal(err)
	}
	if item := bootTrustItem(t, collector.Collect(), "kernel-cmdline"); item.State != BootStateEnabled {
		t.Fatalf("satisfied boot arguments were not accepted: %+v", item)
	}

	// An unobservable lockdown requirement is reported as a violation, not as an
	// unknown platform property.
	if err := os.Remove(filepath.Join(root, "sys/kernel/security/lockdown")); err != nil {
		t.Fatal(err)
	}
	settings.RequireKernelLockdown = true
	settings.TTLSeconds = 5
	if err := collector.ApplyPolicy(settings); err != nil {
		t.Fatal(err)
	}
	if item := bootTrustItem(t, collector.Collect(), "kernel-lockdown"); item.State != BootStateWarning {
		t.Fatalf("required-but-unobservable lockdown was not flagged: %+v", item)
	}
}
