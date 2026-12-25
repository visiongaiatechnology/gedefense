// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Tests for the operator-signed local boot baseline used on hosts without UEFI
// Secure Boot or a TPM, and for the explicit NOT_SUPPORTED platform verdict.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const localBootTestCmdline = "quiet init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on module.sig_enforce=1\n"

func newLocalBootTestRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeBootTestFile(t, root, "/etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n")
	writeBootTestFile(t, root, "/proc/sys/kernel/osrelease", "7.0.0-38-generic\n")
	writeBootTestFile(t, root, "/proc/cmdline", localBootTestCmdline)
	writeBootTestFile(t, root, "/sys/kernel/security/lockdown", "[none] integrity confidentiality\n")
	writeBootTestFile(t, root, "/sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n")
	writeBootTestFile(t, root, "/boot/vmlinuz-linux-hardened", "operator-signed-kernel-image")
	return root
}

// provisionLocalBootBaseline signs the operator document for the current fake
// boot artifacts with ML-DSA-87 (FIPS 204) and writes the pinned key, baseline
// and detached signature.
func provisionLocalBootBaseline(t *testing.T, root, kernel, cmdline, lockdown string) *pqc.PublicKey {
	t.Helper()
	privateKey, publicKey, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	kernelDigest := sha256.Sum256([]byte(kernel))
	cmdlineDigest := sha256.Sum256([]byte(cmdline))
	baseline := localSignedBootBaseline{
		Schema: localBootBaselineSchema, CreatedAt: time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC),
		KernelSHA256: hex.EncodeToString(kernelDigest[:]), KernelSource: "/boot/vmlinuz-linux-hardened",
		CmdlineSHA256: hex.EncodeToString(cmdlineDigest[:]), Lockdown: lockdown,
		Operator: "operator@visiongaia", Note: "local fallback for hosts without Secure Boot/TPM",
	}
	raw, err := json.Marshal(baseline)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := pqc.Sign(privateKey, pqc.DomainBootBaseline, raw)
	if err != nil {
		t.Fatal(err)
	}
	writeBootTestFile(t, root, localBootBaselinePath, string(raw))
	writeBootTestFile(t, root, localBootSignaturePath, hex.EncodeToString(signature)+"\n")
	writeBootTestFile(t, root, localBootPublicKeyPath, hex.EncodeToString(publicKey.Encode())+"\n")
	return publicKey
}

func TestBootTrustLocalBaselineVerifiesSignedBootArtifacts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	root := newLocalBootTestRoot(t)

	unsupported := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if unsupported.Status != BootTrustStatusNotSupported {
		t.Fatalf("host without firmware root of trust must report NOT_SUPPORTED, got %q", unsupported.Status)
	}
	if unsupported.HardwareRootOfTrust || unsupported.ClaimLevel != bootClaimEvidenceOnly {
		t.Fatalf("unexpected root-of-trust verdict: %+v", unsupported)
	}
	for _, reason := range []string{"no-uefi-secure-boot", "no-tpm", "no-astraeaos"} {
		found := false
		for _, got := range unsupported.NotSupportedReasons {
			if got == reason {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing platform fact %q in %+v", reason, unsupported.NotSupportedReasons)
		}
	}
	if before := bootEvidence(unsupported, "local-boot-baseline"); before.State != BootStateNotAvailable {
		t.Fatalf("a host without a provisioned baseline must report NOT_AVAILABLE, got %+v", before)
	}

	provisionLocalBootBaseline(t, root, "operator-signed-kernel-image", localBootTestCmdline, "none")
	verified := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if verified.ClaimLevel != bootClaimLocalBaseline || verified.Status != BootTrustStatusVerified {
		t.Fatalf("signed local baseline not verified: claim=%s status=%s", verified.ClaimLevel, verified.Status)
	}
	item := bootEvidence(verified, "local-boot-baseline")
	if item.State != BootStateEnabled || item.Digest == "" {
		t.Fatalf("local baseline evidence incomplete: %+v", item)
	}
}

func TestBootTrustLocalBaselineRejectsTamperedBootArtifacts(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	root := newLocalBootTestRoot(t)
	provisionLocalBootBaseline(t, root, "operator-signed-kernel-image", localBootTestCmdline, "none")
	if err := os.WriteFile(filepath.Join(root, "boot", "vmlinuz-linux-hardened"), []byte("replaced-kernel-image"), 0o600); err != nil {
		t.Fatal(err)
	}
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	item := bootEvidence(report, "local-boot-baseline")
	if item.State != BootStateWarning {
		t.Fatalf("tampered kernel image must be a warning, got %+v", item)
	}
	if report.ClaimLevel != bootClaimEvidenceOnly {
		t.Fatalf("tampered boot artifacts must not raise the claim level: %s", report.ClaimLevel)
	}
	if report.Status != BootTrustStatusObserve {
		t.Fatalf("configured-but-mismatching baseline must stay visible as OBSERVE, got %s", report.Status)
	}
}

func TestBootTrustLocalBaselineRejectsInvalidSignature(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	root := newLocalBootTestRoot(t)
	provisionLocalBootBaseline(t, root, "operator-signed-kernel-image", localBootTestCmdline, "none")
	writeBootTestFile(t, root, localBootSignaturePath, hex.EncodeToString(make([]byte, pqc.MLDSA87SignatureSize)))
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if item := bootEvidence(report, "local-boot-baseline"); item.State != BootStateWarning {
		t.Fatalf("invalid signature must be a warning, got %+v", item)
	}
	if report.ClaimLevel != bootClaimEvidenceOnly || report.Status != BootTrustStatusObserve {
		t.Fatalf("invalid signature raised trust: claim=%s status=%s", report.ClaimLevel, report.Status)
	}
}

func TestBootTrustLocalBaselineAcceptsBase64PublicKey(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	root := newLocalBootTestRoot(t)
	pub := provisionLocalBootBaseline(t, root, "operator-signed-kernel-image", localBootTestCmdline, "none")
	writeBootTestFile(t, root, localBootPublicKeyPath, base64.StdEncoding.EncodeToString(pub.Encode())+"\n")
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if item := bootEvidence(report, "local-boot-baseline"); item.State != BootStateEnabled {
		t.Fatalf("base64 ML-DSA-87 public key form was not accepted: %+v", item)
	}
}

func TestBootTrustLocalBaselineRejectsWrongDomainOrShortEd25519Key(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	root := newLocalBootTestRoot(t)
	provisionLocalBootBaseline(t, root, "operator-signed-kernel-image", localBootTestCmdline, "none")
	writeBootTestFile(t, root, localBootPublicKeyPath, hex.EncodeToString(make([]byte, 32))+"\n")
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if item := bootEvidence(report, "local-boot-baseline"); item.State != BootStateWarning {
		t.Fatalf("32-byte Ed25519 key must be rejected in V7.0.0: %+v", item)
	}
}
