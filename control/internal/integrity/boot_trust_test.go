// STATUS: DIAMANT VGT SUPREME

package integrity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	bootTrustTestBootID      = "018f1f4e-3362-7d02-b6b9-1eebbc15f001"
	bootTrustTestCommandLine = "quiet init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on module.sig_enforce=1 astraeaos.mode=runtime astraeaos.slot=A"
)

func bootTrustTestKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func bootTrustSHA256(value []byte) []byte {
	digest := sha256.Sum256(value)
	return digest[:]
}

func TestBootTrustCollectsAstraeaOSEvidenceWithoutLeakingCmdline(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTestFile(t, root, "/etc/os-release", "ID=astraeaos\nNAME=\"AstraeaOS\"\nVERSION_ID=\"0.1\"\n")
	writeBootTestFile(t, root, "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", string([]byte{7, 0, 0, 0, 1}))
	writeBootTestFile(t, root, "/sys/kernel/security/lockdown", "none integrity [confidentiality]\n")
	writeBootTestFile(t, root, "/proc/cmdline", "root=UUID=123 rd.luks.key=supersecret init_on_alloc=1 init_on_free=1 randomize_kstack_offset=on module.sig_enforce=1\n")
	writeBootTestFile(t, root, "/proc/sys/kernel/osrelease", "6.12.1-gaia\n")
	writeBootTestFile(t, root, "/sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n")
	writeBootTestFile(t, root, "/boot/vmlinuz-linux-hardened", "signed-kernel-image")
	if err := os.MkdirAll(filepath.Join(root, "sys", "class", "tpm", "tpm0"), 0o700); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 7, 28, 15, 0, 0, 0, time.UTC)
	collector := NewBootTrustCollectorForTest(root, true, func() time.Time { return now })
	report := collector.Collect()
	if !report.AstraeaOS || report.DistroID != "astraeaos" || report.ClaimLevel != "evidence-only" {
		t.Fatalf("unexpected report identity: %+v", report)
	}
	if got := bootEvidenceState(report, "secure-boot"); got != BootStateEnabled {
		t.Fatalf("secure boot state=%s", got)
	}
	if got := bootEvidenceState(report, "kernel-lockdown"); got != BootStateEnabled {
		t.Fatalf("lockdown state=%s", got)
	}
	if got := bootEvidenceState(report, "cgroup-v2"); got != BootStateObserved {
		t.Fatalf("cgroup state=%s", got)
	}
	if got := bootEvidenceState(report, "gaia-cells"); got != BootStateNotAvailable {
		t.Fatalf("Gaia Cells must not be inferred from unrelated host state: %s", got)
	}
	encoded, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "supersecret") || strings.Contains(string(encoded), "rd.luks.key") {
		t.Fatal("raw kernel command line leaked into report")
	}
	cmdline := bootEvidence(report, "kernel-cmdline")
	if cmdline.Digest == "" || !strings.Contains(cmdline.Evidence, "module.sig_enforce=1") {
		t.Fatalf("cmdline evidence incomplete: %+v", cmdline)
	}
	if got := bootEvidenceState(report, "measured-boot-attestation"); got != BootStateNotAvailable {
		t.Fatalf("absent attestation must not be reported as trusted evidence: %s", got)
	}
}

// TestBootTrustVerifiesSignedAttestation is the positive regression for FIND-008:
// a correctly Ed25519-signed attestation whose live TPM PolicyPCR digest (read
// from the kernel sysfs PCR files) and signed fs-verity manifest both match the
// signed document is the only way the probe may raise the local-attestation claim
// level.
func TestBootTrustVerifiesSignedAttestation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})

	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if report.ClaimLevel != bootClaimAttestation {
		t.Fatalf("claim level=%s want=%s", report.ClaimLevel, bootClaimAttestation)
	}
	if report.Status != BootTrustStatusVerified {
		t.Fatalf("report status=%s", report.Status)
	}
	evidence := bootEvidence(report, "measured-boot-attestation")
	if evidence.State != BootStateEnabled || evidence.Digest == "" {
		t.Fatalf("attestation evidence=%+v", evidence)
	}
	marshaled, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(marshaled), strings.Repeat("a", 64)) {
		t.Fatal("attested PCR readout leaked into the API report")
	}
}

// TestBootTrustRejectsUnsignedAttestation covers requirement (a): a syntactically
// valid document with valid 64-character hex digests but without a detached
// signature must never be reported as ENABLED.
func TestBootTrustRejectsUnsignedAttestation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	if err := os.Remove(filepath.Join(root, "run", "astraeaos", "boot-attestation.sig")); err != nil {
		t.Fatal(err)
	}
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel == bootClaimAttestation {
		t.Fatal("unsigned attestation raised the local-attestation claim level")
	}
}

// TestBootTrustRejectsWrongAttestationSignature covers the forged-signature half
// of requirement (a).
func TestBootTrustRejectsWrongAttestationSignature(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	writeBootTestFile(t, root, bootAttestationSignatureSource, strings.Repeat("00", ed25519.SignatureSize)+"\n")
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel == bootClaimAttestation {
		t.Fatal("wrongly signed attestation raised the local-attestation claim level")
	}
}

// TestBootTrustRejectsTamperedPCRReadout covers requirement (c): a validly signed
// document whose PCR values no longer match the live TPM readout is FAILED.
func TestBootTrustRejectsTamperedPCRReadout(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	replacement := bootTrustSHA256([]byte("tampered-live-pcr"))
	writeBootTestFile(t, root, "/sys/class/tpm/tpm0/pcr-sha256/4", hex.EncodeToString(replacement)+"\n")
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel == bootClaimAttestation {
		t.Fatal("attestation with a diverging live PCR was accepted")
	}
}

// TestBootTrustRejectsResignedPCRTampering proves that even an attacker who holds
// the pinned attestation signing key cannot substitute TPM measurements: the live
// kernel PCR readout must still match.
func TestBootTrustRejectsResignedPCRTampering(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	tamperBootTrustAttestation(t, root, func(document map[string]any) {
		pcr, ok := document["pcr"].(map[string]any)
		if !ok {
			t.Fatal("attestation fixture has no PCR object")
		}
		values, ok := pcr["values"].(map[string]any)
		if !ok {
			t.Fatal("attestation fixture has no PCR values")
		}
		values["0"] = hex.EncodeToString(bootTrustSHA256([]byte("forged-pcr-0")))
	})
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel == bootClaimAttestation {
		t.Fatal("re-signed but tampered PCR evidence raised the local-attestation claim level")
	}
}

// TestBootTrustRejectsTamperedVerityManifest proves the signed fs-verity manifest
// is part of the trust chain: changing the manifest breaks both the detached
// signature and the attested measurement digest.
func TestBootTrustRejectsTamperedVerityManifest(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	manifestPath := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(bootVerityManifestSource, "/")))
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "/usr/share/astraeaos/boot-trust/pcr-public.pem", "/usr/share/astraeaos/boot-trust/pcr-public-evil.pem", 1)
	if tampered == string(raw) {
		t.Fatal("manifest fixture could not be tampered")
	}
	if err := os.WriteFile(manifestPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel == bootClaimAttestation {
		t.Fatal("a tampered fs-verity manifest raised the local-attestation claim level")
	}
}

func TestBootTrustRejectsAttestationFromAnotherBoot(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	writeBootTestFile(t, root, "/proc/sys/kernel/random/boot_id", "018f1f4e-3362-7d02-b6b9-1eebbc15f002\n")
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
	if report.ClaimLevel != "evidence-only" {
		t.Fatalf("unexpected claim level=%s", report.ClaimLevel)
	}
}

func TestBootTrustRejectsStaleAttestation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	tamperBootTrustAttestation(t, root, func(document map[string]any) {
		document["generated_at"] = now.Add(-2 * time.Hour).Format(time.RFC3339)
	})
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
}

func TestBootTrustRejectsAttestationWithoutPinnedKey(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTrustBaseEvidence(t, root)
	now := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	writeBootTrustAttestationEvidence(t, root, bootTrustTestBootID, now, []int{0, 2, 4, 7, 9, 11, 12})
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(bootAttestationPublicKeySource, "/")))); err != nil {
		t.Fatal(err)
	}
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	requireBootTrustAttestationState(t, report, BootStateWarning)
}

// TestBootTrustPolicyPCRDigestMatchesSystemdVectors pins the TPM2 PolicyPCR digest
// computation to the official systemd test vectors (src/test/test-tpm2.c,
// TEST(calculate_policy_pcr)). A wrong formula would silently never verify a
// genuine signed PCR policy.
func TestBootTrustPolicyPCRDigestMatchesSystemdVectors(t *testing.T) {
	t.Parallel()
	vectors := map[int]string{
		0:  "2124793cbbe60c3a8637d3b84a5d054e87c351e1469a285acc04755e8b204dec",
		1:  "bf7592f18adcfdc549fc0b94939f5069a24697f9cff4a0dca29014767b97559d",
		2:  "4b00cff9dee3a364979b2dc241b34568a8ad49fcf2713df259e47dff8875feed",
		3:  "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
		4:  "368f85b3013041dfe203faaa364f00b07c5da7b1e5f1dbf2efb06fa6b9bd92de",
		5:  "c97c40369691c8e4aa78fb3a52655cd193b780a838b8e23f5f476576919db5e5",
		6:  "3d458cfe55cc03ea1f443f1562beec8df51c75e14a9fcf9a7234a13f198e7969",
		7:  "aa1154c9e0a774854ccbed4c8ce7e9b906b3d700a1a8db1772d0341a62dbe51b",
		8:  "cfde439a2c06af3479ca6bdc60429b90553d65300c5cfcc40004a08c6b5ad81a",
		9:  "9c2bac22ef5ec84fcdb71c3ebf776cba1247e5da980e5ee08e45666a2edf0b8b",
		10: "9885873f4d7348199ad286f8f2476d4f866940950f6f9fb9f945ed352dbdcbd2",
		11: "42400ab950d21aa79d12cc4fdef67d1087a39ad64900619831c0974dbae54e44",
		12: "767d064382e56ca1ad3bdcc6bc596112e6c2008b593d3570d24c2bfa64c4628c",
		13: "30c16133175959408c9745d8dafadef5daf4b39cb2be04df0d60089bd46d3cc4",
		14: "e3991b7ddd47be7e92726a832d6874c5349b52b789fa0db8b558c69fea29574e",
		15: "852dae3ecb992bdeb13d6002fefeeffdd90feca8b378d56681ef2c885d0e5137",
	}
	values := make(map[int][]byte, len(vectors))
	for index, encoded := range vectors {
		decoded, err := hex.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		values[index] = decoded
	}
	first, err := bootPolicyPCRDigest([]int{4, 7, 8}, values, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(first), "76532a0e16f7e6bf6b02918c11f75d99d729fab0cc81d0df2c4284a2c4fe6e05"; got != want {
		t.Fatalf("PolicyPCR vector 1=%s want=%s", got, want)
	}
	second, err := bootPolicyPCRDigest([]int{4, 7, 8}, values, first)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(second), "97e64bcabb64c1fa4b726528644926c8029f5b4458b0575c98c04fe225629a0b"; got != want {
		t.Fatalf("PolicyPCR extended vector=%s want=%s", got, want)
	}
	all := make([]int, 0, 16)
	for index := 0; index < 16; index++ {
		all = append(all, index)
	}
	first, err = bootPolicyPCRDigest(all, values, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(first), "22be4f1674f792d6345cea9427701068f0e8d9f42755dcc0e927e545a68f9c13"; got != want {
		t.Fatalf("PolicyPCR 16-PCR vector=%s want=%s", got, want)
	}
	second, err = bootPolicyPCRDigest(all, values, first)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(second), "7481fd1b116078eb3ac2456e4ad542c9b46b9b8eb891335771ca8e7c8f8e4415"; got != want {
		t.Fatalf("PolicyPCR 16-PCR extended vector=%s want=%s", got, want)
	}
}

func TestBootTrustCacheReturnsDefensiveCopy(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeBootTestFile(t, root, "/etc/os-release", "ID=astraeaos\n")
	now := time.Date(2026, 7, 28, 15, 0, 0, 0, time.UTC)
	collector := NewBootTrustCollectorForTest(root, true, func() time.Time { return now })
	first := collector.Collect()
	first.Items[0].Summary = "tampered by caller"
	second := collector.Collect()
	if second.Items[0].Summary == "tampered by caller" {
		t.Fatal("cached report alias exposed mutable internal state")
	}
	if !second.GeneratedAt.Equal(now) {
		t.Fatalf("unexpected cached timestamp: %s", second.GeneratedAt)
	}
}

func TestBootTrustRejectsSymlinkEvidence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("ID=astraeaos\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "etc", "os-release")
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, target); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	now := time.Date(2026, 7, 28, 15, 0, 0, 0, time.UTC)
	report := NewBootTrustCollectorForTest(root, true, func() time.Time { return now }).Collect()
	if report.AstraeaOS || report.DistroID != "" {
		t.Fatalf("symlink evidence must be rejected: %+v", report)
	}
}
