// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// writeBootTrustBaseEvidence lays out the host evidence the probe always collects.
func writeBootTrustBaseEvidence(t *testing.T, root string) {
	t.Helper()
	writeBootTestFile(t, root, "/etc/os-release", "ID=astraeaos\nNAME=\"AstraeaOS\"\nVERSION_ID=\"0.1\"\n")
	writeBootTestFile(t, root, "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c", string([]byte{7, 0, 0, 0, 1}))
	writeBootTestFile(t, root, "/sys/kernel/security/lockdown", "none integrity [confidentiality]\n")
	writeBootTestFile(t, root, "/proc/cmdline", bootTrustTestCommandLine+"\n")
	writeBootTestFile(t, root, "/proc/sys/kernel/osrelease", "6.12.1-gaia\n")
	writeBootTestFile(t, root, "/sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n")
	writeBootTestFile(t, root, "/boot/vmlinuz-linux-hardened", "signed-kernel-image")
}

// writeBootTrustAttestationEvidence lays out a complete, cryptographically valid
// signed attestation fixture: pinned Ed25519 keys, live TPM sysfs PCR values, the
// systemd PCR-signature file, the signed fs-verity manifest and the canonical
// attestation document with its detached signature.
func writeBootTrustAttestationEvidence(t *testing.T, root, bootID string, now time.Time, selection []int) ed25519.PrivateKey {
	t.Helper()
	attestationKey := bootTrustTestKey(0x11)
	pcrPolicyKey := bootTrustTestKey(0x22)
	writeBootTrustPublicKey(t, root, bootAttestationPublicKeySource, attestationKey.Public().(ed25519.PublicKey))
	writeBootTrustPublicKey(t, root, bootPCRPublicKeySource, pcrPolicyKey.Public().(ed25519.PublicKey))

	commandLine := bootTrustTestCommandLine
	if existing, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(strings.TrimPrefix("/proc/cmdline", "/")))); err == nil {
		commandLine = normalizeBootCommandLine(string(existing))
	}
	if !strings.Contains(commandLine, "astraeaos.mode=") {
		commandLine = normalizeBootCommandLine(commandLine + " astraeaos.mode=runtime astraeaos.slot=A")
	}
	writeBootTestFile(t, root, "/proc/cmdline", commandLine+"\n")
	writeBootTestFile(t, root, "/proc/sys/kernel/random/boot_id", bootID+"\n")
	bootTime := now.Add(-time.Hour)
	writeBootTestFile(t, root, "/proc/stat", fmt.Sprintf("cpu  1 2 3 4 5 6 7 8\nbtime %d\n", bootTime.Unix()))

	values := make(map[int][]byte, len(selection))
	pcrValues := make(map[string]any, len(selection))
	for _, index := range selection {
		digest := bootTrustSHA256([]byte(fmt.Sprintf("gedefense-pcr-%d", index)))
		values[index] = digest
		pcrValues[strconv.Itoa(index)] = hex.EncodeToString(digest)
		writeBootTestFile(t, root, fmt.Sprintf("/sys/class/tpm/tpm0/pcr-sha256/%d", index), hex.EncodeToString(digest)+"\n")
	}
	policySignatureRaw := []byte(`{"sha256":[{"pcrs":[149,26,0],"pkfp":"0000","pol":"0000","sig":""}]}`)
	writeBootTestFile(t, root, bootPCRPolicySource, string(policySignatureRaw))
	policyDigest, err := bootPolicyPCRDigest(selection, values, nil)
	if err != nil {
		t.Fatal(err)
	}

	generatedAt := now.Add(-time.Minute).UTC()
	verityFiles := []localBootVerityFile{
		{Path: "/usr/lib/astraeaos/astraeaos-boot-attestation", SHA256: strings.Repeat("1", 64)},
		{Path: "/usr/share/astraeaos/boot-trust/pcr-public.pem", SHA256: strings.Repeat("2", 64)},
	}
	manifest := map[string]any{
		"schema":     bootVerityManifestSchema,
		"created_at": generatedAt.Format(time.RFC3339),
		"files": []any{
			map[string]any{"path": verityFiles[0].Path, "sha256": verityFiles[0].SHA256},
			map[string]any{"path": verityFiles[1].Path, "sha256": verityFiles[1].SHA256},
		},
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	writeBootTestFile(t, root, bootVerityManifestSource, string(manifestRaw))
	writeBootTestFile(t, root, bootVeritySignatureSource,
		hex.EncodeToString(ed25519.Sign(attestationKey, bootTrustSHA256(manifestRaw)))+"\n")
	measurementDigest, err := bootVerityMeasurementDigest(verityFiles)
	if err != nil {
		t.Fatal(err)
	}

	pcrPublicKeyRaw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(bootPCRPublicKeySource, "/"))))
	if err != nil {
		t.Fatal(err)
	}
	pcrPublicKeyFingerprint, err := pemPublicKeyDERDigest(pcrPublicKeyRaw)
	if err != nil {
		t.Fatal(err)
	}

	document := map[string]any{
		"schema":               bootAttestationSchema,
		"status":               "verified",
		"boot_identity":        "runtime-A",
		"boot_id":              bootID,
		"generated_at":         generatedAt.Format(time.RFC3339),
		"nonce":                strings.Repeat("a", 64),
		"boot_epoch":           bootTime.Unix(),
		"signing_mode":         "external-hsm",
		"secure_boot":          true,
		"hardware_attestation": "verified",
		"attestation_reason":   nil,
		"kernel_command_line":  commandLine,
		"pcr": map[string]any{
			"public_key_sha256": pcrPublicKeyFingerprint,
			"signature_sha256":  hex.EncodeToString(bootTrustSHA256(policySignatureRaw)),
			"selection":         selection,
			"policy_digest":     hex.EncodeToString(policyDigest),
			"values":            pcrValues,
			"source":            "sysfs",
		},
		"filesystem_integrity": map[string]any{
			"status":             "verified",
			"method":             "FS_IOC_MEASURE_VERITY",
			"manifest_sha256":    hex.EncodeToString(bootTrustSHA256(manifestRaw)),
			"files_measured":     len(verityFiles),
			"measurement_digest": measurementDigest,
		},
	}
	writeBootTrustSignedAttestation(t, root, document, attestationKey)
	return attestationKey
}

func writeBootTrustSignedAttestation(t *testing.T, root string, document map[string]any, key ed25519.PrivateKey) {
	t.Helper()
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	writeBootTestFile(t, root, bootAttestationSource, string(raw))
	writeBootTestFile(t, root, bootAttestationSignatureSource,
		hex.EncodeToString(ed25519.Sign(key, bootTrustSHA256(raw)))+"\n")
}

func tamperBootTrustAttestation(t *testing.T, root string, mutate func(map[string]any)) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(bootAttestationSource, "/")))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	mutate(document)
	writeBootTrustSignedAttestation(t, root, document, bootTrustTestKey(0x11))
}

func writeBootTrustPublicKey(t *testing.T, root, unixPath string, public ed25519.PublicKey) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	writeBootTestFile(t, root, unixPath, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})))
}

func requireBootTrustAttestationState(t *testing.T, report BootTrustReport, state string) {
	t.Helper()
	evidence := bootEvidence(report, "measured-boot-attestation")
	if evidence.State != state {
		t.Fatalf("attestation state=%s want=%s (summary=%q)", evidence.State, state, evidence.Summary)
	}
}

func writeBootTestFile(t *testing.T, root, unixPath, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(unixPath, "/")))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func bootEvidence(report BootTrustReport, id string) BootTrustEvidence {
	for _, item := range report.Items {
		if item.ID == id {
			return item
		}
	}
	return BootTrustEvidence{}
}

func bootEvidenceState(report BootTrustReport, id string) string {
	return bootEvidence(report, id).State
}
