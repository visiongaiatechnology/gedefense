// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

// Local boot-trust fallback for hosts without UEFI Secure Boot, a TPM or the
// AstraeaOS measured-boot attestation.
//
// On such a host the boot chain cannot be verified by firmware evidence, but it
// can still be verified by the operator: a signed baseline over the exact boot
// artifacts (kernel image digest, kernel command line digest, lockdown mode and
// Secure Boot expectation). In V7.0.0 the baseline is signed with an ML-DSA-87
// (FIPS 204) operator key pinned at a fixed path with context
// pqc.DomainBootBaseline; the probe verifies the signature before it compares a
// single field, and the claim level stays strictly below a platform attestation.
//
// When neither a platform attestation nor a signed baseline exists, the module
// reports NOT_SUPPORTED together with the host facts it observed. That is a
// platform property, not a failure: the boot layer is not red on a host that
// has no hardware root of trust to offer.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	BootTrustStatusVerified     = "VERIFIED"
	BootTrustStatusObserve      = "OBSERVE"
	BootTrustStatusNotSupported = "NOT_SUPPORTED"

	bootClaimEvidenceOnly  = "evidence-only"
	bootClaimLocalBaseline = "local-signed-baseline"
	bootClaimAttestation   = "local-attestation"

	localBootBaselinePath   = "/var/lib/vgt/gedefense/boot-baseline.json"
	localBootSignaturePath  = "/var/lib/vgt/gedefense/boot-baseline.json.sig"
	localBootPublicKeyPath  = "/etc/vgt/gedefense/boot-baseline.mldsa87.pub"
	localBootBaselineSchema = "vgt-gedefense-boot-baseline-v2"
	localBootMaxBytes       = int64(32 << 10)
	localBootMaxKeyBytes    = int64(16 << 10)
)

// localSignedBootBaseline is the signed operator document. It is intentionally
// small and versioned: a verifier that cannot read it exactly refuses it.
type localSignedBootBaseline struct {
	Schema        string    `json:"schema"`
	CreatedAt     time.Time `json:"created_at"`
	KernelSHA256  string    `json:"kernel_sha256"`
	KernelSource  string    `json:"kernel_source,omitempty"`
	CmdlineSHA256 string    `json:"cmdline_sha256"`
	Lockdown      string    `json:"lockdown"`
	SecureBoot    bool      `json:"secure_boot,omitempty"`
	Operator      string    `json:"operator,omitempty"`
	Note          string    `json:"note,omitempty"`
}

// finishBootTrustReport derives the claim level, the hardware root-of-trust
// verdict and the honest module status from the collected evidence.
func finishBootTrustReport(report *BootTrustReport, attestation, baseline BootTrustEvidence) {
	secureBoot := bootReportItem(report.Items, "secure-boot")
	tpm := bootReportItem(report.Items, "tpm")
	report.HardwareRootOfTrust = secureBoot.State == BootStateEnabled || tpm.State == BootStateObserved

	switch {
	case attestation.State == BootStateEnabled:
		report.ClaimLevel = bootClaimAttestation
	case baseline.State == BootStateEnabled:
		report.ClaimLevel = bootClaimLocalBaseline
	default:
		report.ClaimLevel = bootClaimEvidenceOnly
	}

	reasons := make([]string, 0, 3)
	if secureBoot.State != BootStateEnabled {
		reasons = append(reasons, "no-uefi-secure-boot")
	}
	if tpm.State != BootStateObserved {
		reasons = append(reasons, "no-tpm")
	}
	if !report.AstraeaOS {
		reasons = append(reasons, "no-astraeaos")
	}
	report.NotSupportedReasons = reasons

	switch {
	case report.ClaimLevel != bootClaimEvidenceOnly:
		report.Status = BootTrustStatusVerified
	case baseline.State == BootStateWarning || attestation.State == BootStateWarning:
		// A configured operator baseline exists but its signature or the observed
		// boot artifacts do not match. That is a visible OBSERVE condition, not a
		// platform without a root of trust: hiding it as NOT_SUPPORTED would make
		// a tampered boot chain look like absent hardware.
		report.Status = BootTrustStatusObserve
	case !report.HardwareRootOfTrust:
		// No firmware root of trust and no signed operator baseline: the module
		// cannot verify anything on this host. Report the platform fact.
		report.Status = BootTrustStatusNotSupported
	default:
		report.Status = BootTrustStatusObserve
	}
}

func bootReportItem(items []BootTrustEvidence, id string) BootTrustEvidence {
	for _, item := range items {
		if item.ID == id {
			return item
		}
	}
	return BootTrustEvidence{}
}

// localBootBaselineEvidence verifies the operator-signed local boot baseline
// against the evidence already collected for this boot. It never returns an
// enabled state without a valid signature and a field-by-field match.
func (p bootTrustProbe) localBootBaselineEvidence(items []BootTrustEvidence) BootTrustEvidence {
	const id = "local-boot-baseline"
	raw, err := p.readBounded(localBootBaselinePath, localBootMaxBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return BootTrustEvidence{
				ID: id, State: BootStateNotAvailable,
				Summary: "No operator-signed local boot baseline is provisioned; an attestation or signed baseline is required to verify this boot chain.",
				Source:  localBootBaselinePath,
			}
		}
		return BootTrustEvidence{
			ID: id, State: BootStateUnknown,
			Summary: "The local boot baseline is present but could not be read safely.",
			Source:  localBootBaselinePath,
		}
	}
	if err := p.checkOperatorSignedFile(localBootBaselinePath); err != nil {
		return localBootWarning(id, "The local boot baseline is not owned by root or is writable by another account.")
	}
	publicRaw, err := p.readBounded(localBootPublicKeyPath, localBootMaxKeyBytes)
	if err != nil {
		return localBootWarning(id, "The operator public key for the local boot baseline is missing or unreadable.")
	}
	signatureRaw, err := p.readBounded(localBootSignaturePath, localBootMaxKeyBytes)
	if err != nil {
		return localBootWarning(id, "The local boot baseline has no readable detached signature.")
	}
	if err := p.checkOperatorSignedFile(localBootPublicKeyPath); err != nil {
		return localBootWarning(id, "The operator public key is not owned by root or is writable by another account.")
	}
	publicKey, err := decodeBootBaselineMLDSA87PublicKey(publicRaw)
	if err != nil {
		return localBootWarning(id, "The operator public key is not a valid ML-DSA-87 key.")
	}
	signature, err := decodeBootBaselineMLDSA87Signature(signatureRaw)
	if err != nil {
		return localBootWarning(id, "The detached ML-DSA-87 boot-baseline signature is malformed.")
	}
	if err := pqc.Verify(publicKey, pqc.DomainBootBaseline, raw, signature); err != nil {
		return localBootWarning(id, "The detached ML-DSA-87 boot-baseline signature does not verify against the pinned operator key.")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var baseline localSignedBootBaseline
	if err := decoder.Decode(&baseline); err != nil {
		return localBootWarning(id, "The signed local boot baseline is not valid JSON in the expected schema.")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return localBootWarning(id, "The signed local boot baseline contains trailing data.")
	}
	if baseline.Schema != localBootBaselineSchema || baseline.CreatedAt.IsZero() ||
		!validSHA256(baseline.KernelSHA256) || !validSHA256(baseline.CmdlineSHA256) ||
		baselineLockdownRank(baseline.Lockdown) < 0 {
		return localBootWarning(id, "The signed local boot baseline is structurally invalid.")
	}

	kernel := bootReportItem(items, "kernel-image")
	if !strings.EqualFold(kernel.Digest, baseline.KernelSHA256) {
		return localBootWarning(id, fmt.Sprintf(
			"The kernel image does not match the signed local baseline (signed=%s observed=%s).",
			shortDigest(baseline.KernelSHA256), shortDigest(kernel.Digest)))
	}
	cmdline := bootReportItem(items, "kernel-cmdline")
	if !strings.EqualFold(cmdline.Digest, baseline.CmdlineSHA256) {
		return localBootWarning(id, fmt.Sprintf(
			"The kernel command line does not match the signed local baseline (signed=%s observed=%s).",
			shortDigest(baseline.CmdlineSHA256), shortDigest(cmdline.Digest)))
	}
	lockdownMode, lockdownKnown := bootLockdownMode(items)
	if !lockdownKnown || baselineLockdownRank(lockdownMode) < baselineLockdownRank(baseline.Lockdown) {
		return localBootWarning(id, fmt.Sprintf(
			"Kernel lockdown is %q but the signed local baseline requires at least %q.", lockdownMode, baseline.Lockdown))
	}
	if baseline.SecureBoot && bootReportItem(items, "secure-boot").State != BootStateEnabled {
		return localBootWarning(id, "The signed local boot baseline requires UEFI Secure Boot, but it is not enabled.")
	}
	digest := sha256.Sum256(raw)
	return BootTrustEvidence{
		ID: id, State: BootStateEnabled,
		Summary: "The operator-signed local boot baseline matches the current kernel image, command line and lockdown mode.",
		Source:  localBootBaselinePath,
		Evidence: fmt.Sprintf("kernel=%s cmdline=%s lockdown=%s secure_boot=%t",
			shortDigest(baseline.KernelSHA256), shortDigest(baseline.CmdlineSHA256), baseline.Lockdown, baseline.SecureBoot),
		Digest: hex.EncodeToString(digest[:]),
	}
}

func localBootWarning(id, summary string) BootTrustEvidence {
	return BootTrustEvidence{
		ID: id, State: BootStateWarning, Summary: summary, Source: localBootBaselinePath,
	}
}

func shortDigest(digest string) string {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if digest == "" {
		return "none"
	}
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

func baselineLockdownRank(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "none":
		return 0
	case "integrity":
		return 1
	case "confidentiality":
		return 2
	default:
		return -1
	}
}

// bootLockdownMode extracts the active lockdown mode from the collected
// kernel-lockdown evidence (the kernel publishes it bracketed, e.g.
// "none integrity [confidentiality]").
func bootLockdownMode(items []BootTrustEvidence) (string, bool) {
	evidence := bootReportItem(items, "kernel-lockdown")
	for _, field := range strings.Fields(evidence.Evidence) {
		candidate := strings.Trim(field, "[]")
		if baselineLockdownRank(candidate) >= 0 {
			if strings.HasPrefix(field, "[") {
				return strings.ToLower(candidate), true
			}
		}
	}
	return "", false
}

// checkOperatorSignedFile refuses to trust a signing input that a non-root
// account could have written. Tests use a re-rooted probe and skip the check.
func (p bootTrustProbe) checkOperatorSignedFile(unixPath string) error {
	if p.root != "" {
		return nil
	}
	info, err := os.Lstat(p.resolve(unixPath))
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("operator-signed file is not a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("operator-signed file is group or world writable")
	}
	stat, ok := fileInfoUid(info)
	if !ok || stat != 0 {
		return errors.New("operator-signed file is not owned by root")
	}
	return nil
}

// decodeBootBaselineMLDSA87PublicKey accepts a raw 2592-byte FIPS 204
// ML-DSA-87 public key, its lowercase/uppercase hex form, or canonical base64.
func decodeBootBaselineMLDSA87PublicKey(raw []byte) (*pqc.PublicKey, error) {
	if len(raw) == pqc.MLDSA87PublicKeySize {
		return pqc.DecodePublicKey(raw)
	}
	if len(raw) == pqc.MLDSA87PublicKeySize+1 && raw[len(raw)-1] == '\n' {
		return pqc.DecodePublicKey(raw[:pqc.MLDSA87PublicKeySize])
	}
	value := strings.TrimSpace(string(raw))
	if len(value) == pqc.MLDSA87PublicKeySize*2 {
		if decoded, err := hex.DecodeString(strings.ToLower(value)); err == nil {
			return pqc.DecodePublicKey(decoded)
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) == pqc.MLDSA87PublicKeySize {
			return pqc.DecodePublicKey(decoded)
		}
	}
	return nil, errors.New("unsupported ML-DSA-87 public key encoding")
}

// decodeBootBaselineMLDSA87Signature accepts a raw 4627-byte FIPS 204 ML-DSA-87
// signature, its hex form, or base64/base64url encoding.
func decodeBootBaselineMLDSA87Signature(raw []byte) ([]byte, error) {
	if len(raw) == pqc.MLDSA87SignatureSize {
		return append([]byte(nil), raw...), nil
	}
	if len(raw) == pqc.MLDSA87SignatureSize+1 && raw[len(raw)-1] == '\n' {
		return append([]byte(nil), raw[:pqc.MLDSA87SignatureSize]...), nil
	}
	value := strings.TrimSpace(string(raw))
	if len(value) == pqc.MLDSA87SignatureSize*2 {
		if decoded, err := hex.DecodeString(strings.ToLower(value)); err == nil {
			return decoded, nil
		}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if decoded, err := encoding.DecodeString(value); err == nil && len(decoded) == pqc.MLDSA87SignatureSize {
			return decoded, nil
		}
	}
	return nil, errors.New("signature must be 4627 bytes raw, hex, or base64")
}
