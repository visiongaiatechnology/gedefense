// Package pqc provides the post-quantum cryptography foundation for the
// GeDefense control plane: domain-separated ML-DSA-87 (FIPS 204, security
// level 5) signatures, KMAC256 (NIST SP 800-185) MAC/KDF primitives and a
// hybrid dual-signature envelope for root/offline artifacts.
//
// Status: foundation package (AP 5 / B1b). It deliberately does not replace or
// wrap any production trust path yet; the Ed25519/HMAC-SHA-256 migration plan,
// dual-verify window and rollback rules are documented in docs/PQC-MIGRATION.md.
//
// This package only composes primitives from the Go standard library
// (crypto/mldsa, crypto/sha3). It never implements a cryptographic primitive
// itself.
package pqc

import (
	"errors"
	"fmt"
	"strings"
)

// DomainMaxLen is the maximum length of a domain-separation context in bytes.
// FIPS 204 (ML-DSA) bounds the per-signature context to 255 bytes; the same
// bound is enforced for every other v2 domain string so a domain can always be
// passed to ML-DSA without a per-purpose special case.
const DomainMaxLen = 255

// Every domain below is a full, versioned context string ending in a single
// "\n" (0x0A). The trailing newline is part of the signed/derived domain: it
// makes concatenation boundaries explicit and prevents a domain from being a
// prefix of another one. A domain is public protocol metadata, never a secret.
//
// The legacy V1 counterparts listed in the comments are documentation only:
// they are NOT accepted by the v2 functions in this package. V1 signatures and
// MACs keep their existing verification paths until the documented dual-verify
// window of docs/PQC-MIGRATION.md closes.
const (
	// DomainReleaseManifest is the ML-DSA-87 context for canonical release and
	// installer manifests (control/release_manifest.go,
	// scripts/release-tool.py, scripts/vgt_release_security.py).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n" (Ed25519).
	DomainReleaseManifest = "VGT-GEDEFENSE-RELEASE-MANIFEST-V2\n"

	// DomainTUFRoot is the ML-DSA-87 + SLH-DSA context for TUF root metadata.
	// Legacy V1 counterpart: Ed25519 over TUF root role documents
	// (control/tuf_manifest_verify.go), which has no separate context string.
	DomainTUFRoot = "VGT-GEDEFENSE-TUF-ROOT-V2\n"

	// DomainTUFFeed is the ML-DSA-87 + SLH-DSA context for TUF feed/target
	// metadata.
	// Legacy V1 counterpart: Ed25519 feed signing in
	// control/feed_signing_verify.go and control/tuf_manifest_verify.go.
	DomainTUFFeed = "VGT-GEDEFENSE-TUF-FEED-V2\n"

	// DomainGeoIP is the ML-DSA-87 + SLH-DSA context for signed GeoIP
	// sidecars (control/geoip.go, scripts/update-geoip-db.py).
	// Legacy V1 counterpart: Ed25519 over the canonical GeoIP manifest bytes
	// (control/geoip.go); no separate context string.
	DomainGeoIP = "VGT-GEDEFENSE-GEOIP-V2\n"

	// DomainPolicySnapshot is the ML-DSA-87 context for signed policy
	// snapshots and policy floors (control/policy.go).
	// Legacy V1 counterpart: Ed25519 policy signature (control/policy.go); no
	// separate context string.
	DomainPolicySnapshot = "VGT-GEDEFENSE-POLICY-SNAPSHOT-V2\n"

	// DomainEvidenceLedger is the ML-DSA-87 context for evidence ledger
	// signatures and checkpoints (control/evidence_ledger_crypto.go).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-EVIDENCE-V1" (Ed25519).
	DomainEvidenceLedger = "VGT-GEDEFENSE-EVIDENCE-LEDGER-V2\n"

	// DomainForensics is the ML-DSA-87 context for forensics exports
	// (control/forensics.go).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-FORENSICS-V1" (Ed25519).
	DomainForensics = "VGT-GEDEFENSE-FORENSICS-V2\n"

	// DomainPermitLedger is the ML-DSA-87 context for the permit ledger and
	// permit broker records (control/permit_types.go,
	// control/permit_broker.go).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-PERMIT-V1" and
	// "VGT-GEDEFENSE-PERMIT-STORE-HMAC-V1".
	DomainPermitLedger = "VGT-GEDEFENSE-PERMIT-LEDGER-V2\n"

	// DomainWitnessCheckpoint is the ML-DSA-87 context for out-of-band witness
	// checkpoint signatures (control/witness_checkpoint.go).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-WITNESS-CHECKPOINT-V1\x00"
	// (Ed25519).
	DomainWitnessCheckpoint = "VGT-GEDEFENSE-WITNESS-CHECKPOINT-V2\n"

	// DomainBootBaseline is the ML-DSA-87 context for the local boot baseline
	// and TPM-backed boot attestation (control/boot_trust_local.go,
	// control/boot_trust_tpm.go).
	// Legacy V1 counterpart: schema "vgt-gedefense-boot-baseline-v1" signed
	// with an Ed25519 operator key; no separate context string.
	DomainBootBaseline = "VGT-GEDEFENSE-BOOT-BASELINE-V2\n"

	// DomainIncidentChain is the ML-DSA-87 context for incident chain
	// signatures and evidence roots.
	// Legacy V1 counterpart: "VGT-GEDEFENSE-INCIDENT-V2\x00" (HMAC-SHA-256
	// chain), see control/xdr_log.go. This is the one legacy domain that was
	// already versioned V2 for the HMAC construction; the post-quantum
	// migration keeps the same purpose label but a distinct PQC envelope.
	DomainIncidentChain = "VGT-GEDEFENSE-INCIDENT-CHAIN-V2\n"

	// DomainKDF is the KMAC256 customization context for key derivation
	// (storage subkeys, evidence/incident keys).
	// Legacy V1 counterpart: "VGT-GEDEFENSE-KDF-V1\x00" || purpose
	// (HMAC-SHA-256, control/xdr_log.go, control/storage_crypto.go).
	DomainKDF = "VGT-GEDEFENSE-KDF-V2\n"

	// DomainIPC is the context for the VGT4 control-plane/core IPC protocol
	// (successor of the VGT3/VGT3R HMAC-SHA-256 tags in control/coreipc.go).
	// Legacy V1 counterpart: the VGT3/VGT3R wire tags.
	DomainIPC = "VGT-GEDEFENSE-IPC-VGT4\n"
)

// ErrInvalidDomain reports a domain-separation context that does not satisfy
// the versioned V2 domain contract (empty, too long, not newline-terminated or
// containing non-printable bytes).
var ErrInvalidDomain = errors.New("pqc: invalid domain context")

// v2Domains is the closed set of reviewed V2 domain contexts. Hybrid envelopes
// and the KDF helper only accept these values so a typo cannot silently create
// a new trust domain.
var v2Domains = []string{
	DomainReleaseManifest,
	DomainTUFRoot,
	DomainTUFFeed,
	DomainGeoIP,
	DomainPolicySnapshot,
	DomainEvidenceLedger,
	DomainForensics,
	DomainPermitLedger,
	DomainWitnessCheckpoint,
	DomainBootBaseline,
	DomainIncidentChain,
	DomainKDF,
	DomainIPC,
}

// V2Domains returns the closed set of reviewed V2 domain contexts. The returned
// slice is a copy; callers may modify it without affecting the package.
func V2Domains() []string {
	domains := make([]string, len(v2Domains))
	copy(domains, v2Domains)
	return domains
}

// ValidateDomain checks the V2 domain contract: non-empty, at most
// DomainMaxLen bytes, one trailing "\n" and only printable ASCII before it.
// The trailing newline is required; every constant in this package satisfies
// it.
func ValidateDomain(domain string) error {
	if domain == "" {
		return fmt.Errorf("%w: empty context", ErrInvalidDomain)
	}
	if len(domain) < 2 {
		return fmt.Errorf("%w: context has no purpose label before the newline", ErrInvalidDomain)
	}
	if len(domain) > DomainMaxLen {
		return fmt.Errorf("%w: %d bytes exceeds the FIPS 204 context bound of %d", ErrInvalidDomain, len(domain), DomainMaxLen)
	}
	if !strings.HasSuffix(domain, "\n") {
		return fmt.Errorf("%w: missing trailing newline", ErrInvalidDomain)
	}
	for index := 0; index < len(domain)-1; index++ {
		if domain[index] < 0x20 || domain[index] > 0x7e {
			return fmt.Errorf("%w: non-printable byte 0x%02x at offset %d", ErrInvalidDomain, domain[index], index)
		}
	}
	return nil
}

// IsV2Domain reports whether domain is one of the reviewed V2 domain contexts.
func IsV2Domain(domain string) bool {
	for _, known := range v2Domains {
		if domain == known {
			return true
		}
	}
	return false
}
