// STATUS: GOLD
package main

// Wave 2B contract test: the package-main permit compatibility facade mirrors a
// small set of wire constants/vocabularies that moved to internal/policy. The
// literals stay in permit_types.go for the security audit anchors and are pinned
// here against the internal constants so the two copies can never drift.

import (
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

func TestPermitCompatContractPinsMirroredVocabulary(t *testing.T) {
	t.Parallel()
	if permitSchemaV1 != policy.PermitSchemaV1 {
		t.Fatalf("permit schema drift: root %q != internal %q", permitSchemaV1, policy.PermitSchemaV1)
	}
	if permitTrustAuthorized != policy.PermitTrustAuthorized || permitTrustTolerated != policy.PermitTrustTolerated || permitTrustAnalyst != policy.PermitTrustAnalyst {
		t.Fatal("permit trust-level vocabulary drift between root and internal/policy")
	}
	if permitSignatureDomain != policy.PermitSignatureDomain {
		t.Fatalf("permit signature domain drift: %q != %q", permitSignatureDomain, policy.PermitSignatureDomain)
	}
	if permitSignatureAbsent != policy.PermitSignatureAbsent {
		t.Fatalf("permit signature-absent marker drift: %q != %q", permitSignatureAbsent, policy.PermitSignatureAbsent)
	}
	if permitSignatureSchemeLegacy != policy.PermitSignatureSchemeLegacy || permitSignatureSchemeMLDSA87 != policy.PermitSignatureSchemeMLDSA87 {
		t.Fatal("permit signature-scheme ids drift between root pqc_permit.go and internal/policy")
	}
	if permitPQCSignatureHexBytes != policy.PermitPQCSignatureHexBytes || permitPQCPublicKeyHexBytes != policy.PermitPQCPublicKeyHexBytes {
		t.Fatal("permit PQC hex-length bounds drift between root pqc_permit.go and internal/policy")
	}
	for name, pair := range map[string][2]int{
		"max object bytes":    {permitMaxObjectBytes, policy.PermitMaxObjectBytes},
		"max store plaintext": {permitMaxStorePlaintextBytes, policy.PermitMaxStorePlaintextBytes},
		"max store file":      {permitMaxStoreFileBytes, policy.PermitMaxStoreFileBytes},
		"max store permits":   {permitMaxStorePermits, policy.PermitMaxStorePermits},
		"max path bytes":      {permitMaxPathBytes, policy.PermitMaxPathBytes},
		"max field bytes":     {permitMaxFieldBytes, policy.PermitMaxFieldBytes},
		"store key bytes":     {permitStoreKeyBytes, policy.PermitStoreKeyBytes},
	} {
		if pair[0] != pair[1] {
			t.Fatalf("%s drift: root %d != internal %d", name, pair[0], pair[1])
		}
	}
	if permitStoreSchema != policy.PermitStoreSchema || permitStoreHMACSchema != policy.PermitStoreHMACSchema || permitStoreHMACSchemaV1 != policy.PermitStoreHMACSchemaV1 || permitStorePurpose != policy.PermitStorePurpose {
		t.Fatal("permit store schema/purpose drift between root and internal/policy")
	}
	if permitStoreFileName != policy.PermitStoreFileName || permitStoreKeyFileName != policy.PermitStoreKeyFileName {
		t.Fatal("permit store file-name drift between root and internal/policy")
	}
	if len(permitTrustLevels) != len(policy.PermitTrustLevels) || len(permitAutoInvalidateKinds) != len(policy.PermitAutoInvalidateKinds) {
		t.Fatal("permit closed-set cardinality drift between root and internal/policy")
	}
	if len(nonSuppressibleRuleIDs) != len(policy.NonSuppressibleRuleIDs) || len(nonSuppressibleRulePrefixes) != len(policy.NonSuppressibleRulePrefixes) {
		t.Fatal("permit non-suppressible rule vocabulary drift between root and internal/policy")
	}
}
