// STATUS: DIAMANT VGT SUPREME
package main

import (
	"fmt"
)

// Boot Trust and Policy Trust administration.
//
// Plan reference: GeDefense 4.2 Security Fabric Control Plane, sections 22 and 23.
//
// Scope decision: policy *evidence* requirements are administrable — which
// measurements must be present, which boot arguments count, how long evidence may
// be reused, and how strictly the policy document must be signed. The trust
// anchors themselves (the signing key pair, the storage root key, the attestation
// document schema) are bootstrap material: exposing a control that lets an
// operator replace a key from the dashboard would turn the control plane into the
// attack surface.

// ------------------------------------------------------------ policy trust

// The PolicyStore-side trust accessors (ApplyPolicy, Policy, requireSigned,
// maxStateBytes and the per-store trust snapshot table) moved with the store to
// control/internal/policy in Welle 2B. The root adapters in policy_compat.go map
// this settings DTO onto the narrow contracts.PolicyTrustView projection; the
// settings defaults/validation above stay the source of truth.

// ------------------------------------------------------- distribution

// applyTrustPolicies projects the two trust namespaces onto their engines from
// one choke point.
func applyTrustPolicies(boot BootTrustFabricSettings, policyTrust PolicyTrustFabricSettings, collector *BootTrustCollector, store *PolicyStore) error {
	if collector != nil {
		if err := collector.ApplyPolicy(boot); err != nil {
			return fmt.Errorf("apply boot trust policy: %w", err)
		}
	}
	if store != nil {
		if err := store.ApplyPolicy(policyTrust); err != nil {
			return fmt.Errorf("apply policy trust settings: %w", err)
		}
	}
	return nil
}
