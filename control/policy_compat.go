// Package-main compatibility facade for control/internal/policy (Wave 2B).
//
// The signed policy store, envelope/document logic, anti-rollback floor,
// pinned-key handling and key loading live in the Layer-2b package
// control/internal/policy. This file keeps the historical package-main names
// and signatures available:
//
//   - PolicyEnvelope/PolicyDocument/PolicyStatus are type aliases;
//   - BlockEntry is the same struct as contracts.PolicyBlock (one shared JSON
//     contract, no copy);
//   - PolicyStore is a thin embedding wrapper: the store logic is promoted from
//     *policy.Store and only the legacy Ed25519/PQC document-scheme adapter
//     (runtimePQCSigner) and the settings-typed trust accessors stay in main.
//
// The transitional facade is removed in Welle 5.
package main

import (
	"crypto/ed25519"
	"sync"

	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

// ---- types -----------------------------------------------------------------

// BlockEntry remains the package-main name for one persisted block. It is an
// alias to the Layer-1 neutral DTO, so state projections, the signed policy
// envelope and the JSON wire format share one struct.
type BlockEntry = contracts.PolicyBlock

// PolicyEnvelope, PolicyDocument and PolicyStatus remain the historical
// package-main names for the policy snapshot wire types.
type (
	PolicyEnvelope = policy.PolicyEnvelope
	PolicyDocument = policy.PolicyDocument
	PolicyStatus   = policy.PolicyStatus
)

// PolicyStore is the root handle around the extracted policy store. The
// embedded *policy.Store provides Load/Persist/Status/SignBytes/TrustedPublicKey/
// LastLoadRecovered and the trust accessors. The shadow fields below are the
// immutable legacy key material and cipher that the unchanged PQC document and
// forensics adapters (pqc_policy.go, pqc_forensics.go, forensics.go) read; they
// are populated once during construction from the same values the store uses.
type PolicyStore struct {
	*policy.Store

	mu         sync.Mutex
	cfg        PolicyConfig
	crypto     *StorageCipher
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	pqcSigner  *runtimePQCSigner
}

// ---- construction ----------------------------------------------------------

// policyDocumentCrypto is the root-side implementation of policy.DocumentCrypto:
// it delegates to the unchanged V2 signing/verification methods in
// pqc_policy.go, which dispatch schema 2 to the runtime ML-DSA-87 signer and the
// legacy V1 window to Ed25519.
type policyDocumentCrypto struct {
	store *PolicyStore
}

func (c *policyDocumentCrypto) Init(cfg PolicyConfig, storage *StorageCipher, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) error {
	signer, err := newPolicyPQCSigner(cfg, storage)
	if err != nil {
		return err
	}
	c.store.cfg = cfg
	c.store.crypto = storage
	c.store.publicKey = publicKey
	c.store.privateKey = privateKey
	c.store.pqcSigner = signer
	return nil
}

func (c *policyDocumentCrypto) SignerLabel() string {
	if c.store == nil || c.store.pqcSigner == nil {
		return ""
	}
	return c.store.pqcSigner.Label()
}

func (c *policyDocumentCrypto) SignDocument(envelope PolicyEnvelope, payload []byte) (PolicyDocument, error) {
	return c.store.signPolicyDocument(envelope, payload)
}

func (c *policyDocumentCrypto) VerifyDocument(doc PolicyDocument, payload []byte) (string, error) {
	return c.store.verifyPolicyDocument(doc, payload)
}

func (c *policyDocumentCrypto) DocumentSignerLabel(doc PolicyDocument) string {
	return c.store.policyDocumentSignerLabel(doc)
}

// NewPolicyStore validates the configured paths, opens the storage cipher and
// both policy key pairs and returns the ready store handle.
func NewPolicyStore(cfg PolicyConfig, nodeNames ...string) (*PolicyStore, error) {
	nodeName := "unnamed-node"
	if len(nodeNames) > 0 && nodeNames[0] != "" {
		nodeName = nodeNames[0]
	}
	handle := &PolicyStore{}
	inner, err := policy.NewStore(cfg, nodeName, &policyDocumentCrypto{store: handle})
	if err != nil {
		return nil, err
	}
	handle.Store = inner
	return handle, nil
}

// ---- settings-typed trust adapters (Policy Trust namespace) -----------------

// ApplyPolicy republishes the administrable policy trust requirements. The
// settings DTO stays in the settings layer; only the three values the store
// enforces are projected into contracts.PolicyTrustView.
func (p *PolicyStore) ApplyPolicy(settings PolicyTrustFabricSettings) error {
	if p == nil || p.Store == nil {
		return nil
	}
	return p.Store.ApplyTrust(contracts.PolicyTrustView{
		RequireSigned:     settings.RequireSigned,
		MinimumGeneration: settings.MinimumGeneration,
		MaxStateBytes:     settings.MaxStateBytes,
	})
}

// Policy returns the active policy trust requirements as the settings DTO.
func (p *PolicyStore) Policy() PolicyTrustFabricSettings {
	if p == nil || p.Store == nil {
		return PolicyTrustFabricSettings{}
	}
	view := p.Store.Trust()
	return PolicyTrustFabricSettings{
		RequireSigned:     view.RequireSigned,
		MinimumGeneration: view.MinimumGeneration,
		MaxStateBytes:     view.MaxStateBytes,
	}
}

// requireSigned and maxStateBytes keep the historical package-main accessors for
// tests; the store itself uses the exported RequireSigned/MaxStateBytes.
func (p *PolicyStore) requireSigned() bool {
	if p == nil || p.Store == nil {
		return true
	}
	return p.Store.RequireSigned()
}

func (p *PolicyStore) maxStateBytes() int64 {
	if p == nil || p.Store == nil {
		return 64 << 20
	}
	return p.Store.MaxStateBytes()
}

// ---- historical helper names -----------------------------------------------

const (
	policyDocumentVersion          = policy.DocumentVersion
	maxPolicyGeneration            = policy.MaxGeneration
	policyPinnedPubKeyEnv          = policy.PinnedPubKeyEnv
	policyPinnedPubKeyFileEnv      = policy.PinnedPubKeyFileEnv
	policyPQCPinnedPubKeyFileEnv   = policy.PQCPinnedPubKeyFileEnv
	policyPQCPinnedPubKeySHA256Env = policy.PQCPinnedPubKeySHA256Env
	policyRequireRootPinEnv        = policy.RequireRootPinEnv
	defaultEtcPolicyPubKeyPin      = "/etc/vgt/gedefense/policy.ed25519.pub"
	defaultEtcPolicyPQCPubKeyPin   = "/etc/vgt/gedefense/policy.ed25519.pub.mldsa87"
	productionPolicyStatePrefix    = "/var/lib/vgt/gedefense"
	bootstrapPolicyGenerationFloor = policy.BootstrapPolicyGenerationFloor
)

func isProductionPolicyPath(path string) bool { return policy.IsProductionPolicyPath(path) }

func isRootPolicyPinPath(path string) bool { return policy.IsRootPolicyPinPath(path) }

func readPinnedPublicKeyFile(path string, expectedLen int, requireRoot bool) ([]byte, error) {
	return policy.ReadPinnedPublicKeyFile(path, expectedLen, requireRoot)
}

func resolvePinnedPolicyEd25519PublicKey(cfg PolicyConfig) (ed25519.PublicKey, bool, error) {
	return policy.ResolvePinnedPolicyEd25519PublicKey(cfg)
}

func canonicalPolicy(envelope PolicyEnvelope) ([]byte, error) {
	return policy.CanonicalPolicy(envelope)
}

func decodePolicyDocument(data []byte) (PolicyDocument, error) {
	return policy.DecodePolicyDocument(data)
}

// ---- historical receiver helpers used by root tests -------------------------

func (p *PolicyStore) decodeDocumentFrom(path, purpose string, data []byte) (PolicyDocument, bool, error) {
	return p.Store.DecodeDocumentFrom(path, purpose, data)
}

func (p *PolicyStore) encodeDocumentFor(path, purpose string, doc PolicyDocument) ([]byte, error) {
	return p.Store.EncodeDocumentFor(path, purpose, doc)
}

func (p *PolicyStore) writeDocument(doc PolicyDocument) error {
	return p.Store.WriteDocument(doc)
}
