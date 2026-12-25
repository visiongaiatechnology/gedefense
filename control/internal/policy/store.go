// STATUS: GOLD
package policy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/contracts"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// DocumentCrypto is the narrow seam to the runtime ML-DSA-87 signer and the
// legacy Ed25519 document scheme. The root composition implements it around the
// shared runtimePQCSigner (and its V1 dual-verify window); the store owns the
// persistence, anti-rollback floor and status logic only.
//
// Init is called once during construction, after the storage cipher and the
// legacy Ed25519 key pair exist. SignDocument must emit a strict V2 document;
// VerifyDocument dispatches on the document schema and returns the signer label.
type DocumentCrypto interface {
	Init(cfg config.PolicyConfig, storage *secguard.StorageCipher, publicKey ed25519.PublicKey, privateKey ed25519.PrivateKey) error
	SignerLabel() string
	SignDocument(envelope PolicyEnvelope, payload []byte) (PolicyDocument, error)
	VerifyDocument(doc PolicyDocument, payload []byte) (string, error)
	DocumentSignerLabel(doc PolicyDocument) string
}

// Store is the durable, signed policy snapshot store.
type Store struct {
	mu       sync.Mutex
	cfg      config.PolicyConfig
	storage  *secguard.StorageCipher
	crypto   DocumentCrypto
	nodeName string
	// privateKey/publicKey are the legacy Ed25519 key pair, used by the crypto
	// adapter for the V1 verification window; new snapshots are always V2.
	privateKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
	generation uint64
	// floor is the monotonic anti-rollback generation floor. It is persisted next
	// to the policy state, raised on every successful persist and never lowered.
	floor     uint64
	recovered bool
	status    PolicyStatus
	trust     contracts.PolicyTrustView
	// trustViews publishes one immutable trust projection per store. Load calls
	// RequireSigned/MaxStateBytes while holding mu, so those getters read the
	// published snapshot instead of re-entering the write lock (FIND-019).
	trustViews sync.Map // map[*Store]contracts.PolicyTrustView
}

// NewStore validates the configured policy paths, opens the storage cipher and
// legacy key pair, initialises the injected document crypto and returns a store
// ready for Load.
func NewStore(cfg config.PolicyConfig, nodeName string, crypto DocumentCrypto) (*Store, error) {
	for label, path := range map[string]string{
		"policy state":       cfg.StateFile,
		"policy private key": cfg.SigningKeyFile,
		"policy public key":  cfg.PublicKeyFile,
	} {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%s path must be absolute", label)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		if err := secguard.RejectSymlink(path); err != nil {
			return nil, err
		}
	}
	if nodeName == "" {
		nodeName = "unnamed-node"
	}
	storage, err := secguard.NewStorageCipher(cfg.StorageKeyFile, nodeName)
	if err != nil {
		return nil, fmt.Errorf("policy encryption: %w", err)
	}
	pub, priv, err := loadOrCreatePolicyKey(cfg, storage)
	if err != nil {
		return nil, err
	}
	if crypto == nil {
		return nil, errors.New("policy document crypto is unavailable")
	}
	if err := crypto.Init(cfg, storage, pub, priv); err != nil {
		return nil, fmt.Errorf("policy PQC signing key: %w", err)
	}
	// The compiled-in bootstrap value seeds the first Fabric revision; the Policy
	// Trust namespace is authoritative for every revision after it.
	trust := contracts.PolicyTrustView{
		RequireSigned:     cfg.RequireSigned,
		MinimumGeneration: BootstrapPolicyGenerationFloor,
		MaxStateBytes:     64 << 20,
	}
	store := &Store{
		cfg: cfg, storage: storage, crypto: crypto, nodeName: nodeName,
		privateKey: priv, publicKey: pub,
		floor:  BootstrapPolicyGenerationFloor,
		status: PolicyStatus{Verified: true, Signer: crypto.SignerLabel(), MinimumGeneration: BootstrapPolicyGenerationFloor},
		trust:  trust,
	}
	store.trustViews.Store(store, trust)
	return store, nil
}

// Load reads and verifies the signed policy state.
//
// Failure handling is fail-closed: an unreadable, corrupt or replayed document is
// reported as unverified instead of being silently replaced by an empty observe
// intent. If a verified last-known-good document exists it is used to recover
// the previous intent, so an attacker who can damage the current file cannot
// disarm the host on the next restart (F-07 / CHAIN-003). The generation floor
// is read from its own authenticated anchor and raised from the document that
// is actually loaded; a document below the floor is a replay and is refused.
func (p *Store) Load() (envelope PolicyEnvelope, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.recovered = false
	fail := func(message string) {
		p.status = PolicyStatus{Verified: false, Signer: p.status.Signer, Error: message, MinimumGeneration: p.floor}
	}
	persistedFloor, floorPresent, floorErr := p.readPersistedFloor()
	if floorErr != nil {
		fail("policy generation floor state is unreadable")
		return PolicyEnvelope{}, fmt.Errorf("policy generation floor: %w", floorErr)
	}
	p.raiseFloorLocked(persistedFloor)
	p.raiseFloorLocked(p.trust.MinimumGeneration)

	statePath := p.cfg.StateFile
	b, readErr := secguard.ReadBoundedPrivateFile(statePath, p.MaxStateBytes())
	if errors.Is(readErr, os.ErrNotExist) {
		if recovered, ok := p.recoverFromLastKnownGoodLocked(); ok {
			return recovered, nil
		}
		// A persisted floor anchor proves that a policy existed on this node before.
		// Its absence is not a fresh install: treating it as one would clear the
		// kernel on a targeted state deletion (F-07 / CHAIN-003).
		if floorPresent || p.floor > BootstrapPolicyGenerationFloor {
			fail("policy state is missing above the persisted generation floor")
			return PolicyEnvelope{}, errors.New("policy state is missing but a generation floor is persisted")
		}
		// Genuinely fresh node: no policy has ever been persisted here.
		p.status = PolicyStatus{Verified: true, Generation: 0, Signer: p.status.Signer, MinimumGeneration: p.floor}
		return PolicyEnvelope{Version: DocumentVersion}, nil
	}
	if readErr != nil {
		if recovered, ok := p.recoverFromLastKnownGoodLocked(); ok {
			return recovered, nil
		}
		fail("policy state is unreadable")
		return PolicyEnvelope{}, readErr
	}
	doc, wasLegacy, decodeErr := p.decodeDocumentFrom(statePath, "policy-state", b)
	if decodeErr != nil {
		// A document that parses incorrectly is tamper evidence, not an availability
		// problem: it is reported as unverified and the startup retains the kernel
		// state. Only a missing or unreadable file is recovered from last-known-good.
		fail("policy state could not be decoded")
		return PolicyEnvelope{}, decodeErr
	}
	payload, payloadErr := CanonicalPolicy(doc.Envelope)
	if payloadErr != nil {
		fail("policy state could not be canonicalised")
		return PolicyEnvelope{}, payloadErr
	}
	// Signature verification is scheme-dispatched by the injected crypto adapter:
	// V2 documents are strictly ML-DSA-87, V1 documents stay Ed25519 while the
	// dual-verify window is open. A wrong signature is tamper evidence and is
	// never replaced by silently trusting a recovery copy.
	signerLabel, sigErr := p.crypto.VerifyDocument(doc, payload)
	if sigErr != nil {
		fail("signature verification failed: " + sigErr.Error())
		if p.RequireSigned() {
			return PolicyEnvelope{}, errors.New("policy signature verification failed")
		}
		return PolicyEnvelope{Version: DocumentVersion}, nil
	}
	p.status.Signer = signerLabel
	if doc.Envelope.Generation < p.floor {
		fail(fmt.Sprintf("policy generation %d is below the pinned minimum %d", doc.Envelope.Generation, p.floor))
		return PolicyEnvelope{}, fmt.Errorf("policy rollback detected: generation %d is below the pinned minimum %d", doc.Envelope.Generation, p.floor)
	}
	if doc.Envelope.Generation > MaxGeneration {
		fail(fmt.Sprintf("policy generation %d exceeds the sanity ceiling %d", doc.Envelope.Generation, MaxGeneration))
		return PolicyEnvelope{}, fmt.Errorf("policy generation %d exceeds maximum bound %d", doc.Envelope.Generation, MaxGeneration)
	}
	p.generation = doc.Envelope.Generation
	p.raiseFloorLocked(doc.Envelope.Generation)
	if raiseErr := p.persistFloorLocked(p.floor); raiseErr != nil {
		return PolicyEnvelope{}, fmt.Errorf("policy generation floor persistence: %w", raiseErr)
	}
	u := doc.Envelope.UpdatedAt.UTC()
	p.status = PolicyStatus{Verified: true, Generation: p.generation, UpdatedAt: &u, Signer: p.status.Signer, MinimumGeneration: p.floor}
	if wasLegacy {
		if err := p.WriteDocument(doc); err != nil {
			return PolicyEnvelope{}, fmt.Errorf("policy encryption migration: %w", err)
		}
	}
	if err := p.writeLastKnownGoodLocked(doc); err != nil {
		// The current document is still authoritative; only the recovery copy could
		// not be refreshed. Keep going and let the next persist retry.
		log.Printf("policy last-known-good refresh failed: %v", err)
	}
	return doc.Envelope, nil
}

// LastLoadRecovered reports whether the most recent Load used the last-known-good
// document because the current file was missing or unverifiable.
func (p *Store) LastLoadRecovered() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.recovered
}

// recoverFromLastKnownGoodLocked falls back to the signed last-known-good copy
// and heals the current state file from it. The caller holds p.mu.
func (p *Store) recoverFromLastKnownGoodLocked() (PolicyEnvelope, bool) {
	doc, ok := p.loadLastKnownGoodLocked()
	if !ok || doc.Envelope.Generation < p.floor || doc.Envelope.Generation > MaxGeneration {
		return PolicyEnvelope{}, false
	}
	p.recovered = true
	p.generation = doc.Envelope.Generation
	p.raiseFloorLocked(doc.Envelope.Generation)
	if err := p.persistFloorLocked(p.floor); err != nil {
		log.Printf("policy generation floor persistence during recovery: %v", err)
	}
	u := doc.Envelope.UpdatedAt.UTC()
	p.status = PolicyStatus{Verified: true, Generation: p.generation, UpdatedAt: &u,
		Signer: p.crypto.DocumentSignerLabel(doc), MinimumGeneration: p.floor}
	if err := p.WriteDocument(doc); err != nil {
		log.Printf("policy state healing from last-known-good failed: %v", err)
	}
	_ = p.writeLastKnownGoodLocked(doc)
	return doc.Envelope, true
}

// SignBytes signs an arbitrary canonical payload with the policy signing key. It
// exists so the settings export can be authenticated by the same trust anchor the
// policy document already uses instead of introducing a second key to manage.
func (p *Store) SignBytes(payload []byte) ([]byte, error) {
	if p == nil {
		return nil, errors.New("settings signer unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.privateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("settings signer unavailable")
	}
	return ed25519.Sign(p.privateKey, payload), nil
}

// TrustedPublicKey returns a copy of the verification key.
func (p *Store) TrustedPublicKey() ed25519.PublicKey {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.publicKey) != ed25519.PublicKeySize {
		return nil
	}
	return append(ed25519.PublicKey(nil), p.publicKey...)
}

// legacyPrivateKey returns a copy of the legacy Ed25519 private key for the root
// compatibility adapter (the root wrapper exposes the same material to legacy
// forensics helpers and tests; the store itself only signs with it via SignBytes).
func (p *Store) legacyPrivateKey() ed25519.PrivateKey {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.privateKey) != ed25519.PrivateKeySize {
		return nil
	}
	return append(ed25519.PrivateKey(nil), p.privateKey...)
}

// policyFloorPath and lastGoodPath are the two auxiliary anchors next to the
// signed document: the authenticated generation floor and the signed
// last-known-good copy.
func (p *Store) policyFloorPath() string { return p.cfg.StateFile + ".floor" }
func (p *Store) lastGoodPath() string    { return p.cfg.StateFile + ".lastgood" }

func (p *Store) raiseFloorLocked(floor uint64) {
	if floor > p.floor {
		p.floor = floor
	}
}

// readPersistedFloor reads the authenticated generation floor. The boolean
// reports whether an anchor exists at all: its presence proves that a policy was
// persisted on this node before, even when the generation is still 1. A corrupt
// anchor is an error, not a zero: silently ignoring it would let a replayed
// document through.
func (p *Store) readPersistedFloor() (uint64, bool, error) {
	path := p.policyFloorPath()
	data, err := secguard.ReadBoundedPrivateFile(path, 64<<10)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if p.storage != nil {
		// Strict read: the generation floor is the anti-rollback anchor. Accepting a
		// plaintext copy here would let a writer with state-directory access lower it
		// (and replay an old signed policy), so a document that is not an
		// authenticated envelope is an error.
		plain, wasLegacy, decryptErr := p.storage.Decrypt(path, "policy-generation-floor", data, nil)
		if decryptErr != nil {
			return 0, true, decryptErr
		}
		if wasLegacy {
			return 0, true, errors.New("policy generation floor is not authenticated")
		}
		data = plain
	}
	var document policyFloorDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return 0, true, fmt.Errorf("policy generation floor: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return 0, true, errors.New("policy generation floor contains trailing data")
	}
	if document.Schema != policyFloorSchema {
		return 0, true, errors.New("unsupported policy generation floor schema")
	}
	if document.MinimumGeneration > MaxGeneration {
		return 0, true, errors.New("policy generation floor exceeds maximum bound")
	}
	return document.MinimumGeneration, true, nil
}

func (p *Store) persistFloorLocked(floor uint64) error {
	if floor < BootstrapPolicyGenerationFloor {
		floor = BootstrapPolicyGenerationFloor
	}
	data, err := json.Marshal(policyFloorDocument{
		Schema: policyFloorSchema, MinimumGeneration: floor, UpdatedAt: time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	path := p.policyFloorPath()
	if p.storage != nil {
		data, err = p.storage.Encrypt(path, "policy-generation-floor", 0, data)
		if err != nil {
			return err
		}
	}
	return secguard.AtomicWriteFile(path, append(data, '\n'), 0o600)
}

// EncodeDocumentFor renders a signed document for one store path. The encryption
// AAD binds the purpose and the path, so the last-known-good copy is encrypted
// under its own path.
func (p *Store) EncodeDocumentFor(path, purpose string, doc PolicyDocument) ([]byte, error) {
	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	encoded = append(encoded, '\n')
	if p.storage != nil {
		encoded, err = p.storage.Encrypt(path, purpose, 0, encoded)
		if err != nil {
			return nil, err
		}
		encoded = append(encoded, '\n')
	}
	return encoded, nil
}

// DecodeDocumentFrom decrypts (when configured) and strictly parses one
// persisted policy document. The boolean reports whether a legacy plaintext
// envelope was migrated.
func (p *Store) DecodeDocumentFrom(path, purpose string, data []byte) (PolicyDocument, bool, error) {
	legacy := false
	if p.storage != nil {
		// Explicit migration read: the document is Ed25519-signed, so the encryption
		// envelope only adds confidentiality here. The verified signature decides
		// whether the content is trusted; a pre-encryption document is re-written
		// encrypted after verification.
		plain, wasLegacy, err := p.storage.DecryptForMigration(path, purpose, data, nil)
		if err != nil {
			return PolicyDocument{}, false, err
		}
		data = plain
		legacy = wasLegacy
	}
	doc, err := DecodePolicyDocument(data)
	return doc, legacy, err
}

func (p *Store) decodeDocumentFrom(path, purpose string, data []byte) (PolicyDocument, bool, error) {
	return p.DecodeDocumentFrom(path, purpose, data)
}

// WriteDocument atomically persists one signed document as the current state.
func (p *Store) WriteDocument(doc PolicyDocument) error {
	encoded, err := p.EncodeDocumentFor(p.cfg.StateFile, "policy-state", doc)
	if err != nil {
		return err
	}
	return secguard.AtomicWriteFile(p.cfg.StateFile, encoded, 0o600)
}

func (p *Store) writeLastKnownGoodLocked(doc PolicyDocument) error {
	encoded, err := p.EncodeDocumentFor(p.lastGoodPath(), "policy-state-lastgood", doc)
	if err != nil {
		return err
	}
	return secguard.AtomicWriteFile(p.lastGoodPath(), encoded, 0o600)
}

func (p *Store) loadLastKnownGoodLocked() (PolicyDocument, bool) {
	path := p.lastGoodPath()
	data, err := secguard.ReadBoundedPrivateFile(path, p.MaxStateBytes())
	if err != nil {
		return PolicyDocument{}, false
	}
	doc, _, err := p.DecodeDocumentFrom(path, "policy-state-lastgood", data)
	if err != nil {
		return PolicyDocument{}, false
	}
	payload, err := CanonicalPolicy(doc.Envelope)
	if err != nil {
		return PolicyDocument{}, false
	}
	if _, err := p.crypto.VerifyDocument(doc, payload); err != nil {
		return PolicyDocument{}, false
	}
	return doc, true
}

// Persist signs and atomically stores the next policy generation.
func (p *Store) Persist(nodeName, enforcement, xdrMode string, blocks []contracts.PolicyBlock) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now().UTC()
	active := make([]contracts.PolicyBlock, 0, len(blocks))
	for _, block := range blocks {
		if block.ExpiresAt.After(now) {
			active = append(active, block)
		}
	}
	nextGeneration := p.generation + 1
	if nextGeneration < p.floor {
		// A persisted document is the authority on the generation; it may never be
		// older than the pinned floor, even if an in-memory state was restored from
		// a backup.
		nextGeneration = p.floor + 1
	}
	if nextGeneration > MaxGeneration {
		return fmt.Errorf("policy generation %d exceeds maximum bound %d", nextGeneration, MaxGeneration)
	}
	envelope := PolicyEnvelope{
		Version: DocumentVersion, Generation: nextGeneration, NodeName: nodeName,
		Enforcement: enforcement, XDRMode: xdrMode, UpdatedAt: now, Blocks: active,
	}
	payload, err := CanonicalPolicy(envelope)
	if err != nil {
		return err
	}
	// New snapshots are strictly ML-DSA-87 signed (V6.4.0 AP 5); V1 Ed25519
	// documents are verification-only during the migration window.
	doc, err := p.crypto.SignDocument(envelope, payload)
	if err != nil {
		return err
	}
	if err := p.WriteDocument(doc); err != nil {
		return err
	}
	p.generation = envelope.Generation
	p.raiseFloorLocked(envelope.Generation)
	if err := p.persistFloorLocked(p.floor); err != nil {
		return fmt.Errorf("signed policy persisted but the generation floor could not be raised: %w", err)
	}
	if err := p.writeLastKnownGoodLocked(doc); err != nil {
		log.Printf("policy last-known-good persistence failed: %v", err)
	}
	u := now
	p.status = PolicyStatus{Verified: true, Generation: p.generation, UpdatedAt: &u,
		Signer: p.crypto.DocumentSignerLabel(doc), MinimumGeneration: p.floor}
	return nil
}

// Status returns a copy of the current verification projection.
func (p *Store) Status() PolicyStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	status := p.status
	// The floor is always at least the compiled-in bootstrap value, even before
	// the first load has run.
	if status.MinimumGeneration < p.floor {
		status.MinimumGeneration = p.floor
	}
	if status.MinimumGeneration < BootstrapPolicyGenerationFloor {
		status.MinimumGeneration = BootstrapPolicyGenerationFloor
	}
	return status
}
