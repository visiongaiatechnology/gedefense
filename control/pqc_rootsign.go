// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Root/offline hybrid dual-signature verification (AP 5 / B2b).
//
// Root-of-trust artifacts (release and installer manifests, TUF root/feed
// metadata, GeoIP sidecars) are authenticated by BOTH an ML-DSA-87 (FIPS 204,
// category 5) and an SLH-DSA-SHAKE-256s (FIPS 205, category 5) signature over
// the same artifact bytes. The two families rest on different hardness
// assumptions, so a break of one does not invalidate the other.
//
// The shared envelope is control/pqc.HybridEnvelope. Verification here is the
// production trust boundary for those artifacts:
//
//   - the pinned key registry is loaded from the path in
//     GEDEFENSE_PQC_ROOT_KEYS (strict: regular non-symlink file, not
//     group/world-writable) and every key is bound to its key ID;
//   - the SLH-DSA part is verified by the real FIPS-205 implementation in
//     control/pqc/slhdsa (no fake, no placeholder, no fallback algorithm);
//   - the domain is pinned per artifact class (pqc.DomainReleaseManifest,
//     pqc.DomainTUFRoot, pqc.DomainTUFFeed, pqc.DomainGeoIP) so an envelope
//     cannot be replayed into a different purpose;
//   - a legacy Ed25519 artifact is accepted only while the dual-verify window is
//     open (GEDEFENSE_PQC_LEGACY_VERIFY, default enabled). A V2 artifact is
//     never accepted on Ed25519 alone; a present-but-invalid hybrid envelope is
//     a hard failure, never a reason to try the legacy path.
//
// Signing helper functions live in pqc_rootsign_keys.go; the offline signing CLI
// is control/cmd/vgt-release-sign.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	// rootLegacyVerifyEnv controls the Ed25519 dual-verify window. Default:
	// enabled. Values 0/false/off/no/disabled close the window.
	rootLegacyVerifyEnv = "GEDEFENSE_PQC_LEGACY_VERIFY"
	// rootKeyRegistryEnv names the pinned root public-key registry file.
	rootKeyRegistryEnv = "GEDEFENSE_PQC_ROOT_KEYS"

	// rootRegistrySchema is the canonical registry document schema.
	rootRegistrySchema = "vgt-gedefense-pqc-root-keys-v1"
	// rootEnvelopeJSONSchema is the canonical JSON wrapper for one binary hybrid
	// envelope embedded in a root artifact.
	rootEnvelopeJSONSchema = "vgt-gedefense-pqc-root-envelope-v1"
	// rootKeyIDDomain separates the public-key digest from every other hash use.
	rootKeyIDDomain = "vgt-gedefense-root-key-v1\n"

	// rootMaxRegistryBytes bounds the pinned registry before JSON decoding.
	rootMaxRegistryBytes = 128 << 10
	// rootMaxEnvelopeJSONBytes bounds one base64-wrapped envelope
	// (base64 of the ~35 KiB hybrid envelope plus JSON overhead).
	rootMaxEnvelopeJSONBytes = 96 << 10
	// rootMaxRegistryKeys bounds the number of pinned keys.
	rootMaxRegistryKeys = 16
	// rootRequiredPublicKeys is the number of usable (non-retired) keys a
	// registry needs for a hybrid verification.
	rootRequiredPublicKeys = 1
)

// rootKeyState is the rotation state of one pinned root key. Active and
// overlap keys verify; retired keys never do (an envelope naming a retired key
// is rejected instead of silently falling back to another key).
type rootKeyState string

const (
	rootKeyStateActive  rootKeyState = "active"
	rootKeyStateOverlap rootKeyState = "overlap"
	rootKeyStateRetired rootKeyState = "retired"
)

var (
	// ErrRootPQCEnvelope reports a malformed hybrid envelope or JSON wrapper.
	ErrRootPQCEnvelope = errors.New("root PQC hybrid envelope is invalid")
	// ErrRootPQCRegistry reports a missing or invalid pinned key registry.
	ErrRootPQCRegistry = errors.New("root PQC key registry is unavailable")
	// ErrRootPQCVerification reports a hybrid signature that did not verify.
	ErrRootPQCVerification = errors.New("root PQC hybrid signature verification failed")
	// ErrRootPQCRequired reports a V2 artifact without a hybrid envelope.
	ErrRootPQCRequired = errors.New("V2 root artifact requires an ML-DSA-87 + SLH-DSA hybrid envelope")
	// ErrRootLegacyDisabled reports a legacy Ed25519 artifact after the
	// dual-verify window was closed.
	ErrRootLegacyDisabled = errors.New("legacy Ed25519 verification is disabled by " + rootLegacyVerifyEnv)
	// ErrRootLegacyInvalid reports a legacy Ed25519 signature that did not verify.
	ErrRootLegacyInvalid = errors.New("root legacy Ed25519 signature verification failed")
)

// rootLegacyVerifyEnabled reports whether legacy Ed25519 artifacts are still
// accepted. The default is enabled so an upgrade keeps every old artifact
// verifiable; the documented window close sets GEDEFENSE_PQC_LEGACY_VERIFY=0.
// Unrecognized values keep the safe (enabled) default; they are never silently
// interpreted as "disabled".
func rootLegacyVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(rootLegacyVerifyEnv))) {
	case "0", "false", "off", "no", "disabled":
		return false
	default:
		return true
	}
}

// rootEnvelopeJSON is the canonical wrapper for one hybrid envelope inside a
// JSON root artifact (release manifest, TUF envelope, GeoIP sidecar).
type rootEnvelopeJSON struct {
	Schema         string `json:"schema"`
	EnvelopeBase64 string `json:"envelope_base64"`
}

// rootPinnedKey is one validated root public-key entry. The ML-DSA-87 key is
// kept in its parsed form; the SLH-DSA public key is the plain 64-byte FIPS 205
// encoding and is parsed by the verifier adapter on use (it is cheap).
type rootPinnedKey struct {
	id     string
	state  rootKeyState
	ml     *pqc.PublicKey
	slh    []byte
	legacy ed25519.PublicKey
}

// usable reports whether a hybrid envelope may select this key.
func (key rootPinnedKey) usable() bool { return key.state != rootKeyStateRetired }

// rootKeyRegistry is the validated set of pinned root keys.
type rootKeyRegistry struct {
	keys []rootPinnedKey
}

// rootKeyRegistryDocument is the strict on-disk registry schema. Only public
// keys are stored; no secret ever enters this document.
type rootKeyRegistryDocument struct {
	Schema string                 `json:"schema"`
	Keys   []rootKeyRegistryEntry `json:"keys"`
}

type rootKeyRegistryEntry struct {
	KeyID                          string `json:"key_id"`
	State                          string `json:"state"`
	MLDSA87PublicKeyBase64         string `json:"ml_dsa_87_public_key_base64"`
	SLHDSASHAKE256sPublicKeyBase64 string `json:"slh_dsa_shake_256s_public_key_base64"`
	LegacyEd25519PublicKeyBase64   string `json:"legacy_ed25519_public_key_base64,omitempty"`
}

// rootKeyID derives the stable key identity: lowercase hex SHA-256 over the
// domain label and both canonical public-key encodings. It is public metadata,
// never a secret.
func rootKeyID(mlPublicKey, slhPublicKey []byte) string {
	digest := sha256.New()
	_, _ = digest.Write([]byte(rootKeyIDDomain))
	_, _ = digest.Write(mlPublicKey)
	_, _ = digest.Write(slhPublicKey)
	return fmt.Sprintf("%x", digest.Sum(nil))
}

// loadRootKeyRegistry loads the pinned registry named by GEDEFENSE_PQC_ROOT_KEYS.
// It fails closed when the variable is unset: a hybrid envelope present without a
// pinned registry is a configuration error, never a reason to fall back.
func loadRootKeyRegistry() (*rootKeyRegistry, error) {
	path := strings.TrimSpace(os.Getenv(rootKeyRegistryEnv))
	if path == "" {
		return nil, fmt.Errorf("%w: %s is not configured", ErrRootPQCRegistry, rootKeyRegistryEnv)
	}
	return loadRootKeyRegistryFile(path)
}

// loadRootKeyRegistryFile loads one registry file with strict file hygiene.
func loadRootKeyRegistryFile(path string) (*rootKeyRegistry, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%w: registry path must be absolute", ErrRootPQCRegistry)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootPQCRegistry, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: registry must be a regular non-symlink file", ErrRootPQCRegistry)
	}
	if info.Size() <= 0 || info.Size() > rootMaxRegistryBytes {
		return nil, fmt.Errorf("%w: registry size outside the accepted boundary", ErrRootPQCRegistry)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%w: registry must not be group/world writable", ErrRootPQCRegistry)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootPQCRegistry, err)
	}
	return parseRootKeyRegistry(raw)
}

// parseRootKeyRegistry strictly decodes and validates a pinned registry.
func parseRootKeyRegistry(raw []byte) (*rootKeyRegistry, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var document rootKeyRegistryDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Errorf("%w: registry JSON rejected: %v", ErrRootPQCRegistry, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: registry contains trailing data", ErrRootPQCRegistry)
	}
	if document.Schema != rootRegistrySchema {
		return nil, fmt.Errorf("%w: registry schema mismatch", ErrRootPQCRegistry)
	}
	if len(document.Keys) == 0 || len(document.Keys) > rootMaxRegistryKeys {
		return nil, fmt.Errorf("%w: registry key count outside bounds", ErrRootPQCRegistry)
	}
	registry := &rootKeyRegistry{keys: make([]rootPinnedKey, 0, len(document.Keys))}
	seen := make(map[string]struct{}, len(document.Keys))
	usable := 0
	for index, entry := range document.Keys {
		key, err := parseRootKeyRegistryEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: key %d: %v", ErrRootPQCRegistry, index, err)
		}
		if _, duplicate := seen[key.id]; duplicate {
			return nil, fmt.Errorf("%w: duplicate key id", ErrRootPQCRegistry)
		}
		seen[key.id] = struct{}{}
		if key.usable() {
			usable++
		}
		registry.keys = append(registry.keys, key)
	}
	if usable < rootRequiredPublicKeys {
		return nil, fmt.Errorf("%w: no active or overlap key is pinned", ErrRootPQCRegistry)
	}
	return registry, nil
}

// parseRootKeyRegistryEntry validates one registry entry against its key ID.
func parseRootKeyRegistryEntry(entry rootKeyRegistryEntry) (rootPinnedKey, error) {
	state := rootKeyState(strings.ToLower(strings.TrimSpace(entry.State)))
	switch state {
	case rootKeyStateActive, rootKeyStateOverlap, rootKeyStateRetired:
	default:
		return rootPinnedKey{}, errors.New("key state is not active/overlap/retired")
	}
	mlEncoded, err := rootCanonicalBase64(entry.MLDSA87PublicKeyBase64)
	if err != nil {
		return rootPinnedKey{}, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	if len(mlEncoded) != pqc.MLDSA87PublicKeySize {
		return rootPinnedKey{}, fmt.Errorf("ML-DSA-87 public key is %d bytes, want %d", len(mlEncoded), pqc.MLDSA87PublicKeySize)
	}
	slhEncoded, err := rootCanonicalBase64(entry.SLHDSASHAKE256sPublicKeyBase64)
	if err != nil {
		return rootPinnedKey{}, fmt.Errorf("SLH-DSA public key: %w", err)
	}
	if len(slhEncoded) != slhdsa.PublicKeySize {
		return rootPinnedKey{}, fmt.Errorf("SLH-DSA public key is %d bytes, want %d", len(slhEncoded), slhdsa.PublicKeySize)
	}
	mlKey, err := pqc.DecodePublicKey(mlEncoded)
	if err != nil {
		return rootPinnedKey{}, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	var legacy ed25519.PublicKey
	if strings.TrimSpace(entry.LegacyEd25519PublicKeyBase64) != "" {
		decoded, err := rootCanonicalBase64(entry.LegacyEd25519PublicKeyBase64)
		if err != nil || len(decoded) != ed25519.PublicKeySize {
			return rootPinnedKey{}, errors.New("legacy Ed25519 public key is invalid")
		}
		legacy = ed25519.PublicKey(append([]byte(nil), decoded...))
	}
	keyID := rootKeyID(mlEncoded, slhEncoded)
	if entry.KeyID != keyID {
		return rootPinnedKey{}, fmt.Errorf("key id does not match the public keys")
	}
	return rootPinnedKey{id: keyID, state: state, ml: mlKey, slh: append([]byte(nil), slhEncoded...), legacy: legacy}, nil
}

// rootCanonicalBase64 accepts only canonical standard base64 so one key cannot
// have multiple signed/registry representations.
func rootCanonicalBase64(value string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("value is not canonical base64")
	}
	return decoded, nil
}

// candidates returns the pinned keys a hybrid envelope may select, in a
// deterministic order. An envelope that names key IDs selects exactly that key;
// a retired key is rejected explicitly. An envelope without key IDs may match
// any active/overlap key (rotation overlap); both signatures must still verify
// under one single key.
func (registry *rootKeyRegistry) candidates(envelope *pqc.HybridEnvelope) ([]rootPinnedKey, error) {
	if registry == nil || len(registry.keys) == 0 {
		return nil, fmt.Errorf("%w: empty registry", ErrRootPQCRegistry)
	}
	mlKeyID, slhKeyID := envelope.KeyIDs()
	usable := make([]rootPinnedKey, 0, len(registry.keys))
	for _, key := range registry.keys {
		if key.usable() {
			usable = append(usable, key)
		}
	}
	if len(mlKeyID) == 0 && len(slhKeyID) == 0 {
		if len(usable) == 0 {
			return nil, fmt.Errorf("%w: no active or overlap root key", ErrRootPQCRegistry)
		}
		return usable, nil
	}
	if len(mlKeyID) == 0 || len(slhKeyID) == 0 || !bytes.Equal(mlKeyID, slhKeyID) {
		return nil, fmt.Errorf("%w: envelope key ids are inconsistent", ErrRootPQCEnvelope)
	}
	keyID := fmt.Sprintf("%x", mlKeyID)
	for _, key := range registry.keys {
		if key.id != keyID {
			continue
		}
		if !key.usable() {
			return nil, fmt.Errorf("%w: envelope names a retired root key", ErrRootPQCVerification)
		}
		return []rootPinnedKey{key}, nil
	}
	return nil, fmt.Errorf("%w: envelope names a key that is not pinned", ErrRootPQCVerification)
}

// rootSLHDSAVerifier is the production adapter over control/pqc/slhdsa. It
// verifies FIPS 205 signatures with the real implementation; there is no
// placeholder and no algorithm fallback.
type rootSLHDSAVerifier struct{}

// Verify reports whether signature is a valid SLH-DSA-SHAKE-256s signature of
// message under publicKey. Wrong lengths and unparsable keys are rejected.
func (rootSLHDSAVerifier) Verify(publicKey, message, signature []byte) bool {
	if len(publicKey) != slhdsa.PublicKeySize || len(signature) != slhdsa.SignatureSize {
		return false
	}
	key, err := slhdsa.UnmarshalPublicKey(publicKey)
	if err != nil {
		return false
	}
	return slhdsa.Verify(key, message, signature)
}

// PublicKeySize reports the FIPS 205 SLH-DSA-SHAKE-256s public-key width.
func (rootSLHDSAVerifier) PublicKeySize() int { return slhdsa.PublicKeySize }

// verifyRootLegacyEd25519 verifies the legacy single-signature path of a root
// artifact while the dual-verify window is open. signedBytes is the exact byte
// string the legacy scheme covered (it differs per site: release manifests
// prepend their V1 domain, TUF and GeoIP sign their canonical bytes directly).
// When the window is closed this returns ErrRootLegacyDisabled and the caller
// must require the hybrid envelope instead.
func verifyRootLegacyEd25519(publicKey ed25519.PublicKey, signedBytes, signature []byte) error {
	if !rootLegacyVerifyEnabled() {
		return ErrRootLegacyDisabled
	}
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: wrong key or signature length", ErrRootLegacyInvalid)
	}
	if !ed25519.Verify(publicKey, signedBytes, signature) {
		return ErrRootLegacyInvalid
	}
	return nil
}

// verifyRootHybridEnvelopeJSON verifies the canonical JSON wrapper of one
// hybrid envelope over message for the pinned domain.
func verifyRootHybridEnvelopeJSON(domain string, message, wrapperJSON []byte) error {
	parsed, err := parseRootEnvelopeJSON(wrapperJSON)
	if err != nil {
		return err
	}
	return verifyRootHybridEnvelope(domain, message, parsed)
}

// verifyRootHybridEnvelope verifies one parsed hybrid envelope over message for
// the pinned domain and the pinned key registry. Both signatures must verify;
// a present envelope is verified or rejected, never downgraded to Ed25519.
func verifyRootHybridEnvelope(domain string, message []byte, envelope *pqc.HybridEnvelope) error {
	if envelope == nil {
		return fmt.Errorf("%w: nil envelope", ErrRootPQCEnvelope)
	}
	if err := pqc.ValidateDomain(domain); err != nil {
		return fmt.Errorf("%w: %v", ErrRootPQCEnvelope, err)
	}
	if envelope.Domain() != domain {
		return fmt.Errorf("%w: envelope domain %q does not match the expected domain %q", ErrRootPQCEnvelope, envelope.Domain(), domain)
	}
	registry, err := loadRootKeyRegistry()
	if err != nil {
		return err
	}
	candidates, err := registry.candidates(envelope)
	if err != nil {
		return err
	}
	verifier := rootSLHDSAVerifier{}
	var failures []error
	for _, key := range candidates {
		if err := pqc.VerifyHybridEnvelope(envelope, domain, message, key.ml, key.slh, verifier); err == nil {
			return nil
		} else {
			failures = append(failures, err)
		}
	}
	return fmt.Errorf("%w for domain %q: %v", ErrRootPQCVerification, domain, errors.Join(failures...))
}

// parseRootEnvelopeJSON strictly decodes the canonical JSON wrapper and parses
// the enclosed binary envelope. Structural violations are rejected before any
// signature verification.
func parseRootEnvelopeJSON(raw []byte) (*pqc.HybridEnvelope, error) {
	if len(raw) == 0 || len(raw) > rootMaxEnvelopeJSONBytes {
		return nil, fmt.Errorf("%w: wrapper size outside bounds", ErrRootPQCEnvelope)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var wrapper rootEnvelopeJSON
	if err := decoder.Decode(&wrapper); err != nil {
		return nil, fmt.Errorf("%w: wrapper JSON rejected: %v", ErrRootPQCEnvelope, err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: wrapper contains trailing data", ErrRootPQCEnvelope)
	}
	if wrapper.Schema != rootEnvelopeJSONSchema {
		return nil, fmt.Errorf("%w: wrapper schema mismatch", ErrRootPQCEnvelope)
	}
	encoded, err := rootCanonicalBase64(wrapper.EnvelopeBase64)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootPQCEnvelope, err)
	}
	envelope, err := pqc.ParseHybridEnvelope(encoded)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrRootPQCEnvelope, err)
	}
	return envelope, nil
}
