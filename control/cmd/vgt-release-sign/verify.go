// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// Verification half of vgt-release-sign: pinned-registry parsing, real SLH-DSA
// verification through control/pqc/slhdsa and the envelope key-ID/rotation rules.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

// slhVerifier is the production adapter over control/pqc/slhdsa. The CLI uses
// the same real FIPS 205 verifier as the control plane.
type slhVerifier struct{}

func (slhVerifier) Verify(publicKey, message, signature []byte) bool {
	if len(publicKey) != slhdsa.PublicKeySize || len(signature) != slhdsa.SignatureSize {
		return false
	}
	key, err := slhdsa.UnmarshalPublicKey(publicKey)
	if err != nil {
		return false
	}
	return slhdsa.Verify(key, message, signature)
}

func (slhVerifier) PublicKeySize() int { return slhdsa.PublicKeySize }

// loadRegistry parses the pinned public-key registry.
func loadRegistry(path string) (*registryDocument, []byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errors.New("registry must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, nil, errors.New("registry must not be group/world writable")
	}
	raw, err := strictInputFile(path, maxRegistryBytes)
	if err != nil {
		return nil, nil, err
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var document registryDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, nil, fmt.Errorf("registry JSON: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, nil, errors.New("registry contains trailing data")
	}
	if document.Schema != registrySchema {
		return nil, nil, errors.New("registry schema mismatch")
	}
	if len(document.Keys) == 0 || len(document.Keys) > maxRegistryKeys {
		return nil, nil, errors.New("registry key count outside bounds")
	}
	return &document, raw, nil
}

// runVerify implements:
//
//	verify --domain D --in FILE --envelope FILE --keys REGISTRY
func runVerify(args []string) int {
	set := newFlagSet("verify")
	domain := set.String("domain", "", "pinned V2 domain context")
	input := set.String("in", "", "absolute artifact file that was signed")
	envelopePath := set.String("envelope", "", "absolute envelope JSON file")
	keysPath := set.String("keys", "", "absolute pinned root-key registry")
	if ok, code := parseFlags(set, args); !ok {
		return code
	}
	if *domain == "" || *input == "" || *envelopePath == "" || *keysPath == "" {
		return failf("verify: --domain, --in, --envelope and --keys are required")
	}
	if err := pqc.ValidateDomain(*domain); err != nil {
		return failf("verify: %v", err)
	}
	message, err := strictInputFile(*input, maxArtifactBytes)
	if err != nil {
		return failf("verify: %v", err)
	}
	envelopeRaw, err := strictInputFile(*envelopePath, maxEnvelopeBytes)
	if err != nil {
		return failf("verify: %v", err)
	}
	var wrapper envelopeJSON
	decoder := json.NewDecoder(strings.NewReader(string(envelopeRaw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&wrapper); err != nil {
		return failf("verify: envelope JSON: %v", err)
	}
	if wrapper.Schema != envelopeJSONSchema {
		return failf("verify: envelope schema mismatch")
	}
	envelopeBytes, err := base64.StdEncoding.DecodeString(wrapper.EnvelopeBase64)
	if err != nil {
		return failf("verify: envelope base64: %v", err)
	}
	envelope, err := pqc.ParseHybridEnvelope(envelopeBytes)
	if err != nil {
		return failf("verify: %v", err)
	}
	if envelope.Domain() != *domain {
		return failf("verify: envelope domain %q does not match %q", envelope.Domain(), *domain)
	}
	registry, _, err := loadRegistry(*keysPath)
	if err != nil {
		return failf("verify: %v", err)
	}
	verifier := slhVerifier{}
	candidates, err := selectRegistryKeys(registry, envelope)
	if err != nil {
		return failf("verify: %v", err)
	}
	var failures []error
	for _, entry := range candidates {
		mlEncoded, decodeErr := base64.StdEncoding.DecodeString(entry.MLDSA87PublicKeyBase64)
		if decodeErr != nil {
			failures = append(failures, decodeErr)
			continue
		}
		mlKey, decodeErr := pqc.DecodePublicKey(mlEncoded)
		if decodeErr != nil {
			failures = append(failures, decodeErr)
			continue
		}
		slhEncoded, decodeErr := base64.StdEncoding.DecodeString(entry.SLHDSASHAKE256sPublicKeyBase64)
		if decodeErr != nil {
			failures = append(failures, decodeErr)
			continue
		}
		if verifyErr := pqc.VerifyHybridEnvelope(envelope, *domain, message, mlKey, slhEncoded, verifier); verifyErr != nil {
			failures = append(failures, verifyErr)
			continue
		}
		fmt.Printf("verified: domain=%s key_id=%s\n", *domain, entry.KeyID)
		return 0
	}
	return failf("verify: hybrid signature verification failed: %v", errors.Join(failures...))
}

// selectRegistryKeys applies the envelope key-ID binding and the rotation rules.
func selectRegistryKeys(registry *registryDocument, envelope *pqc.HybridEnvelope) ([]registryKey, error) {
	usable := make([]registryKey, 0, len(registry.Keys))
	for _, entry := range registry.Keys {
		switch entry.State {
		case "active", "overlap":
			usable = append(usable, entry)
		case "retired":
		default:
			return nil, fmt.Errorf("registry key %s has an invalid state", entry.KeyID)
		}
	}
	if len(usable) == 0 {
		return nil, errors.New("registry has no active or overlap key")
	}
	mlKeyID, slhKeyID := envelope.KeyIDs()
	if len(mlKeyID) == 0 && len(slhKeyID) == 0 {
		return usable, nil
	}
	if len(mlKeyID) == 0 || !equalBytes(mlKeyID, slhKeyID) {
		return nil, errors.New("envelope key ids are inconsistent")
	}
	want := hex.EncodeToString(mlKeyID)
	for _, entry := range usable {
		if entry.KeyID == want {
			return []registryKey{entry}, nil
		}
	}
	return nil, errors.New("envelope names a key that is not pinned and usable")
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
