package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"
)

const forensicsDocumentVersion = 1
const forensicsDomain = "VGT-GEDEFENSE-FORENSICS-V1\x00"

type ForensicsEnvelope struct {
	Version         int           `json:"version"`
	ExportedAt      time.Time     `json:"exported_at"`
	SoftwareVersion string        `json:"software_version"`
	NodeName        string        `json:"node_name"`
	NodeMode        string        `json:"node_mode"`
	Enforcement     string        `json:"enforcement"`
	Policy          PolicyStatus  `json:"policy"`
	XDR             XDRStatus     `json:"xdr"`
	Incidents       []XDRIncident `json:"incidents"`
	Events          []Event       `json:"events"`
	Blocks          []BlockEntry  `json:"blocks"`
}

// SignedForensicsDocument is one exported forensics document.
//
// V1 (legacy, read-only) carries the Ed25519 signature and the embedded Ed25519
// public key. V6.4.0 AP 5 adds the V2 signature envelope (ML-DSA-87, FIPS 204);
// every V2 field is omitempty so a V1 document re-encodes unchanged and an old
// (strict) reader refuses a V2 document instead of ignoring the algorithm.
type SignedForensicsDocument struct {
	Envelope  ForensicsEnvelope `json:"envelope"`
	Signer    string            `json:"signer"`
	PublicKey string            `json:"public_key,omitempty"`
	Signature string            `json:"signature"`

	// Schema is the signature schema: 0/1 = legacy Ed25519, 2 = ML-DSA-87.
	Schema int `json:"schema,omitempty"`
	// Algorithm is the V2 wire algorithm token ("ml-dsa-87").
	Algorithm string `json:"algorithm,omitempty"`
	// KeyID pins the ML-DSA-87 key used for the signature.
	KeyID string `json:"key_id,omitempty"`
	// CreatedAt records when the V2 signature was produced.
	CreatedAt *time.Time `json:"created_at,omitempty"`
	// PQCPublicKey is the embedded ML-DSA-87 public key (base64url, 2592 B) so
	// the export can be verified offline against a pinned anchor.
	PQCPublicKey string `json:"pqc_public_key,omitempty"`
}

func forensicsPayload(envelope ForensicsEnvelope) ([]byte, error) {
	if envelope.Version != forensicsDocumentVersion {
		return nil, errors.New("unsupported forensics document version")
	}
	payload, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	return append([]byte(forensicsDomain), payload...), nil
}

func (p *PolicyStore) SignForensics(snapshot Snapshot) (SignedForensicsDocument, error) {
	if p == nil {
		return SignedForensicsDocument{}, errors.New("forensics signer unavailable")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	envelope := ForensicsEnvelope{
		Version: forensicsDocumentVersion, ExportedAt: time.Now().UTC(), SoftwareVersion: snapshot.Version,
		NodeName: snapshot.NodeName, NodeMode: snapshot.NodeMode, Enforcement: snapshot.Enforcement,
		Policy: snapshot.Policy, XDR: snapshot.XDR, Incidents: snapshot.Incidents, Events: snapshot.Events, Blocks: snapshot.Blocks,
	}
	payload, err := forensicsPayload(envelope)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	// New exports are always ML-DSA-87 signed. There is no code path that writes
	// an Ed25519 forensics document any more; the legacy verifier only exists for
	// documents exported before the migration.
	signer, err := newForensicsPQCSigner(p)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	signature, createdAt, err := signer.sign(payload)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	return SignedForensicsDocument{
		Envelope:     envelope,
		Signer:       signer.Label(),
		Signature:    base64.RawURLEncoding.EncodeToString(signature),
		Schema:       forensicsSchemaV2,
		Algorithm:    pqcAlgorithmMLDSA87,
		KeyID:        signer.KeyID(),
		CreatedAt:    &createdAt,
		PQCPublicKey: base64.RawURLEncoding.EncodeToString(signer.PublicKeyBytes()),
	}, nil
}

// VerifyForensicsBytes verifies one export against a pinned public-key anchor.
//
// trustedPublicKey is either the legacy 32-byte Ed25519 key (V1 documents, only
// while the dual-verify window is open) or the 2592-byte ML-DSA-87 key (V2
// documents). The document schema selects the verifier; a V2 document can never
// be accepted through the Ed25519 path and a wrong-size anchor produces a clear
// error instead of a silent downgrade.
func VerifyForensicsBytes(data []byte, trustedPublicKey []byte) (SignedForensicsDocument, error) {
	var document SignedForensicsDocument
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return SignedForensicsDocument{}, fmt.Errorf("forensics document: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return SignedForensicsDocument{}, errors.New("forensics document contains trailing JSON")
	}
	schema, err := splitForensicsScheme(document)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	if schema == forensicsSchemaV2 {
		if err := verifyForensicsV2(document, trustedPublicKey); err != nil {
			return SignedForensicsDocument{}, err
		}
	} else if err := verifyForensicsV1(document, trustedPublicKey); err != nil {
		return SignedForensicsDocument{}, err
	}
	return document, nil
}

func VerifyForensicsFile(documentPath, publicKeyPath string) (SignedForensicsDocument, error) {
	documentInfo, err := os.Lstat(documentPath)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	if !documentInfo.Mode().IsRegular() || documentInfo.Mode()&os.ModeSymlink != 0 || documentInfo.Size() <= 0 || documentInfo.Size() > 128<<20 {
		return SignedForensicsDocument{}, errors.New("forensics document must be a bounded regular non-symlink file")
	}
	publicInfo, err := os.Lstat(publicKeyPath)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	if !publicInfo.Mode().IsRegular() || publicInfo.Mode()&os.ModeSymlink != 0 || publicInfo.Mode().Perm()&0o022 != 0 {
		return SignedForensicsDocument{}, errors.New("trusted forensics public key must be a non-writable regular non-symlink file")
	}
	document, err := os.ReadFile(documentPath)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	publicKey, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return SignedForensicsDocument{}, err
	}
	return VerifyForensicsBytes(document, publicKey)
}
