// STATUS: DIAMANT VGT SUPREME
//
// Permit store crypto primitives (Wave 2B, Layer 2b): private-file profile
// checks, HMAC-SHA-512 V2 / read-only HMAC-SHA-256 V1 envelope sealing and
// opening, transport decoding, private key creation and the atomic 0600 file
// writer shared with the permit broker and review-queue store.
package policy

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

const permitStoreKeyBytes = 32

// permitStoreTransport is the authenticated store payload. Each permit is kept
// as a raw JSON object so one invalid object is dropped with a counted reason
// instead of invalidating the whole store.
type permitStoreTransport struct {
	Schema   string            `json:"schema"`
	Sequence uint64            `json:"sequence"`
	Permits  []json.RawMessage `json:"permits"`
}

// permitStoreHMACEnvelope is the integrity-only fallback envelope used when no
// storage cipher is configured.
type permitStoreHMACEnvelope struct {
	Schema       string `json:"schema"`
	Sequence     uint64 `json:"sequence"`
	Payload      string `json:"payload"`
	MAC          string `json:"mac"`
	MACVersion   int    `json:"mac_version,omitempty"`
	MACAlgorithm string `json:"mac_algorithm,omitempty"`
}

const (
	// permitStoreHMACMACVersionV2 is the V2 MAC version marker.
	permitStoreHMACMACVersionV2 = 2
	// permitStoreHMACMACAlgorithmV2 is the V2 MAC wire token.
	permitStoreHMACMACAlgorithmV2 = "hmac-sha-512"
)

var (
	permitStoreHMACDomain = []byte("VGT-GEDEFENSE-PERMIT-STORE-HMAC-V1\x00")
	// permitStoreHMACDomainV2 is the versioned V2 MAC domain.
	permitStoreHMACDomainV2 = []byte("VGT-GEDEFENSE-PERMIT-STORE-HMAC-V2\x00")
)

// checkPrivateStoreFile enforces the regular/non-symlink/private/owned profile
// of an existing store document before it is read.
func checkPrivateStoreFile(path string, max int64) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("permit store must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return errors.New("permit store must be mode 0600")
	}
	if info.Size() < 0 || info.Size() > max {
		return errors.New("permit store exceeds its size bound")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("permit store ownership is unavailable")
	}
	if stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
		return errors.New("permit store is owned by an unrelated account")
	}
	return nil
}

// loadOrCreatePrivateKey loads a fixed-length local key with strict ownership
// and mode checks, creating it with crypto/rand on first use.
func loadOrCreatePrivateKey(path string, length int) ([]byte, error) {
	if length <= 0 || length > 64 {
		return nil, errors.New("permit store key length is invalid")
	}
	if err := ensurePrivateStoreDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		key := make([]byte, length)
		if _, err := rand.Read(key); err != nil {
			return nil, errors.New("permit store key random source unavailable")
		}
		if err := writePrivateFileAtomic(path, key); err != nil {
			return nil, err
		}
		return key, nil
	} else if err != nil {
		return nil, fmt.Errorf("permit store key: %w", err)
	}
	if err := checkPrivateStoreFile(path, int64(length+16)); err != nil {
		return nil, fmt.Errorf("permit store key: %w", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("permit store key: %w", err)
	}
	if len(raw) != length {
		return nil, errors.New("permit store key has an unexpected length")
	}
	return append([]byte(nil), raw...), nil
}

// permitStoreSealHMAC authenticates the payload and its sequence number.
func permitStoreSealHMAC(key []byte, sequence uint64, payload []byte) ([]byte, error) {
	if len(key) != permitStoreKeyBytes {
		return nil, errors.New("permit store HMAC key is invalid")
	}
	// New stores are always written with the V2 HMAC (HMAC-SHA-512). The legacy
	// HMAC-SHA-256 verifier exists only for read-only V1 envelopes.
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(permitStoreHMACDomainV2)
	_, _ = mac.Write(sequenceBytes(sequence))
	_, _ = mac.Write(payload)
	envelope := permitStoreHMACEnvelope{
		Schema:       permitStoreHMACSchema,
		Sequence:     sequence,
		Payload:      base64.RawURLEncoding.EncodeToString(payload),
		MAC:          hex.EncodeToString(mac.Sum(nil)),
		MACVersion:   permitStoreHMACMACVersionV2,
		MACAlgorithm: permitStoreHMACMACAlgorithmV2,
	}
	return json.Marshal(envelope)
}

// permitStoreOpenHMAC authenticates and decodes the fallback envelope.
func permitStoreOpenHMAC(key []byte, data []byte) (permitStoreTransport, error) {
	var envelope permitStoreHMACEnvelope
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&envelope); err != nil {
		return permitStoreTransport{}, errors.New("permit store envelope is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return permitStoreTransport{}, errors.New("permit store envelope contains trailing data")
	}
	payload, err := base64.RawURLEncoding.DecodeString(envelope.Payload)
	if err != nil {
		return permitStoreTransport{}, errors.New("permit store payload encoding is invalid")
	}
	if len(key) != permitStoreKeyBytes {
		return permitStoreTransport{}, errors.New("permit store HMAC key is invalid")
	}
	supplied, err := hex.DecodeString(envelope.MAC)
	if err != nil {
		return permitStoreTransport{}, errors.New("permit store MAC is malformed")
	}
	switch envelope.Schema {
	case permitStoreHMACSchema:
		if envelope.MACVersion != permitStoreHMACMACVersionV2 || envelope.MACAlgorithm != permitStoreHMACMACAlgorithmV2 {
			return permitStoreTransport{}, errors.New("permit store MAC version binding mismatch")
		}
		if len(supplied) != sha512.Size {
			return permitStoreTransport{}, errors.New("permit store MAC is malformed")
		}
		mac := hmac.New(sha512.New, key)
		_, _ = mac.Write(permitStoreHMACDomainV2)
		_, _ = mac.Write(sequenceBytes(envelope.Sequence))
		_, _ = mac.Write(payload)
		if !hmac.Equal(supplied, mac.Sum(nil)) {
			return permitStoreTransport{}, errors.New("permit store authentication failed")
		}
	case permitStoreHMACSchemaV1:
		// Read-only legacy window: refuse V1 once it is closed.
		if !secguard.MACLegacyVerifyEnabled() {
			return permitStoreTransport{}, secguard.ErrMACLegacyVerifyDisabled
		}
		if envelope.MACVersion != 0 || envelope.MACAlgorithm != "" || len(supplied) != sha256.Size {
			return permitStoreTransport{}, errors.New("permit store MAC version binding mismatch")
		}
		mac := hmac.New(sha256.New, key)
		_, _ = mac.Write(permitStoreHMACDomain)
		_, _ = mac.Write(sequenceBytes(envelope.Sequence))
		_, _ = mac.Write(payload)
		if !hmac.Equal(supplied, mac.Sum(nil)) {
			return permitStoreTransport{}, errors.New("permit store authentication failed")
		}
	default:
		return permitStoreTransport{}, errors.New("permit store envelope schema is invalid")
	}
	var transport permitStoreTransport
	strict := json.NewDecoder(bytes.NewReader(payload))
	strict.DisallowUnknownFields()
	if err := strict.Decode(&transport); err != nil {
		return permitStoreTransport{}, errors.New("permit store document is malformed")
	}
	var trailingDocument any
	if err := strict.Decode(&trailingDocument); !errors.Is(err, io.EOF) {
		return permitStoreTransport{}, errors.New("permit store document contains trailing data")
	}
	return transport, nil
}

func sequenceBytes(sequence uint64) []byte {
	out := make([]byte, 8)
	for index := 0; index < 8; index++ {
		out[index] = byte(sequence >> (56 - 8*index))
	}
	return out
}

// decodePermitStoreTransport strictly decodes the encrypted/HMAC inner payload.
func decodePermitStoreTransport(payload []byte) (permitStoreTransport, error) {
	var transport permitStoreTransport
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&transport); err != nil {
		return permitStoreTransport{}, errors.New("permit store document is malformed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return permitStoreTransport{}, errors.New("permit store document contains trailing data")
	}
	if transport.Schema != permitStoreSchema {
		return permitStoreTransport{}, errors.New("permit store document schema is invalid")
	}
	if len(transport.Permits) > permitMaxStorePermits {
		return permitStoreTransport{}, errors.New("permit store document exceeds its entry bound")
	}
	return transport, nil
}

// ensurePrivateStoreDir validates (and, for a first run, creates) the state
// directory that holds the broker stores.
func ensurePrivateStoreDir(dir string) error {
	if dir == "" || !filepath.IsAbs(dir) {
		return errors.New("permit store directory is invalid")
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("permit store directory: %w", err)
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return fmt.Errorf("permit store directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("permit store directory must be a non-symlink directory")
	}
	if info.Mode().Perm()&0o002 != 0 {
		return errors.New("permit store directory must not be world-writable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("permit store directory ownership is unavailable")
	}
	if stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) {
		return errors.New("permit store directory is owned by an unrelated account")
	}
	return nil
}

// writePrivateFileAtomic writes data to path with mode 0600, fsyncing the file
// and the containing directory. The previous file is replaced only by the
// final rename, so a crash can never expose a half-written store.
func writePrivateFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := ensurePrivateStoreDir(dir); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return fmt.Errorf("permit store temporary file: %w", err)
	}
	temporaryName := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(temporaryName)
	}
	if err := temporary.Chmod(0o600); err != nil {
		cleanup()
		return fmt.Errorf("permit store mode: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("permit store write: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("permit store fsync: %w", err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("permit store close: %w", err)
	}
	if err := os.Rename(temporaryName, path); err != nil {
		_ = os.Remove(temporaryName)
		return fmt.Errorf("permit store replace: %w", err)
	}
	directory, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("permit store directory fsync: %w", err)
	}
	defer directory.Close()
	if err := directory.Sync(); err != nil {
		return fmt.Errorf("permit store directory fsync: %w", err)
	}
	return nil
}

// ---- exported bridge surface for the package-main compatibility facade ------

const PermitStoreKeyBytes = permitStoreKeyBytes

type (
	PermitStoreTransport    = permitStoreTransport
	PermitStoreHMACEnvelope = permitStoreHMACEnvelope
)

func CheckPrivateStoreFile(path string, max int64) error { return checkPrivateStoreFile(path, max) }
func LoadOrCreatePrivateKey(path string, length int) ([]byte, error) {
	return loadOrCreatePrivateKey(path, length)
}
func PermitStoreSealHMAC(key []byte, sequence uint64, payload []byte) ([]byte, error) {
	return permitStoreSealHMAC(key, sequence, payload)
}
func PermitStoreOpenHMAC(key []byte, data []byte) (PermitStoreTransport, error) {
	return permitStoreOpenHMAC(key, data)
}
func SequenceBytes(sequence uint64) []byte { return sequenceBytes(sequence) }
func DecodePermitStoreTransport(payload []byte) (PermitStoreTransport, error) {
	return decodePermitStoreTransport(payload)
}
func EnsurePrivateStoreDir(dir string) error { return ensurePrivateStoreDir(dir) }
func WritePrivateFileAtomic(path string, data []byte) error {
	return writePrivateFileAtomic(path, data)
}
