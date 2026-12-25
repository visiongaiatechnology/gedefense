// STATUS: DIAMANT VGT SUPREME
package main

// Wave 2B: the permit store crypto primitives (private-file profile, HMAC
// envelope V2 / read-only V1, transport decoding, private key handling and the
// atomic 0600 writer) moved to Layer-2b control/internal/policy
// (permit_store_crypto.go). This facade keeps the historical package-main names
// so the broker, the review-queue store and the HMAC tests stay unchanged.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/policy"
)

const (
	permitStoreKeyBytes           = policy.PermitStoreKeyBytes
	permitStoreHMACMACVersionV2   = 2
	permitStoreHMACMACAlgorithmV2 = "hmac-sha-512"
)

// permitStoreTransport is the authenticated store payload. Each permit is kept
// as a raw JSON object so one invalid object is dropped with a counted reason
// instead of invalidating the whole store.
type permitStoreTransport = policy.PermitStoreTransport

// permitStoreHMACEnvelope is the integrity-only fallback envelope used when no
// storage cipher is configured.
type permitStoreHMACEnvelope = policy.PermitStoreHMACEnvelope

// Historical MAC domain byte strings (used to build sealed fixtures/tests).
var (
	permitStoreHMACDomain   = []byte("VGT-GEDEFENSE-PERMIT-STORE-HMAC-V1\x00")
	permitStoreHMACDomainV2 = []byte("VGT-GEDEFENSE-PERMIT-STORE-HMAC-V2\x00")
)

func checkPrivateStoreFile(path string, max int64) error {
	return policy.CheckPrivateStoreFile(path, max)
}

func loadOrCreatePrivateKey(path string, length int) ([]byte, error) {
	return policy.LoadOrCreatePrivateKey(path, length)
}

func permitStoreSealHMAC(key []byte, sequence uint64, payload []byte) ([]byte, error) {
	return policy.PermitStoreSealHMAC(key, sequence, payload)
}

func permitStoreOpenHMAC(key []byte, data []byte) (permitStoreTransport, error) {
	return policy.PermitStoreOpenHMAC(key, data)
}

func sequenceBytes(sequence uint64) []byte { return policy.SequenceBytes(sequence) }

func decodePermitStoreTransport(payload []byte) (permitStoreTransport, error) {
	return policy.DecodePermitStoreTransport(payload)
}

func ensurePrivateStoreDir(dir string) error { return policy.EnsurePrivateStoreDir(dir) }

func writePrivateFileAtomic(path string, data []byte) error {
	return policy.WritePrivateFileAtomic(path, data)
}
