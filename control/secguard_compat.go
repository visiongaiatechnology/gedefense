// Package-main compatibility facade for control/internal/secguard (Welle 1).
//
// The security foundation (dashboard/binary tokens, path jail, protection-root
// preset, AES-256-GCM storage envelope + KMAC256/HMAC KDF, behavior-profile MAC
// and incident-record MAC primitives) lives in the Layer-1 package
// control/internal/secguard. This file keeps every historical package-main name
// and signature available as a type alias, constant alias, error-identity alias
// or thin wrapper, so existing callers and tests stay unchanged and
// behavior-identical. New code should import internal/secguard directly; the
// facade is transitional until the composition root is thinned out in Welle 5.
package main

import (
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// ---- types ----------------------------------------------------------------

// StorageCipher remains the package-main name for the authenticated storage
// cipher (AES-256-GCM envelope, KMAC256 v2 / legacy HMAC-SHA-256 v1 KDF).
type StorageCipher = secguard.StorageCipher

// encryptedStorageEnvelope remains the package-main name for the strict JSON
// envelope struct decoded by DecodeEncryptedStorageEnvelope.
type encryptedStorageEnvelope = secguard.EncryptedStorageEnvelope

// ---- constants ------------------------------------------------------------

const (
	// Storage envelope schema and KDF tokens (see kdf_storage.go).
	encryptedStorageSchema   = secguard.EncryptedStorageSchema
	encryptedStorageSchemaV1 = secguard.EncryptedStorageSchemaV1
	encryptedStorageSchemaV2 = secguard.EncryptedStorageSchemaV2
	storageKDFTokenV2        = secguard.StorageKDFTokenV2

	// Legacy-HMAC verification window switch.
	macLegacyVerifyEnv = secguard.MACLegacyVerifyEnv

	// Behavior-profile MAC versions and wire token.
	behaviorMACVersionV1   = secguard.BehaviorMACVersionV1
	behaviorMACVersionV2   = secguard.BehaviorMACVersionV2
	behaviorMACAlgorithmV2 = secguard.BehaviorMACAlgorithmV2

	// Incident-record MAC versions.
	incidentMACVersionLegacy = secguard.IncidentMACVersionLegacy
	incidentMACVersionV2     = secguard.IncidentMACVersionV2

	// Path-jail / security-root constants (build-tag selected inside secguard).
	noFollowFlag                = secguard.NoFollowFlag
	securityProtectionRootLimit = secguard.SecurityProtectionRootLimit
)

// ---- error identities / mutable state -------------------------------------

var (
	// ErrMACLegacyVerifyDisabled is the same sentinel value as in secguard, so
	// errors.Is keeps classifying wrapped legacy-HMAC refusals.
	ErrMACLegacyVerifyDisabled = secguard.ErrMACLegacyVerifyDisabled

	// errStoragePlaintext is the same sentinel value as secguard.ErrStoragePlaintext.
	errStoragePlaintext = secguard.ErrStoragePlaintext
)

// securityProtectionRootCandidates stays mutable for the historical tests that
// swap the preset; every call to securityProtectionRoots passes the current
// slice to secguard.SecurityProtectionRoots.
var securityProtectionRootCandidates = append([]string(nil), secguard.SecurityProtectionRootCandidates...)

// ---- token / key helpers (security.go) ------------------------------------

func readDashboardToken(path string) (string, error) {
	return secguard.ReadDashboardToken(path)
}

func RotateDashboardToken(path string) (string, error) {
	return secguard.RotateDashboardToken(path)
}

func adoptDashboardToken(path, owner string) error {
	return secguard.AdoptDashboardToken(path, owner)
}

func loadOrCreateToken(path string) (string, error) {
	return secguard.LoadOrCreateToken(path)
}

func loadOrCreateBinaryKey(path string) ([]byte, error) {
	return secguard.LoadOrCreateBinaryKey(path)
}

func randomBytesHex(n int) (string, error) {
	return secguard.RandomBytesHex(n)
}

func tokenEqual(got, want string) bool {
	return secguard.TokenEqual(got, want)
}

// ---- filesystem helpers (moved with security.go from xdr_log.go/policy.go) -

func rejectSymlink(path string) error {
	return secguard.RejectSymlink(path)
}

// atomicWriteFile lives next to its documented scope guarantee in policy.go; it
// forwards to secguard.AtomicWriteFile.

// ---- protection roots (security_roots.go) ---------------------------------

func securityProtectionRoots(configured []string, includeSecurityRoots bool, limit int) ([]string, []string) {
	return secguard.SecurityProtectionRoots(configured, includeSecurityRoots, limit, securityProtectionRootCandidates)
}

// ---- path jail (path_jail_linux.go / path_jail_other.go) ------------------

func ensureCanaryDirectory(root string) error {
	return secguard.EnsureCanaryDirectory(root)
}

func openBeneath(root, name string, flags int, perm uint32) (*os.File, error) {
	return secguard.OpenBeneath(root, name, flags, perm)
}

func removeBeneath(root, name string) error {
	return secguard.RemoveBeneath(root, name)
}

func renameBeneath(root, oldName, newName string) error {
	return secguard.RenameBeneath(root, oldName, newName)
}

func jailPathIsSymlinked(root, name string) bool {
	return secguard.JailPathIsSymlinked(root, name)
}

// ---- storage KDF / envelope (kdf_storage.go, storage_crypto.go) -----------

func macLegacyVerifyEnabled() bool {
	return secguard.MACLegacyVerifyEnabled()
}

func NewStorageCipher(keyPath, nodeName string) (*StorageCipher, error) {
	return secguard.NewStorageCipher(keyPath, nodeName)
}

func storageAAD(schema, nodeName, purpose, path string, sequence uint64) []byte {
	return secguard.StorageAAD(schema, nodeName, purpose, path, sequence)
}

func decodeEncryptedStorageEnvelope(data []byte) (encryptedStorageEnvelope, error) {
	return secguard.DecodeEncryptedStorageEnvelope(data)
}

func readBoundedPrivateFile(path string, max int64) ([]byte, error) {
	return secguard.ReadBoundedPrivateFile(path, max)
}

// ---- behavior-profile MAC (mac_behavior.go) -------------------------------

func behaviorMACV1(key, canonical []byte) []byte {
	return secguard.BehaviorMACV1(key, canonical)
}

func behaviorMACV2(key, canonical []byte) []byte {
	return secguard.BehaviorMACV2(key, canonical)
}

func verifyBehaviorMAC(doc behaviorDocument, canonical, key []byte) error {
	return secguard.VerifyBehaviorMAC(secguard.BehaviorMACDocument{
		MAC:          doc.MAC,
		MACVersion:   doc.MACVersion,
		MACAlgorithm: doc.MACAlgorithm,
	}, canonical, key)
}

// ---- incident-record MAC primitives (mac_incident.go) ---------------------

func deriveHMACSubkey(master []byte, domain string) []byte {
	return secguard.DeriveHMACSubkey(master, domain)
}

func incidentRecordMAC(key []byte, previous string, payload []byte) []byte {
	return secguard.IncidentRecordMAC(key, previous, payload)
}

func deriveIncidentSubkeyV2(masterKey []byte) ([]byte, error) {
	return secguard.DeriveIncidentSubkeyV2(masterKey)
}

func incidentRecordMACV2(subkey []byte, previous string, recordVersion, macVersion int, payload []byte) []byte {
	return secguard.IncidentRecordMACV2(subkey, previous, recordVersion, macVersion, payload)
}

// verifyIncidentRecordMAC moved with IncidentLogger into internal/xdr/core.
