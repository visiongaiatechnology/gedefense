// STATUS: V6.4.0 AP-5
package secguard

// V6.4.0 AP 5 (B2c): KMAC256 storage KDF, v2 envelope schema and the MAC
// legacy-verification window switch.
//
// StorageCipher v1 derived the per-purpose AES-256-GCM key with HMAC-SHA-256:
//
//	key_v1 = HMAC-SHA-256(rootKey, "VGT-GEDEFENSE-AES256GCM-KEY-V1\0" || node || 0 || purpose)
//
// v2 replaces that KDF with KMAC256 (NIST SP 800-185):
//
//	key_v2 = KMAC256(rootKey, custom = "VGT-GEDEFENSE-KDF-V2\n",
//	                 data = node || 0 || purpose, L = 32)
//
// The envelope schema selects the derivation on read; new documents are written
// with v2 only. v1 envelopes stay readable while the legacy window is open
// (GEDEFENSE_MAC_LEGACY_VERIFY, default on) and are refused fail-closed once it
// is closed. The AEAD purpose key is independent of the AAD: AAD stays bound to
// schema/node/purpose/path/sequence exactly as before, only the schema token in
// the AAD is the one the document was written with.

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// EncryptedStorageSchemaV1 is the legacy HMAC-SHA-256 KDF envelope schema.
	EncryptedStorageSchemaV1 = "vgt-gedefense-aes256gcm-v1"
	// EncryptedStorageSchemaV2 is the KMAC256 KDF envelope schema written by this build.
	EncryptedStorageSchemaV2 = "vgt-gedefense-aes256gcm-v2"
	// StorageKDFTokenV2 is the KDF binding token carried in v2 envelopes.
	StorageKDFTokenV2 = "kmac256"
	// legacyStorageKDFDomain is the v1 HMAC domain separator. It must stay
	// byte-identical: it is the only way to decrypt existing v1 documents.
	legacyStorageKDFDomain = "VGT-GEDEFENSE-AES256GCM-KEY-V1\x00"
	// storageKDFOutputBytes is the AES-256 key length of every purpose key.
	storageKDFOutputBytes = 32
	// MACLegacyVerifyEnv closes the legacy HMAC-SHA-256 verification window.
	MACLegacyVerifyEnv = "GEDEFENSE_MAC_LEGACY_VERIFY"
)

// ErrMACLegacyVerifyDisabled reports a legacy-HMAC artifact refused because the
// migration window has been closed by configuration.
var ErrMACLegacyVerifyDisabled = errors.New("legacy HMAC-SHA-256 verification disabled by " + MACLegacyVerifyEnv)

// MACLegacyVerifyEnabled reports whether legacy HMAC-SHA-256 artifacts are still
// accepted. Default: enabled, so an upgrade can still read every existing store;
// "0"/"false"/"off"/"no"/"disabled" closes the window fail-closed.
func MACLegacyVerifyEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(MACLegacyVerifyEnv))) {
	case "0", "false", "off", "no", "disabled":
		return false
	default:
		return true
	}
}

// DeriveKeyV2 derives one AES-256 purpose key with KMAC256 (v2 KDF). The label keeps the
// v1 shape (node || 0x00 || purpose) so a purpose is unique per node and purpose.
func (c *StorageCipher) DeriveKeyV2(purpose string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("storage cipher unavailable")
	}
	if purpose == "" || len(purpose) > 96 {
		return nil, errors.New("invalid encryption purpose")
	}
	label := make([]byte, 0, len(c.nodeName)+1+len(purpose))
	label = append(label, c.nodeName...)
	label = append(label, 0)
	label = append(label, purpose...)
	key, err := pqc.KMAC256(c.rootKey, []byte(pqc.DomainKDF), label, storageKDFOutputBytes)
	clear(label)
	if err != nil {
		return nil, fmt.Errorf("storage KDF v2: %w", err)
	}
	return key, nil
}

// LegacyPurposeKey derives one AES-256 purpose key with the legacy HMAC-SHA-256
// KDF. It exists only for read-only decryption inside the migration window and
// for the unchanged deception master-key derivation in control/xdr.go.
func (c *StorageCipher) LegacyPurposeKey(purpose string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("storage cipher unavailable")
	}
	if purpose == "" || len(purpose) > 96 {
		return nil, errors.New("invalid encryption purpose")
	}
	mac := hmac.New(sha256.New, c.rootKey)
	_, _ = mac.Write([]byte(legacyStorageKDFDomain))
	_, _ = mac.Write([]byte(c.nodeName))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(purpose))
	return mac.Sum(nil), nil
}
