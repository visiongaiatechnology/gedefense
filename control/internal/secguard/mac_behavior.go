// STATUS: V6.4.0 AP-5
package secguard

// V6.4.0 AP 5 (B2c): behavior-profile MAC migration to HMAC-SHA-512.
//
// The behavior profile is a local, at-rest document whose integrity was MACed
// with HMAC-SHA-256 under "VGT-GEDEFENSE-BEHAVIOR-V1\0". The v2 MAC uses
// HMAC-SHA-512 (64-byte tag, same 32-byte subkey material) with the versioned
// domain "VGT-GEDEFENSE-BEHAVIOR-V2\0" and records the version/algorithm in the
// document (additive, omitempty). HMAC-SHA-512 was chosen over KMAC256 because
// the profile document is a plain local Go-only format whose key material already
// derives from the XDR log key; SHA-512 is available in every potential consumer
// without a SHA3 dependency, matching the plan's cross-language option.
//
// New documents are always V2. V1 documents stay readable while the MAC legacy
// window is open (GEDEFENSE_MAC_LEGACY_VERIFY) and are refused fail-closed once it
// is closed. There is no silent fallback and no in-place re-MAC on read; the next
// legitimate persist rewrites the document as V2.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
)

const (
	// BehaviorMACVersionV1 is the legacy HMAC-SHA-256 document version (absent field).
	BehaviorMACVersionV1 = 1
	// BehaviorMACVersionV2 is the HMAC-SHA-512 document version written by this build.
	BehaviorMACVersionV2 = 2
	// BehaviorMACAlgorithmV2 is the wire token of the V2 MAC.
	BehaviorMACAlgorithmV2 = "hmac-sha-512"
	// behaviorMACDomainV1 is the immutable legacy MAC domain.
	behaviorMACDomainV1 = "VGT-GEDEFENSE-BEHAVIOR-V1\x00"
	// behaviorMACDomainV2 is the versioned V2 MAC domain.
	behaviorMACDomainV2 = "VGT-GEDEFENSE-BEHAVIOR-V2\x00"
)

// BehaviorMACV1 computes the legacy HMAC-SHA-256 over the canonical payload.
func BehaviorMACV1(key, canonical []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(behaviorMACDomainV1))
	_, _ = mac.Write(canonical)
	return mac.Sum(nil)
}

// BehaviorMACV2 computes the HMAC-SHA-512 over the canonical payload.
func BehaviorMACV2(key, canonical []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write([]byte(behaviorMACDomainV2))
	_, _ = mac.Write(canonical)
	return mac.Sum(nil)
}

// BehaviorMACDocument is the MAC-bearing projection of a behavior profile
// document: exactly the fields the verifier reads. The document struct itself
// (payload and model state) stays with the behavior engine in package main, so
// the Layer-1 package never depends on XDR/domain types.
type BehaviorMACDocument struct {
	MAC          string
	MACVersion   int
	MACAlgorithm string
}

// VerifyBehaviorMAC checks the document MAC with the scheme selected by the
// document's mac_version. A missing version means the legacy V1 format.
func VerifyBehaviorMAC(doc BehaviorMACDocument, canonical, key []byte) error {
	switch doc.MACVersion {
	case 0, BehaviorMACVersionV1:
		if !MACLegacyVerifyEnabled() {
			return ErrMACLegacyVerifyDisabled
		}
		got, err := decodeBase64MAC(doc.MAC)
		if err != nil {
			return errors.New("behavior profile MAC is malformed")
		}
		if !hmac.Equal(got, BehaviorMACV1(key, canonical)) {
			return errors.New("behavior profile authentication failed")
		}
		return nil
	case BehaviorMACVersionV2:
		if doc.MACAlgorithm != "" && doc.MACAlgorithm != BehaviorMACAlgorithmV2 {
			return errors.New("behavior profile MAC algorithm is not supported")
		}
		got, err := decodeBase64MAC(doc.MAC)
		if err != nil {
			return errors.New("behavior profile MAC is malformed")
		}
		if !hmac.Equal(got, BehaviorMACV2(key, canonical)) {
			return errors.New("behavior profile authentication failed")
		}
		return nil
	default:
		return errors.New("behavior profile MAC version is not supported")
	}
}

// decodeBase64MAC decodes one canonical base64url MAC value.
func decodeBase64MAC(encoded string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(encoded)
}
