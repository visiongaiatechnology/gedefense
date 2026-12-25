// STATUS: DIAMANT VGT SUPREME
package secguard

// AP 5 (B2c) / AP5f3: incident-log MAC V2 and the legacy read path.
//
// The incident log is a hash chain: every record carries the previous record
// hash and an HMAC over the canonical incident payload. V1 keyed that chain with
// HMAC-SHA-256 over a subkey derived with the legacy HMAC-SHA-256 KDF. V2 keeps
// the chain layout (previous hash, head checkpoint, strict JSON, encryption and
// permissions) byte-identical but replaces the record MAC:
//
//	subkey_v2 = KMAC256(masterKey, custom="VGT-GEDEFENSE-KDF-V2\n",
//	                    data="incident-v2", L=64)
//	tag_v2    = HMAC-SHA-512(subkey_v2,
//	             "VGT-GEDEFENSE-INCIDENT-V2\0" || previous || 0x00 ||
//	             u32be(record_version) || u32be(mac_version) || payload)
//
// The record envelope carries the additive `mac_version` field (2 for new
// records). It is part of the signed input, so a version relabel cannot
// authenticate. V1 records (field absent/0/1) stay readable only while the
// GEDEFENSE_MAC_LEGACY_VERIFY window is open; new records are always V2. There
// is no rewrite of old lines: the migration happens by appending V2 records, and
// a mixed chain V1->V2 verifies because the dispatch is per record.
//
// This package owns the MAC primitives and the version dispatch. The incident
// logger itself (the hash chain, head checkpoint, append/verify and the
// recent-incident reader) stays with the XDR engine in package main, because it
// is bound to the XDRIncident domain type; package main passes the record's
// MAC-bearing fields through IncidentMACBinding.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

const (
	// IncidentMACVersionLegacy is the legacy HMAC-SHA-256 record version. It is
	// also the value of records written before the mac_version field existed.
	IncidentMACVersionLegacy = 1
	// IncidentMACVersionV2 is the HMAC-SHA-512 record version written by this build.
	IncidentMACVersionV2 = 2
	// incidentDomainLegacy is the immutable V1 MAC domain.
	incidentDomainLegacy = "VGT-GEDEFENSE-INCIDENT-V2\x00"
	// incidentMACDomainV2 is the versioned V2 MAC domain.
	incidentMACDomainV2 = "VGT-GEDEFENSE-INCIDENT-V2\x00"
	// incidentKDFDomainLegacy is the V1 HMAC-SHA-256 subkey derivation domain.
	incidentKDFDomainLegacy = "VGT-GEDEFENSE-KDF-V1\x00"
	// incidentKDFLabelV2 is the V2 KMAC256 derivation label.
	incidentKDFLabelV2 = "incident-v2"
	// incidentSubkeyV2Bytes is the HMAC-SHA-512 key width of the V2 subkey.
	incidentSubkeyV2Bytes = 64
)

// DeriveHMACSubkey derives one V1 HMAC-SHA-256 subkey. It is retained because
// the behavior-profile MAC still derives its key through this immutable path.
func DeriveHMACSubkey(master []byte, domain string) []byte {
	mac := hmac.New(sha256.New, master)
	_, _ = mac.Write([]byte(incidentKDFDomainLegacy))
	_, _ = mac.Write([]byte(domain))
	return mac.Sum(nil)
}

// IncidentRecordMAC computes the V1 HMAC-SHA-256 record tag.
func IncidentRecordMAC(key []byte, previous string, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(incidentDomainLegacy))
	_, _ = mac.Write([]byte(previous))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// DeriveIncidentSubkeyV2 derives the 64-byte V2 HMAC key with KMAC256.
func DeriveIncidentSubkeyV2(masterKey []byte) ([]byte, error) {
	if len(masterKey) != 32 {
		return nil, errors.New("incident MAC master key must be 32 bytes")
	}
	return pqc.KMAC256(masterKey, []byte(pqc.DomainKDF), []byte(incidentKDFLabelV2), incidentSubkeyV2Bytes)
}

// IncidentRecordMACV2 computes the V2 HMAC-SHA-512 record tag over the exact
// canonical envelope version and payload.
func IncidentRecordMACV2(subkey []byte, previous string, recordVersion, macVersion int, payload []byte) []byte {
	mac := hmac.New(sha512.New, subkey)
	_, _ = mac.Write([]byte(incidentMACDomainV2))
	_, _ = mac.Write([]byte(previous))
	_, _ = mac.Write([]byte{0})
	var versionBytes [8]byte
	binary.BigEndian.PutUint32(versionBytes[0:4], uint32(recordVersion))
	binary.BigEndian.PutUint32(versionBytes[4:8], uint32(macVersion))
	_, _ = mac.Write(versionBytes[:])
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

// IncidentMACBinding carries the MAC-bearing fields of one incident record: the
// additive mac_version, the stored hash and the record envelope version. The
// caller owns the record type (XDRIncident stays in package main); this
// projection keeps the MAC verification generic without importing it.
type IncidentMACBinding struct {
	MACVersion int
	Hash       string
	Version    int
}

// VerifyIncidentRecordMAC dispatches on the record's additive mac_version. A
// missing/0/1 version means the legacy V1 MAC (only inside the dual-verify
// window); unknown versions and wrong tag widths are refused fail-closed.
func VerifyIncidentRecordMAC(binding IncidentMACBinding, masterKey []byte, previous string, payload []byte) error {
	version := binding.MACVersion
	if version == 0 {
		version = IncidentMACVersionLegacy
	}
	switch version {
	case IncidentMACVersionLegacy:
		if !MACLegacyVerifyEnabled() {
			return ErrMACLegacyVerifyDisabled
		}
		if len(binding.Hash) != sha256.Size*2 {
			return errors.New("incident record V1 hash length is invalid")
		}
		stored, err := hex.DecodeString(binding.Hash)
		if err != nil {
			return errors.New("incident record V1 hash is malformed")
		}
		expected := IncidentRecordMAC(masterKey, previous, payload)
		if !hmac.Equal(stored, expected) {
			return errors.New("incident record V1 authentication failed")
		}
		return nil
	case IncidentMACVersionV2:
		if len(binding.Hash) != sha512.Size*2 {
			return errors.New("incident record V2 hash length is invalid")
		}
		stored, err := hex.DecodeString(binding.Hash)
		if err != nil {
			return errors.New("incident record V2 hash is malformed")
		}
		subkey, err := DeriveIncidentSubkeyV2(masterKey)
		if err != nil {
			return err
		}
		defer clear(subkey)
		expected := IncidentRecordMACV2(subkey, previous, binding.Version, version, payload)
		if !hmac.Equal(stored, expected) {
			return errors.New("incident record V2 authentication failed")
		}
		return nil
	default:
		return errors.New("incident record MAC version is not supported")
	}
}
