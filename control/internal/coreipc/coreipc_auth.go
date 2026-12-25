// STATUS: DIAMANT VGT SUPREME
package coreipc

// AP 5 / B1c: the authenticated Core-IPC wire format (VGT4).
//
// VGT3 authenticated request and response lines with HMAC-SHA-256 over the
// 0x1f-joined fields. VGT4 raises the channel to HMAC-SHA-512 (full 64-byte tag,
// 128 lowercase hex characters on the wire) and separates the MAC key usage with
// the dedicated domain prefix below, so a VGT3 MAC - even one computed with the
// same key - can never authenticate a VGT4 exchange. There is deliberately no
// SHA-256 fallback: a legacy tag or an old 32-byte MAC is rejected.
//
// Canonical MAC construction (identical in Go and Rust; the cross-language test
// vector lives in control/coreipc_auth_test.go and
// rust/gedefense-core/src/main_tests/ipc_tests.rs):
//
//	MAC_input = "VGT-GEDEFENSE-IPC-V2\n" ||
//	            field[0] || 0x1f || field[1] || 0x1f || ... || field[n-1]
//	MAC       = HMAC-SHA-512(key, MAC_input)        (64 bytes, lowercase hex)
//
//	request  fields: "VGT4", unix timestamp (decimal), 128-bit nonce
//	                 (32 hex characters), command, command arguments...
//	response fields: "VGT4R", nonce, status ("OK"|"ERR"), base64url(payload)
//
// The domain prefix ends with a newline and every field is guaranteed free of
// whitespace, NUL and 0x1f by protocolFieldValid/pack_mac_fields, so the MAC
// input is unambiguous. Nonce, timestamp window, replay cache and SO_PEERCRED
// peer verification are unchanged from VGT3.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
)

const (
	// coreProtocol is the VGT4 request tag; the response tag is coreProtocol+"R".
	coreProtocol = "VGT4"
	// coreProtocolLegacy is the retired VGT3 tag. It is recognized only so a
	// version mismatch can be named precisely; it never selects a legacy verifier.
	coreProtocolLegacy = "VGT3"
	// coreIPCMACDomain is the B1c key-domain separator of the core IPC MAC.
	coreIPCMACDomain = "VGT-GEDEFENSE-IPC-V2\n"
	// coreIPCMACBytes and coreIPCMACHexLen are the full HMAC-SHA-512 tag width.
	coreIPCMACBytes  = 64
	coreIPCMACHexLen = coreIPCMACBytes * 2
)

// coreIPCProtocolMismatchText is the operator-facing version mismatch message.
const coreIPCProtocolMismatchText = "core IPC protocol mismatch: core speaks VGT3, control requires VGT4; upgrade core+control together"

// errCoreIPCProtocolMismatch is returned when the peer speaks the retired VGT3
// protocol or closes the connection without a VGT4 answer. The control plane
// never retries with a legacy verifier: the only recovery is upgrading and
// restarting core and control together.
var errCoreIPCProtocolMismatch = errors.New(coreIPCProtocolMismatchText)

// errCoreIPCMACLength marks a correctly framed response whose tag has the wrong
// width (for example the 32-byte VGT3 tag or a truncated value).
var errCoreIPCMACLength = errors.New("core response authentication failed: MAC length is not VGT4")

// coreIPCUnansweredError classifies the observable signature of a VGT3 core: it
// rejects the VGT4 tag and closes the connection without a response. It also
// covers a core that terminated between request and answer; the operator message
// names the version mismatch because that is the actionable cause.
type coreIPCUnansweredError struct {
	detail string
}

func (e *coreIPCUnansweredError) Error() string {
	return coreIPCProtocolMismatchText + " (" + e.detail + ")"
}

func (e *coreIPCUnansweredError) Unwrap() error { return errCoreIPCProtocolMismatch }

// coreIPCMAC returns the VGT4 tag: HMAC-SHA-512 over the domain prefix and the
// canonical 0x1f-joined fields, encoded as lowercase hex. A nil or empty key is
// rejected by HMAC itself (the VGT4 channel requires the 32-byte IPC key).
func coreIPCMAC(key []byte, fields ...string) string {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write([]byte(coreIPCMACDomain))
	for index, field := range fields {
		if index > 0 {
			_, _ = mac.Write([]byte{0x1f})
		}
		_, _ = mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// coreMAC is the generic SHA-256 field-MAC helper. It is the wire MAC of the
// Gaia Cells JSON protocol (cells.go), whose format is unchanged by the VGT4
// migration. It is deliberately NOT used for the core IPC channel: that channel
// authenticates with coreIPCMAC above (HMAC-SHA-512, IPC-V2 domain). Do not
// reuse this helper for new protocols.
func coreMAC(key []byte, fields ...string) string {
	mac := hmac.New(sha256.New, key)
	for index, field := range fields {
		if index > 0 {
			_, _ = mac.Write([]byte{0x1f})
		}
		_, _ = mac.Write([]byte(field))
	}
	return hex.EncodeToString(mac.Sum(nil))
}
