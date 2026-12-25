// STATUS: DIAMANT VGT SUPREME
package parsercells

// VGT5 frame authentication and closed error decoding: the HMAC-SHA-512
// response verifier, the closed helper error set and the protocol-error
// constructor. Transport and request construction live in client_transport.go
// and client.go.

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

// ParseResponse authenticates one answer and enforces the replay contract: the
// id must be the one just sent, the tag must verify, the payload must be
// canonical base64url and no trailing frame may follow.
func ParseResponse(line, id string, key []byte) ([]byte, error) {
	fields := strings.Split(line, FieldSep)
	if len(fields) != 5 || fields[0] != ResponseTag {
		return nil, ProtocolError("malformed response frame")
	}
	if fields[1] != id {
		return nil, ProtocolError("response id does not match the request")
	}
	if fields[2] != "OK" && fields[2] != "ERR" {
		return nil, ProtocolError("invalid response status")
	}
	if len(fields[4]) != sha512.Size*2 {
		return nil, ProtocolError("invalid response authentication tag")
	}
	provided, err := hex.DecodeString(fields[4])
	if err != nil {
		return nil, ProtocolError("invalid response authentication tag")
	}
	if !hmac.Equal(provided, MAC(key, strings.Join(fields[:4], FieldSep))) {
		return nil, ProtocolError("response authentication failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(fields[3])
	if err != nil || base64.RawURLEncoding.EncodeToString(payload) != fields[3] {
		return nil, ProtocolError("non-canonical base64url payload")
	}
	if len(payload) > ResponseMaxBytes {
		return nil, ProtocolError("response payload exceeds the 64 KiB bound")
	}
	if fields[2] == "ERR" {
		return nil, ParseError(payload)
	}
	return payload, nil
}

// ParseError decodes one authenticated ERR payload into the closed helper error
// set. An unknown code is a protocol violation, never passed through.
func ParseError(payload []byte) error {
	parts := strings.Split(string(payload), FieldSep)
	if len(parts) > 2 {
		return ProtocolError("malformed error payload")
	}
	key, value, ok := strings.Cut(parts[0], "=")
	if !ok || key != "code" {
		return ProtocolError("error payload must carry a code")
	}
	if _, known := errorCodes[value]; !known {
		return ProtocolError("unknown helper error code")
	}
	return &Error{Code: value}
}

// MAC computes the VGT5 HMAC-SHA-512 over the versioned MAC domain and the
// exact frame bytes.
func MAC(key []byte, input string) []byte {
	mack := hmac.New(sha512.New, key)
	mack.Write([]byte(MACDomainV2))
	mack.Write([]byte(input))
	return mack.Sum(nil)
}

// ProtocolError wraps ErrProtocol with a fixed, bounded detail string.
func ProtocolError(detail string) error {
	return fmt.Errorf("%w: %s", ErrProtocol, detail)
}
