// STATUS: DIAMANT VGT SUPREME
package main

// AP5f3 cross-language vector: the exact request/response MAC computed by the Go
// control-plane client must byte-identically equal the Rust helper implementation
// (rust/gedefense-cell-helper/src/protocol_tests.rs carries the same constants).
// A drift on either side fails its own suite.

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"
)

const (
	parserCellVectorKey = "0123456789abcdef0123456789abcdef"
	parserCellVectorID  = "00112233445566aa"
	parserCellVectorTS  = "1700000000"
	// parserCellVectorRequestHex is the pinned VGT5 request MAC (HMAC-SHA-512).
	parserCellVectorRequestHex = "e67a25be76dada5822856d9ab24b4a1ff831460df6ab521fc87e4ce084d50f96d38aacbd5d557685c81de9032ad3f3b41f3f8e41f3e802c9ff2fc50922766ef8"
	// parserCellVectorResponseHex is the pinned VGT5R response MAC.
	parserCellVectorResponseHex = "48cc934c54f36f3c2d28fbaa02bd0aafdf20a828f1554ce73922a7471c6bd9b31a59aa218efd1910813cde3b20ca01d9dd205e44cbb694c70a86c3f0831cabc3"
)

// parserCellVectorPayload is the canonical CELL_CREATE payload used by both
// languages (fixed field order, 0x1f separated).
func parserCellVectorPayload() []byte {
	return []byte("profile=pdf-viewer\x1finput_token=" + strings.Repeat("ab", 16) +
		"\x1finput_sha256=" + strings.Repeat("cd", 32) +
		"\x1finput_size=1234\x1fttl_seconds=120\x1fmax_rss_bytes=268435456\x1fmax_pids=32")
}

func parserCellVectorRequestInput() string {
	b64 := base64.RawURLEncoding.EncodeToString(parserCellVectorPayload())
	return strings.Join([]string{parserCellFrameTag, parserCellVectorID, parserCellVectorTS, "CELL_CREATE", b64}, parserCellSep)
}

func parserCellVectorResponseInput() string {
	return strings.Join([]string{parserCellResponseTag, parserCellVectorID, "OK", base64.RawURLEncoding.EncodeToString([]byte("burned=true"))}, parserCellSep)
}

func TestParserCellMACCrossLanguageVector(t *testing.T) {
	t.Parallel()
	key := []byte(parserCellVectorKey)
	requestMAC := hex.EncodeToString(parserCellMAC(key, parserCellVectorRequestInput()))
	if requestMAC != parserCellVectorRequestHex {
		t.Fatalf("request MAC drifted from the cross-language vector: got %s want %s", requestMAC, parserCellVectorRequestHex)
	}
	responseMAC := hex.EncodeToString(parserCellMAC(key, parserCellVectorResponseInput()))
	if responseMAC != parserCellVectorResponseHex {
		t.Fatalf("response MAC drifted from the cross-language vector: got %s want %s", responseMAC, parserCellVectorResponseHex)
	}
	// The response parser accepts exactly that authenticated line and fails
	// closed on the legacy tag or the old SHA-256 tag width.
	validLine := parserCellVectorResponseInput() + parserCellSep + parserCellVectorResponseHex
	payload, err := parseParserCellResponse(validLine, parserCellVectorID, key)
	if err != nil || string(payload) != "burned=true" {
		t.Fatalf("vector response rejected: payload=%q err=%v", payload, err)
	}
	legacyTag := strings.Replace(validLine, parserCellResponseTag, "VGTGC2R", 1)
	if _, err := parseParserCellResponse(legacyTag, parserCellVectorID, key); err == nil {
		t.Fatal("response with the legacy VGTGC2R tag was accepted")
	}
	shortMAC := strings.TrimSuffix(validLine, parserCellVectorResponseHex[64:])
	if _, err := parseParserCellResponse(shortMAC, parserCellVectorID, key); err == nil {
		t.Fatal("response with a 64-hex (SHA-256) tag was accepted")
	}
}
