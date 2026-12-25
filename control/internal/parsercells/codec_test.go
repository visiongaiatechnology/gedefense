// STATUS: DIAMANT VGT SUPREME
package parsercells

// Independent Welle-3A tests for the VGT5 response codec, MAC vector and
// capability/list decoding. The pinned hex values are the cross-language vector
// shared with rust/gedefense-cell-helper/src/protocol_tests.rs.

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

const (
	vectorKey          = "0123456789abcdef0123456789abcdef"
	vectorID           = "00112233445566aa"
	vectorTS           = "1700000000"
	vectorRequestHex   = "e67a25be76dada5822856d9ab24b4a1ff831460df6ab521fc87e4ce084d50f96d38aacbd5d557685c81de9032ad3f3b41f3f8e41f3e802c9ff2fc50922766ef8"
	vectorResponseHex  = "48cc934c54f36f3c2d28fbaa02bd0aafdf20a828f1554ce73922a7471c6bd9b31a59aa218efd1910813cde3b20ca01d9dd205e44cbb694c70a86c3f0831cabc3"
	vectorResponseText = "burned=true"
)

func vectorRequestPayload() string {
	return "profile=pdf-viewer\x1finput_token=" + strings.Repeat("ab", 16) +
		"\x1finput_sha256=" + strings.Repeat("cd", 32) +
		"\x1finput_size=1234\x1fttl_seconds=120\x1fmax_rss_bytes=268435456\x1fmax_pids=32"
}

func vectorRequestInput() string {
	b64 := base64.RawURLEncoding.EncodeToString([]byte(vectorRequestPayload()))
	return strings.Join([]string{FrameTag, vectorID, vectorTS, "CELL_CREATE", b64}, FieldSep)
}

func vectorResponseInput() string {
	return strings.Join([]string{ResponseTag, vectorID, "OK", base64.RawURLEncoding.EncodeToString([]byte(vectorResponseText))}, FieldSep)
}

func TestParserCellMACCrossLanguageVector(t *testing.T) {
	t.Parallel()
	key := []byte(vectorKey)
	if got := hex.EncodeToString(MAC(key, vectorRequestInput())); got != vectorRequestHex {
		t.Fatalf("request MAC drifted from the cross-language vector: got %s want %s", got, vectorRequestHex)
	}
	if got := hex.EncodeToString(MAC(key, vectorResponseInput())); got != vectorResponseHex {
		t.Fatalf("response MAC drifted from the cross-language vector: got %s want %s", got, vectorResponseHex)
	}
	// The canonical payload is the one BuildPayload emits for the documented
	// field order (no drift between the builder and the pinned vector).
	built, err := BuildPayload([]string{
		"profile=pdf-viewer", "input_token=" + strings.Repeat("ab", 16),
		"input_sha256=" + strings.Repeat("cd", 32), "input_size=1234",
		"ttl_seconds=120", "max_rss_bytes=268435456", "max_pids=32",
	})
	if err != nil || built != vectorRequestPayload() {
		t.Fatalf("built vector payload = %q, %v", built, err)
	}
	// The versioned MAC domain must actually be part of the input: an undomained
	// HMAC over the same frame must not equal the pinned VGT5 MAC.
	plain := hmac.New(sha512.New, key)
	plain.Write([]byte(vectorRequestInput()))
	if hmac.Equal(plain.Sum(nil), MAC(key, vectorRequestInput())) {
		t.Fatal("VGT5 MAC equals an undomained HMAC; MAC domain is missing")
	}
}

func TestParseResponseAcceptsPinnedVector(t *testing.T) {
	t.Parallel()
	key := []byte(vectorKey)
	valid := vectorResponseInput() + FieldSep + vectorResponseHex
	payload, err := ParseResponse(valid, vectorID, key)
	if err != nil || string(payload) != vectorResponseText {
		t.Fatalf("vector response rejected: payload=%q err=%v", payload, err)
	}
	legacy := strings.Replace(valid, ResponseTag, "VGTGC2R", 1)
	if _, err := ParseResponse(legacy, vectorID, key); !errors.Is(err, ErrProtocol) {
		t.Fatalf("legacy VGTGC2R tag accepted or wrong error: %v", err)
	}
	shortMAC := strings.TrimSuffix(valid, vectorResponseHex[64:])
	if _, err := ParseResponse(shortMAC, vectorID, key); !errors.Is(err, ErrProtocol) {
		t.Fatalf("64-hex (SHA-256 width) tag accepted or wrong error: %v", err)
	}
}

func signResponse(id, status, payload string, key []byte) string {
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hex.EncodeToString(MAC(key, strings.Join([]string{ResponseTag, id, status, b64}, FieldSep)))
	return strings.Join([]string{ResponseTag, id, status, b64, mac}, FieldSep)
}

func TestParseResponseRejectsHostileFrames(t *testing.T) {
	t.Parallel()
	key := []byte(vectorKey)
	valid := signResponse(vectorID, "OK", "state=isolated", key)
	overPayload := strings.Repeat("a", ResponseMaxBytes+1)
	cases := []struct {
		name string
		line string
	}{
		{"garbage", "garbage"},
		{"four-fields", strings.Join(strings.Split(valid, FieldSep)[:4], FieldSep)},
		{"six-fields", valid + FieldSep + "extra"},
		{"legacy-tag", strings.Replace(valid, ResponseTag, "VGTGC2R", 1)},
		{"wrong-id", signResponse(strings.Repeat("0", 16), "OK", "state=isolated", key)},
		{"invalid-status", signResponse(vectorID, "MAYBE", "state=isolated", key)},
		{"non-hex-mac", valid[:len(valid)-1] + "z"},
		{"short-mac", valid[:len(valid)-64]},
		{"bad-mac", valid[:len(valid)-1] + string(toggleHex(valid[len(valid)-1]))},
		{"non-canonical-base64", strings.Join([]string{ResponseTag, vectorID, "OK", base64.StdEncoding.EncodeToString([]byte("state=isolated")), "00"}, FieldSep)},
		{"payload-over-bound", signResponse(vectorID, "OK", overPayload, key)},
		{"unknown-err-code", signResponse(vectorID, "ERR", "code=made-up", key)},
		{"malformed-err-payload", signResponse(vectorID, "ERR", "garbage", key)},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseResponse(testCase.line, vectorID, key); !errors.Is(err, ErrProtocol) {
				t.Fatalf("hostile frame %s: err = %v, want ErrProtocol", testCase.name, err)
			}
		})
	}
}

func toggleHex(last byte) byte {
	if last == '0' {
		return '1'
	}
	return '0'
}

func TestParseResponseSurfacesClosedHelperErrors(t *testing.T) {
	t.Parallel()
	key := []byte(vectorKey)
	line := signResponse(vectorID, "ERR", "code=stale", key)
	_, err := ParseResponse(line, vectorID, key)
	var helperErr *Error
	if !errors.As(err, &helperErr) || helperErr.Code != "stale" {
		t.Fatalf("ERR stale = %v, want *Error{Code: stale}", err)
	}
	if errors.Is(err, ErrProtocol) {
		t.Fatalf("closed helper error must not be a protocol error: %v", err)
	}
	if got := ErrorCode(err); got != "stale" {
		t.Fatalf("ErrorCode(stale) = %q", got)
	}
	if got := (&Error{Code: "export-overflow"}).Error(); !strings.Contains(got, "export-overflow") {
		t.Fatalf("Error() = %q, want code in message", got)
	}
	var nilErr *Error
	if got := nilErr.Error(); got != "parser cell helper error" {
		t.Fatalf("nil *Error.Error() = %q", got)
	}
}

func TestParseErrorClosedVocabulary(t *testing.T) {
	t.Parallel()
	for code := range errorCodes {
		err := ParseError([]byte("code=" + code))
		var helperErr *Error
		if !errors.As(err, &helperErr) || helperErr.Code != code {
			t.Fatalf("ParseError(code=%s) = %v", code, err)
		}
	}
	for _, payload := range []string{"", "garbage", "state=ok", "code=made-up", "code=stale\x1fx\x1fy"} {
		if err := ParseError([]byte(payload)); !errors.Is(err, ErrProtocol) {
			t.Fatalf("ParseError(%q) err = %v, want ErrProtocol", payload, err)
		}
	}
}

func TestParseCapabilitiesPayload(t *testing.T) {
	t.Parallel()
	base := "abi=cell-runtime-v1\x1fsandbox=true\x1fprofiles=pdf-viewer,text-viewer" +
		"\x1fmax_concurrent=16\x1finput_bytes=8388608\x1fexport_bytes=2097152\x1fttl_max=3600\x1fbpf_lsm=inactive"
	fields, wayland, err := ParseCapabilitiesPayload([]byte(base))
	if err != nil || wayland || len(fields) != 8 {
		t.Fatalf("base capabilities = %v, wayland=%v, err=%v", fields, wayland, err)
	}
	if fields[0] != ABI || fields[2] != "pdf-viewer,text-viewer" || fields[6] != "3600" || fields[7] != "inactive" {
		t.Fatalf("decoded capabilities = %v", fields)
	}
	for _, want := range []string{"false", "true"} {
		fields, wayland, err := ParseCapabilitiesPayload([]byte(base + "\x1fwayland=" + want))
		if err != nil || wayland != (want == "true") || len(fields) != 8 {
			t.Fatalf("extended wayland=%s: fields=%v wayland=%v err=%v", want, fields, wayland, err)
		}
	}
	bad := []string{
		base + "\x1fwayland=maybe",
		base + "\x1funknown=1",
		strings.Replace(base, "\x1fbpf_lsm=inactive", "", 1),
		strings.Replace(base, "profiles=pdf-viewer,text-viewer", "profiles=bad profile", 1),
	}
	for _, raw := range bad {
		if fields, _, err := ParseCapabilitiesPayload([]byte(raw)); err == nil {
			t.Fatalf("hostile capability payload %q accepted: %v", raw, fields)
		}
	}
}

func TestCommandValidClosedSet(t *testing.T) {
	t.Parallel()
	valid := []string{
		"CELL_CAPABILITIES", "CELL_CREATE", "CELL_PREPARE", "CELL_START", "CELL_LIST",
		"CELL_FREEZE", "CELL_UNFREEZE", "CELL_BURN", "CELL_EXPORT_READ", "CELL_HEALTH",
	}
	for _, command := range valid {
		if !CommandValid(command) {
			t.Fatalf("CommandValid(%q) = false, want true", command)
		}
	}
	for _, command := range []string{"", "CELL_KILL", "cell_create", "CELL_CREATE ", "CELL_DELETE"} {
		if CommandValid(command) {
			t.Fatalf("CommandValid(%q) = true, want false", command)
		}
	}
}

func TestWireContractConstants(t *testing.T) {
	t.Parallel()
	if FrameTag != "VGT5" || ResponseTag != "VGT5R" || ABI != "cell-runtime-v1" {
		t.Fatalf("wire tags/ABI drifted: %q %q %q", FrameTag, ResponseTag, ABI)
	}
	if RequestMaxBytes != 8<<10 || ResponseMaxBytes != 64<<10 || TimestampSkewSeconds != 30 {
		t.Fatalf("wire bounds drifted: request=%d response=%d skew=%d", RequestMaxBytes, ResponseMaxBytes, TimestampSkewSeconds)
	}
	if CommandCreate != "CELL_CREATE" || CommandPrepare != "CELL_PREPARE" ||
		CommandStart != "CELL_START" || CommandExportRead != "CELL_EXPORT_READ" {
		t.Fatalf("command constants drifted: %q %q %q %q", CommandCreate, CommandPrepare, CommandStart, CommandExportRead)
	}
	if MaxFields != 24 || MaxValueBytes != 4096 || MaxListCells != 64 || KeyBytes != 32 || IDBytes != 8 {
		t.Fatalf("codec limits drifted: fields=%d value=%d list=%d key=%d id=%d", MaxFields, MaxValueBytes, MaxListCells, KeyBytes, IDBytes)
	}
}

func TestErrorCodeMapping(t *testing.T) {
	t.Parallel()
	if got := ErrorCode(fmt.Errorf("wrapped: %w", &Error{Code: "replay"})); got != "replay" {
		t.Fatalf("ErrorCode(wrapped helper error) = %q", got)
	}
	if got := ErrorCode(fmt.Errorf("wrapped: %w", ErrRuntimeUnavailable)); got != "capability-missing" {
		t.Fatalf("ErrorCode(wrapped runtime unavailable) = %q", got)
	}
	if got := ErrorCode(ProtocolError("bad frame")); got != "internal" {
		t.Fatalf("ErrorCode(protocol error) = %q, want internal", got)
	}
	if got := ErrorCode(nil); got != "internal" {
		t.Fatalf("ErrorCode(nil) = %q, want internal", got)
	}
}
