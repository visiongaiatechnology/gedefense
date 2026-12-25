// STATUS: DIAMANT VGT SUPREME
package main

// AP 5 / B1c tests: VGT4 protocol tag, HMAC-SHA-512 core-IPC MAC, strict
// parser/mismatch behaviour and the cross-language test vector shared with
// rust/gedefense-core/src/main_tests/ipc_tests.rs. The vector below was computed
// independently (Python hmac/hashlib) and is byte-identical in both languages.

import (
	"bufio"
	"encoding/base64"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	coreIPCTestKey       = "0123456789abcdef0123456789abcdef"
	coreIPCTestNonce     = "0123456789abcdef0123456789abcdef"
	coreIPCTestTimestamp = "1700000000"

	// Request fields: VGT4 | timestamp | nonce | PING.
	coreIPCTestRequestMAC = "aba87f3997ff48731dcac41597b4783edbfa0050121db27fcc526078e91fbb698e6b82d094ff6e3a551cd39de6b71dbad71c7e6386176232f20e060a6820ec41"
	// Response fields: VGT4R | nonce | OK | base64url("empty").
	coreIPCTestResponseMAC = "3bb2f4b434a9d855fc2244a07969df19a972523483b22ac0c82fd60f4ab8531171190222a195847bcb12407e813fde3f85f28fd924fe0153a666a2752e210844"
	// The retired VGT3 construction (HMAC-SHA-256, no domain prefix) over
	// VGT3 | timestamp | nonce | PING with the same key. It must never verify.
	coreIPCTestLegacySHA256MAC = "ea961e758f6115adc4121653c88c0a85d6a879cf7198c340d0c3f97c48c5df35"
)

func TestCoreIPCProtocolTagsAreVGT4(t *testing.T) {
	t.Parallel()
	if coreProtocol != "VGT4" || coreProtocolLegacy != "VGT3" {
		t.Fatalf("protocol tags are %q/%q, want VGT4/VGT3", coreProtocol, coreProtocolLegacy)
	}
	if coreProtocol+"R" != "VGT4R" {
		t.Fatalf("response tag is %q", coreProtocol+"R")
	}
	if coreIPCMACBytes != 64 || coreIPCMACHexLen != 128 {
		t.Fatalf("VGT4 MAC width is %d bytes / %d hex, want 64/128", coreIPCMACBytes, coreIPCMACHexLen)
	}
	if !strings.HasSuffix(coreIPCMACDomain, "\n") {
		t.Fatalf("IPC MAC domain lacks its field separator: %q", coreIPCMACDomain)
	}
}

// TestCoreIPCMACCrossLanguageVector pins the canonical construction. The same
// hex values are asserted by the Rust test `ipc_mac_cross_language_vector`.
func TestCoreIPCMACCrossLanguageVector(t *testing.T) {
	t.Parallel()
	key := []byte(coreIPCTestKey)
	request := coreIPCMAC(key, "VGT4", coreIPCTestTimestamp, coreIPCTestNonce, "PING")
	if request != coreIPCTestRequestMAC {
		t.Fatalf("request MAC = %s, want %s", request, coreIPCTestRequestMAC)
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte("empty"))
	response := coreIPCMAC(key, "VGT4R", coreIPCTestNonce, "OK", payload)
	if response != coreIPCTestResponseMAC {
		t.Fatalf("response MAC = %s, want %s", response, coreIPCTestResponseMAC)
	}
	for name, value := range map[string]string{"request": request, "response": response} {
		if len(value) != coreIPCMACHexLen {
			t.Fatalf("%s MAC length = %d, want %d", name, len(value), coreIPCMACHexLen)
		}
	}
	if request == coreIPCTestLegacySHA256MAC || response == coreIPCTestLegacySHA256MAC {
		t.Fatal("VGT4 MAC collides with the retired VGT3 SHA-256 tag")
	}
}

// TestParseCoreResponseAcceptsVector builds the response from the shared vector
// and proves it authenticates; every single-field change must fail.
func TestParseCoreResponseAcceptsVector(t *testing.T) {
	t.Parallel()
	key := []byte(coreIPCTestKey)
	payload := base64.RawURLEncoding.EncodeToString([]byte("empty"))
	line := strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", payload, coreIPCTestResponseMAC}, " ") + "\n"
	message, err := parseCoreResponse(line, coreIPCTestNonce, key)
	if err != nil || message != "empty" {
		t.Fatalf("valid VGT4 response rejected: %q err=%v", message, err)
	}

	rejected := map[string]string{
		"wrong tag":     strings.Join([]string{"VGT4X", coreIPCTestNonce, "OK", payload, coreIPCTestResponseMAC}, " ") + "\n",
		"wrong nonce":   strings.Join([]string{"VGT4R", strings.Repeat("f", 32), "OK", payload, coreIPCTestResponseMAC}, " ") + "\n",
		"wrong status":  strings.Join([]string{"VGT4R", coreIPCTestNonce, "ERR", payload, coreIPCTestResponseMAC}, " ") + "\n",
		"wrong payload": strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", "WlhsS2VtSQ", coreIPCTestResponseMAC}, " ") + "\n",
		"no newline":    strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", payload, coreIPCTestResponseMAC}, " ") + " ",
	}
	for name, line := range rejected {
		if _, err := parseCoreResponse(line, coreIPCTestNonce, key); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// TestParseCoreResponseRejectsVGT3AndLegacyMACWidth pins the fail-closed
// version boundary: a VGT3 tag, the old 32-byte MAC width and a SHA-256 MAC are
// all rejected, and the tag case names the required upgrade.
func TestParseCoreResponseRejectsVGT3AndLegacyMACWidth(t *testing.T) {
	t.Parallel()
	key := []byte(coreIPCTestKey)
	payload := base64.RawURLEncoding.EncodeToString([]byte("native"))
	legacyLine := strings.Join([]string{"VGT3R", coreIPCTestNonce, "OK", payload, coreIPCTestLegacySHA256MAC}, " ") + "\n"
	if _, err := parseCoreResponse(legacyLine, coreIPCTestNonce, key); !errors.Is(err, errCoreIPCProtocolMismatch) {
		t.Fatalf("a VGT3 response was not classified as a protocol mismatch: %v", err)
	} else if !strings.Contains(err.Error(), "VGT4") || !strings.Contains(err.Error(), "upgrade core+control together") {
		t.Fatalf("mismatch error does not name the upgrade: %v", err)
	}

	// VGT4R framing but the retired 32-byte (64 hex) MAC: strict length reject.
	shortMAC := strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", payload, strings.Repeat("ab", 32)}, " ") + "\n"
	if _, err := parseCoreResponse(shortMAC, coreIPCTestNonce, key); !errors.Is(err, errCoreIPCMACLength) {
		t.Fatalf("a legacy-width MAC was not rejected as a length error: %v", err)
	}
	// VGT4R framing, correct width, but the SHA-256 value padded: still no match.
	padded := coreIPCTestLegacySHA256MAC + strings.Repeat("00", 32)
	paddedLine := strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", payload, padded}, " ") + "\n"
	if _, err := parseCoreResponse(paddedLine, coreIPCTestNonce, key); err == nil || errors.Is(err, errCoreIPCMACLength) {
		t.Fatalf("a padded SHA-256 MAC was not rejected as an authentication failure: %v", err)
	}
}

func TestParseCoreResponseRejectsMalformedFraming(t *testing.T) {
	t.Parallel()
	key := []byte(coreIPCTestKey)
	payload := base64.RawURLEncoding.EncodeToString([]byte("empty"))
	validMAC := coreIPCTestResponseMAC
	invalid := []string{
		"",
		"\n",
		"VGT4R " + coreIPCTestNonce + " OK " + payload + "\n",                                  // missing MAC
		"VGT4R " + coreIPCTestNonce + " OK " + payload + " " + validMAC + " extra\n",           // trailing field
		"VGT4R " + coreIPCTestNonce + " OK " + payload + " " + validMAC,                        // unterminated
		"VGT4R " + coreIPCTestNonce + " OK " + payload + " " + strings.Repeat("zz", 64) + "\n", // non-hex
	}
	for _, response := range invalid {
		if _, err := parseCoreResponse(response, coreIPCTestNonce, key); err == nil {
			t.Fatalf("malformed response accepted: %q", response)
		}
	}
	// The payload itself is still bounded after authentication.
	bigPayload := base64.RawURLEncoding.EncodeToString(make([]byte, maxCoreResponsePayloadBytes+1))
	bigMAC := coreIPCMAC(key, "VGT4R", coreIPCTestNonce, "OK", bigPayload)
	bigLine := strings.Join([]string{"VGT4R", coreIPCTestNonce, "OK", bigPayload, bigMAC}, " ") + "\n"
	if _, err := parseCoreResponse(bigLine, coreIPCTestNonce, key); err == nil {
		t.Fatal("an oversized authenticated payload was accepted")
	}
}

// TestCoreClientSpeaksVGT4AndReportsVGT3Peer covers the client path end to end:
// the outgoing line carries the VGT4 tag and the 128-character SHA-512 MAC, and
// a peer that closes without answering (the VGT3 behaviour) is reported as a
// protocol mismatch instead of a bare EOF.
func TestCoreClientSpeaksVGT4AndReportsVGT3Peer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "core.key")
	socketPath := filepath.Join(dir, "core.sock")
	client, err := NewCoreClient(socketPath, keyPath, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requestSeen := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			requestSeen <- acceptErr
			return
		}
		defer conn.Close()
		line, readErr := bufio.NewReader(conn).ReadString('\n')
		if readErr != nil {
			requestSeen <- readErr
			return
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 5 || fields[0] != "VGT4" || fields[3] != "PING" {
			requestSeen <- errors.New("core client did not send a VGT4 PING request")
			return
		}
		if len(fields[4]) != coreIPCMACHexLen {
			requestSeen <- errors.New("core client MAC is not 128 hex characters")
			return
		}
		if fields[4] != coreIPCMAC(client.Key(), fields[:4]...) {
			requestSeen <- errors.New("core client MAC does not verify under VGT4")
			return
		}
		// A VGT3 core: reject the unknown tag and close without a response.
		requestSeen <- nil
	}()
	if _, err := client.Ping(); err == nil {
		t.Fatal("a silent peer was accepted")
	} else if !errors.Is(err, errCoreIPCProtocolMismatch) {
		t.Fatalf("a silent peer was not classified as a protocol mismatch: %v", err)
	} else if !strings.Contains(err.Error(), "core speaks VGT3, control requires VGT4") {
		t.Fatalf("mismatch error text is not actionable: %v", err)
	}
	if err := <-requestSeen; err != nil {
		t.Fatal(err)
	}
}
