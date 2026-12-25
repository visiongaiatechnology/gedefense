// STATUS: DIAMANT VGT SUPREME
package coreipc

// Welle-2A package tests for the extracted VGT4 transport, authentication,
// framing/parsers and the fail-closed domain-validator injection. The root
// suite keeps testing every wire parser; these tests pin the pure logic at its
// new Layer-2a home and prove the root facade cannot bypass auth or policy.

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
	testCoreIPCKey          = "0123456789abcdef0123456789abcdef"
	testCoreIPCNonce        = "0123456789abcdef0123456789abcdef"
	testCoreIPCTimestamp    = "1700000000"
	testCoreIPCRequestMAC   = "aba87f3997ff48731dcac41597b4783edbfa0050121db27fcc526078e91fbb698e6b82d094ff6e3a551cd39de6b71dbad71c7e6386176232f20e060a6820ec41"
	testCoreIPCResponseMAC  = "3bb2f4b434a9d855fc2244a07969df19a972523483b22ac0c82fd60f4ab8531171190222a195847bcb12407e813fde3f85f28fd924fe0153a666a2752e210844"
	testCoreIPCLegacySHA256 = "ea961e758f6115adc4121653c88c0a85d6a879cf7198c340d0c3f97c48c5df35"
)

func TestCoreIPCMACCrossLanguageVector(t *testing.T) {
	t.Parallel()
	key := []byte(testCoreIPCKey)
	request := coreIPCMAC(key, "VGT4", testCoreIPCTimestamp, testCoreIPCNonce, "PING")
	if request != testCoreIPCRequestMAC {
		t.Fatalf("request MAC = %s, want %s", request, testCoreIPCRequestMAC)
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte("empty"))
	response := coreIPCMAC(key, "VGT4R", testCoreIPCNonce, "OK", payload)
	if response != testCoreIPCResponseMAC {
		t.Fatalf("response MAC = %s, want %s", response, testCoreIPCResponseMAC)
	}
	if len(request) != coreIPCMACHexLen || len(response) != coreIPCMACHexLen || coreIPCMACBytes != 64 {
		t.Fatalf("VGT4 MAC width is not 64 bytes / 128 hex: %d/%d", len(request), len(response))
	}
	if request == testCoreIPCLegacySHA256 || response == testCoreIPCLegacySHA256 {
		t.Fatal("VGT4 MAC collides with the retired VGT3 SHA-256 tag")
	}
}

func TestParseCoreResponseRejectsVGT3AndLegacyMACWidth(t *testing.T) {
	t.Parallel()
	key := []byte(testCoreIPCKey)
	payload := base64.RawURLEncoding.EncodeToString([]byte("native"))
	legacyLine := strings.Join([]string{"VGT3R", testCoreIPCNonce, "OK", payload, testCoreIPCLegacySHA256}, " ") + "\n"
	if _, err := parseCoreResponse(legacyLine, testCoreIPCNonce, key); !errors.Is(err, errCoreIPCProtocolMismatch) {
		t.Fatalf("a VGT3 response was not classified as a protocol mismatch: %v", err)
	}
	shortMAC := strings.Join([]string{"VGT4R", testCoreIPCNonce, "OK", payload, strings.Repeat("ab", 32)}, " ") + "\n"
	if _, err := parseCoreResponse(shortMAC, testCoreIPCNonce, key); !errors.Is(err, errCoreIPCMACLength) {
		t.Fatalf("a legacy-width MAC was not rejected as a length error: %v", err)
	}
	emptyPayload := base64.RawURLEncoding.EncodeToString([]byte("empty"))
	valid := strings.Join([]string{"VGT4R", testCoreIPCNonce, "OK", emptyPayload, testCoreIPCResponseMAC}, " ") + "\n"
	if message, err := parseCoreResponse(valid, testCoreIPCNonce, key); err != nil || message != "empty" {
		t.Fatalf("valid response rejected: %q err=%v", message, err)
	}
	for name, line := range map[string]string{
		"wrong tag":     strings.Join([]string{"VGT4X", testCoreIPCNonce, "OK", payload, testCoreIPCResponseMAC}, " ") + "\n",
		"wrong nonce":   strings.Join([]string{"VGT4R", strings.Repeat("f", 32), "OK", payload, testCoreIPCResponseMAC}, " ") + "\n",
		"wrong payload": strings.Join([]string{"VGT4R", testCoreIPCNonce, "OK", "WlhsS2VtSQ", testCoreIPCResponseMAC}, " ") + "\n",
		"unterminated":  strings.Join([]string{"VGT4R", testCoreIPCNonce, "OK", payload, testCoreIPCResponseMAC}, " "),
	} {
		if _, err := parseCoreResponse(line, testCoreIPCNonce, key); err == nil {
			t.Fatalf("%s was accepted", name)
		}
	}
}

// startFakeVGT4Core accepts exactly one authenticated VGT4 request and answers
// with one authenticated response. It mirrors the in-process fakes used by the
// root suite and fails on any framing/MAC deviation.
func startFakeVGT4Core(t *testing.T, key []byte, handler func(fields []string) (string, string)) (string, <-chan error) {
	t.Helper()
	socketPath := filepath.Join(t.TempDir(), "core.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("fake core listen: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil {
			done <- err
			return
		}
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] != coreProtocol ||
			fields[len(fields)-1] != coreIPCMAC(key, fields[:len(fields)-1]...) {
			done <- errors.New("fake core: invalid authenticated request")
			return
		}
		status, payload := handler(fields)
		encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
		tag := coreProtocol + "R"
		mac := coreIPCMAC(key, tag, fields[2], status, encoded)
		_, err = conn.Write([]byte(strings.Join([]string{tag, fields[2], status, encoded, mac}, " ") + "\n"))
		done <- err
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return socketPath, done
}

func TestCoreClientVGT4RoundTripAndKeyIsolation(t *testing.T) {
	key := []byte(testCoreIPCKey)
	socketPath, done := startFakeVGT4Core(t, key, func(fields []string) (string, string) {
		if fields[3] != "PING" {
			return "ERR", "unexpected"
		}
		return "OK", "pong"
	})
	client := NewClient(socketPath, key, 2*time.Second)
	message, err := client.Ping()
	if err != nil || message != "pong" {
		t.Fatalf("PING round trip = %q err=%v", message, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake core: %v", err)
	}
	if pid := client.CorePID(); pid <= 0 {
		t.Fatalf("SO_PEERCRED peer PID was not observed: %d", pid)
	}
	if got := client.Deadline(); got != 2*time.Second {
		t.Fatalf("deadline = %v, want 2s", got)
	}
	if err := client.SetTimeout(500 * time.Millisecond); err != nil {
		t.Fatalf("SetTimeout: %v", err)
	}
	if got := client.Deadline(); got != 500*time.Millisecond {
		t.Fatalf("deadline after SetTimeout = %v", got)
	}
	if err := client.SetTimeout(time.Millisecond); err == nil {
		t.Fatal("out-of-range timeout was accepted")
	}
	// Key() hands out a copy: mutating it must not change the live channel key.
	derived := client.Key()
	if string(derived) != string(key) {
		t.Fatalf("Key() = %x, want test key", derived)
	}
	derived[0] ^= 0xff
	if string(client.Key()) != string(key) {
		t.Fatal("mutating Key() changed the live IPC key")
	}
}

func TestMalwareScanUsesInjectedQuarantinePolicy(t *testing.T) {
	// Without an injected policy the method fails closed before any dial.
	bare := NewClient("", nil, time.Second)
	if _, err := bare.MalwareScan("/usr/bin/foo"); err == nil || !strings.Contains(err.Error(), "outside the permitted boundary") {
		t.Fatalf("bare MalwareScan error = %v, want fail-closed boundary error", err)
	}

	key := []byte(testCoreIPCKey)
	digest := strings.Repeat("a", 64)
	socketPath, done := startFakeVGT4Core(t, key, func(fields []string) (string, string) {
		if fields[3] != "MALWARE_SCAN" {
			return "ERR", "unexpected"
		}
		raw, err := base64.RawURLEncoding.DecodeString(fields[4])
		if err != nil || string(raw) != "/usr/bin/foo" {
			return "ERR", "unexpected path token"
		}
		return "OK", "clean:scan-ok:" + digest + ":12:benign"
	})
	var validated string
	client := NewClient(socketPath, key, 2*time.Second)
	client.SetDomainValidators(DomainValidators{QuarantinePath: func(path string) error {
		validated = path
		return nil
	}})
	result, err := client.MalwareScan("/usr/bin/foo")
	if err != nil {
		t.Fatalf("MalwareScan: %v", err)
	}
	if validated != "/usr/bin/foo" || result.State != "clean" || result.Size != 12 || result.SHA256 != digest {
		t.Fatalf("MalwareScan result = %+v (validated %q)", result, validated)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake core: %v", err)
	}
}

func TestHardeningProfileUsesInjectedValidator(t *testing.T) {
	key := []byte(testCoreIPCKey)
	socketPath, done := startFakeVGT4Core(t, key, func(fields []string) (string, string) {
		if fields[3] != "HARDENING_GET" {
			return "ERR", "unexpected"
		}
		return "OK", "absent"
	})
	// Without the root-owned catalogue validator the server answer is rejected.
	bare := NewClient(socketPath, key, 2*time.Second)
	if _, err := bare.HardeningProfileState(); err == nil || !strings.Contains(err.Error(), "invalid persistent hardening state") {
		t.Fatalf("bare HardeningProfileState error = %v, want fail-closed invalid-state error", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake core: %v", err)
	}

	socketPath, done = startFakeVGT4Core(t, key, func(fields []string) (string, string) {
		return "OK", "absent"
	})
	client := NewClient(socketPath, key, 2*time.Second)
	client.SetDomainValidators(DomainValidators{HardeningState: func(value string) bool { return value == "absent" }})
	if state, err := client.HardeningProfileState(); err != nil || state != "absent" {
		t.Fatalf("HardeningProfileState = %q err=%v", state, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake core: %v", err)
	}

	// With a validator that accepts the request, a compare-set reaches transport.
	accepted := NewClient("", nil, time.Second)
	accepted.SetDomainValidators(DomainValidators{HardeningState: func(string) bool { return true }})
	if err := accepted.HardeningProfileCompareSet("absent", "absent"); err == nil ||
		strings.Contains(err.Error(), "invalid persistent hardening compare-set request") {
		t.Fatalf("validator-accepted compare-set did not reach transport: %v", err)
	}
	if err := bare.HardeningProfileCompareSet("bogus", "absent"); err == nil ||
		!strings.Contains(err.Error(), "invalid persistent hardening compare-set request") {
		t.Fatalf("invalid compare-set was not rejected before transport: %v", err)
	}
}

func TestTitanExecAllowAddUsesInjectedCanonicalizer(t *testing.T) {
	bare := NewClient("", nil, time.Second)
	if _, err := bare.TitanExecAllowAdd("/usr/bin/tool"); err == nil || !strings.Contains(err.Error(), "path validator is unavailable") {
		t.Fatalf("bare TitanExecAllowAdd error = %v, want fail-closed validator error", err)
	}

	key := []byte(testCoreIPCKey)
	socketPath, done := startFakeVGT4Core(t, key, func(fields []string) (string, string) {
		if fields[3] != "TITAN_EXEC_ALLOW_ADD" {
			return "ERR", "unexpected"
		}
		if fields[4] != "/usr/bin/tool" {
			return "ERR", "unexpected canonical path: " + fields[4]
		}
		return "OK", "added:1:2"
	})
	client := NewClient(socketPath, key, 2*time.Second)
	client.SetDomainValidators(DomainValidators{TitanExecPath: func(raw string) (string, error) {
		if raw == "/usr//bin/tool" {
			return "/usr/bin/tool", nil
		}
		return "", errors.New("test canonicalizer rejected path")
	}})
	identity, err := client.TitanExecAllowAdd("/usr//bin/tool")
	if err != nil || identity.State != "added" || identity.Dev != 1 || identity.Ino != 2 {
		t.Fatalf("TitanExecAllowAdd = %+v err=%v", identity, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("fake core: %v", err)
	}
	// The canonicalizer rejects before a transport attempt.
	if _, err := client.TitanExecAllowAdd("usr/bin/tool"); err == nil || !strings.Contains(err.Error(), "test canonicalizer rejected") {
		t.Fatalf("canonicalizer rejection not propagated: %v", err)
	}
}

func TestLockdownEventsParserStrict(t *testing.T) {
	events, dropped, err := parseCoreLockdownEvents("2|1:1700000000000:1:5:1:1,2:1700000000001:2:7:5:5")
	if err != nil || dropped != 2 || len(events) != 2 {
		t.Fatalf("valid lockdown batch rejected: %+v dropped=%d err=%v", events, dropped, err)
	}
	if events[0].Seq != 1 || events[0].Source != 1 || events[0].Reason != 5 || events[1].Phase != 5 || events[1].Outcome != 5 {
		t.Fatalf("decoded lockdown events = %+v", events)
	}
	if _, _, err := parseCoreLockdownEvents("0|1:2:9:1:1:1"); err == nil {
		t.Fatal("out-of-range lockdown event source was accepted")
	}
	if _, _, err := parseCoreLockdownEvents("0|1:2:1:1:1"); err == nil {
		t.Fatal("short lockdown event record was accepted")
	}
}
