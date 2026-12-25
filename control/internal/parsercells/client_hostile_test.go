// STATUS: DIAMANT VGT SUPREME
package parsercells

// Independent Welle-3A fail-closed client tests: hostile helper answers (bad
// MAC, oversize response, unknown codes, descriptor bounds, ABI mismatch) and
// the pre-dial request bound / command validation.

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestClientRejectsHostileHelperAnswers(t *testing.T) {
	t.Parallel()
	export := []byte("bounded export")
	cases := []struct {
		name   string
		mutate func(*fakeHelper)
		call   func(*Client) error
		check  func(error) bool
	}{
		{"bad-mac", func(h *fakeHelper) { h.corruptMAC = true }, func(c *Client) error {
			_, err := c.Capabilities()
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
		{"oversize-response", func(h *fakeHelper) { h.oversizeResponse = true }, func(c *Client) error {
			_, err := c.Capabilities()
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
		{"unknown-error-code", func(h *fakeHelper) { h.createErr = "made-up-code" }, func(c *Client) error {
			_, err := c.Create(CreateRequest{Profile: "pdf-viewer", InputToken: strings.Repeat("ab", 16),
				InputSHA256: strings.Repeat("cd", 32), InputSize: 1, TTLSeconds: 30})
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
		{"closed-error-code", func(h *fakeHelper) { h.createErr = "stale" }, func(c *Client) error {
			_, err := c.Create(CreateRequest{Profile: "pdf-viewer", InputToken: strings.Repeat("ab", 16),
				InputSHA256: strings.Repeat("cd", 32), InputSize: 1, TTLSeconds: 30})
			return err
		}, func(err error) bool {
			var helperErr *Error
			return errors.As(err, &helperErr) && helperErr.Code == "stale" && ErrorCode(err) == "stale"
		}},
		{"unsupported-capabilities-abi", func(h *fakeHelper) { h.capABI = "cell-runtime-v9" }, func(c *Client) error {
			_, err := c.Capabilities()
			return err
		}, func(err error) bool { return errors.Is(err, ErrRuntimeUnavailable) }},
		{"unsupported-health-abi", func(h *fakeHelper) { h.healthABI = "cell-runtime-v9" }, func(c *Client) error {
			_, err := c.Health()
			return err
		}, func(err error) bool { return errors.Is(err, ErrRuntimeUnavailable) }},
		{"export-without-descriptor", func(h *fakeHelper) { h.export = export; h.exportFDMode = "zero" }, func(c *Client) error {
			_, _, err := c.ExportRead(strings.Repeat("a", 32), 1, 2<<20)
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
		{"export-with-two-descriptors", func(h *fakeHelper) { h.export = export; h.exportFDMode = "two" }, func(c *Client) error {
			_, _, err := c.ExportRead(strings.Repeat("a", 32), 1, 2<<20)
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
		{"export-missing", func(h *fakeHelper) {}, func(c *Client) error {
			_, _, err := c.ExportRead(strings.Repeat("a", 32), 1, 2<<20)
			return err
		}, func(err error) bool {
			var helperErr *Error
			return errors.As(err, &helperErr) && helperErr.Code == "export-missing" && ErrorCode(err) == "export-missing"
		}},
		{"export-over-configured-bound", func(h *fakeHelper) { h.export = export }, func(c *Client) error {
			_, _, err := c.ExportRead(strings.Repeat("a", 32), 1, int64(len(export)-1))
			return err
		}, func(err error) bool { return errors.Is(err, ErrProtocol) }},
	}
	for _, testCase := range cases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			helper := newFakeHelper(t, testCase.mutate)
			client := helper.client(t)
			err := testCase.call(client)
			if err == nil || !testCase.check(err) {
				t.Fatalf("hostile helper answer %s: err = %v", testCase.name, err)
			}
		})
	}
}

func TestClientRequestBoundAndCommandValidation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "key")
	if err := os.WriteFile(keyPath, bytes.Repeat([]byte{0x22}, KeyBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(ClientConfig{Socket: filepath.Join(dir, "missing.sock"), KeyPath: keyPath,
		RequestTimeout: time.Second, PeerUID: -1})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.request("CELL_KILL", nil); !errors.Is(err, ErrProtocol) {
		t.Fatalf("unknown command: err = %v, want ErrProtocol", err)
	}
	fields := make([]string, 0, MaxFields)
	for index := 0; index < MaxFields; index++ {
		fields = append(fields, "k"+strconv.Itoa(index)+"="+strings.Repeat("a", 4000))
	}
	// The request-line bound is enforced before dialing: the fake socket path is
	// absent, so a dial attempt would surface as ErrRuntimeUnavailable instead.
	if _, _, err := client.request("CELL_CAPABILITIES", fields); !errors.Is(err, ErrProtocol) {
		t.Fatalf("oversized request line: err = %v, want ErrProtocol before dial", err)
	}
}
