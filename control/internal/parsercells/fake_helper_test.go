// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): manager-side fake helper for the moved manager/kernel/
// supervision tests. It is adapted from the unchanged root fake
// (parser_cells_client_test.go + parser_cells_client_fake_test.go) so the
// internal tests speak the real VGT5 wire protocol against a Unix listener; the
// root fake stays untouched for the root client/API tests. Every knob the moved
// tests exercise is preserved: onCall, export, cells, startedAt, startErr,
// burnErr, sandbox, profiles, wayland, healthState and bpfLSM.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type managerFakeHelper struct {
	t            *testing.T
	cfg          ParserCellsConfig
	key          []byte
	listener     net.Listener
	mu           sync.Mutex
	closed       bool
	requests     int
	calls        []string
	onCall       func(command string)
	corrupt      func(line string) string
	profiles     []string
	sandbox      bool
	bpfLSM       string
	createErr    string
	startErr     string
	burnErr      string
	healthState  string
	startedAt    int64
	export       []byte
	exportFDMode string
	seq          int
	// wayland is empty (feature not advertised), "false" or "true": exercises the
	// additive capability negotiation of the phase-1/future helper.
	wayland string
	cells   map[string]*ParserCellRemote
}

func newManagerFakeHelper(t *testing.T) *managerFakeHelper {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, 32)
	keyPath := filepath.Join(dir, "cell-helper.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("fake helper listen: %v", err)
	}
	helper := &managerFakeHelper{t: t, key: key, listener: listener,
		cfg: ParserCellsConfig{Socket: socket, AuthKeyFile: keyPath,
			InputDir: filepath.Join(dir, "inputs"), ImportsDir: filepath.Join(dir, "exports"),
			RequestTimeoutMillis: 2000, PeerUID: os.Getuid()},
		profiles: []string{"pdf-viewer"}, sandbox: true, bpfLSM: "inactive",
		healthState: "ok", startedAt: time.Now().Unix() - 5, cells: map[string]*ParserCellRemote{}}
	if err := os.MkdirAll(helper.cfg.ImportsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(helper.cfg.InputDir, 0o750); err != nil {
		t.Fatal(err)
	}
	go helper.serve()
	t.Cleanup(func() {
		helper.mu.Lock()
		helper.closed = true
		helper.mu.Unlock()
		_ = listener.Close()
	})
	return helper
}

func (h *managerFakeHelper) set(mutate func(*managerFakeHelper)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	mutate(h)
}

func (h *managerFakeHelper) serve() {
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			return
		}
		go h.handle(conn.(*net.UnixConn))
	}
}

func (h *managerFakeHelper) handle(conn *net.UnixConn) {
	defer conn.Close()
	reader := bufio.NewReaderSize(conn, 16<<10)
	line, err := reader.ReadString('\n')
	if err != nil {
		return
	}
	h.mu.Lock()
	h.requests++
	h.mu.Unlock()
	data, fds := h.dispatch(line)
	var oob []byte
	for _, fd := range fds {
		oob = append(oob, syscall.UnixRights(fd)...)
	}
	if len(oob) > 0 {
		_, _, _ = conn.WriteMsgUnix(data, oob, nil)
	} else {
		_, _ = conn.Write(data)
	}
	for _, fd := range fds {
		_ = syscall.Close(fd)
	}
}

func (h *managerFakeHelper) dispatch(rawLine string) ([]byte, []int) {
	line := strings.TrimSuffix(rawLine, "\n")
	fields := strings.Split(line, FieldSep)
	if len(fields) != 6 || fields[0] != FrameTag {
		return []byte(h.responseLine("", "ERR", "code=bad-request") + "\n"), nil
	}
	id := fields[1]
	expectedMAC := hex.EncodeToString(MAC(h.key, strings.Join(fields[:5], FieldSep)))
	if fields[5] != expectedMAC {
		return []byte(h.responseLine(id, "ERR", "code=bad-mac") + "\n"), nil
	}
	ts, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || time.Since(time.Unix(ts, 0)).Abs() > 30*time.Second {
		return []byte(h.responseLine(id, "ERR", "code=stale") + "\n"), nil
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(fields[4])
	if err != nil {
		return []byte(h.responseLine(id, "ERR", "code=bad-request") + "\n"), nil
	}
	status, payload, fds := h.commandResponse(fields[3], string(payloadBytes))
	response := h.responseLine(id, status, payload)
	h.mu.Lock()
	corrupt := h.corrupt
	h.mu.Unlock()
	if corrupt != nil {
		response = corrupt(response)
	}
	return []byte(response + "\n"), fds
}

func (h *managerFakeHelper) responseLine(id, status, payload string) string {
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hex.EncodeToString(MAC(h.key, strings.Join([]string{ResponseTag, id, status, b64}, FieldSep)))
	return strings.Join([]string{ResponseTag, id, status, b64, mac}, FieldSep)
}

func managerFakeFields(payload string) map[string]string {
	fields := map[string]string{}
	if payload == "" {
		return fields
	}
	for _, part := range strings.Split(payload, FieldSep) {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			fields[key] = value
		}
	}
	return fields
}

func (h *managerFakeHelper) client(t *testing.T) *Client {
	t.Helper()
	client, err := newParserCellClient(h.cfg)
	if err != nil {
		t.Fatalf("parser cell test client: %v", err)
	}
	return client
}

func (h *managerFakeHelper) requestCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.requests
}

func (h *managerFakeHelper) commands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

func (h *managerFakeHelper) commandResponse(command, payload string) (string, string, []int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, command)
	if h.onCall != nil {
		h.onCall(command)
	}
	switch command {
	case "CELL_CAPABILITIES":
		payload := fmt.Sprintf("abi=cell-runtime-v1\x1fsandbox=%t\x1fprofiles=%s\x1fmax_concurrent=16\x1finput_bytes=8388608\x1fexport_bytes=2097152\x1fttl_max=3600\x1fbpf_lsm=%s",
			h.sandbox, strings.Join(h.profiles, ","), h.bpfLSM)
		if h.wayland != "" {
			payload += "\x1fwayland=" + h.wayland
		}
		return "OK", payload, nil
	case "CELL_CREATE", "CELL_PREPARE":
		if h.createErr != "" {
			return "ERR", "code=" + h.createErr, nil
		}
		fields := managerFakeFields(payload)
		ttl, _ := strconv.Atoi(fields["ttl_seconds"])
		if ttl <= 0 {
			ttl = 120
		}
		h.seq++
		state := "isolated"
		if command == "CELL_PREPARE" {
			state = "spawned"
		}
		remote := &ParserCellRemote{UUID: fmt.Sprintf("%032x", 0xabc000+h.seq), Generation: uint64(h.seq),
			CgroupID: uint64(4200 + h.seq), Profile: fields["profile"], State: state,
			ExpiresAt: time.Now().Unix() + int64(ttl), PID: 200 + h.seq}
		h.cells[remote.UUID] = remote
		return "OK", fmt.Sprintf("uuid=%s\x1fgeneration=%d\x1fcgroup_id=%d\x1fcgroup_path=/sys/fs/cgroup/vgt-cells/parser-%s\x1fpid=%d\x1fexpires_at=%d\x1fsandbox=true\x1fnetns=true",
			remote.UUID, remote.Generation, remote.CgroupID, remote.UUID, remote.PID, remote.ExpiresAt), nil
	case "CELL_START":
		if h.startErr != "" {
			return "ERR", "code=" + h.startErr, nil
		}
		fields := managerFakeFields(payload)
		cell, ok := h.cells[fields["uuid"]]
		if !ok {
			return "ERR", "code=unknown-cell", nil
		}
		if cell.State != "spawned" {
			return "ERR", "code=stale-generation", nil
		}
		cell.State = "isolated"
		return "OK", "state=isolated", nil
	case "CELL_LIST":
		rows := make([]string, 0, len(h.cells))
		for _, cell := range h.cells {
			rows = append(rows, fmt.Sprintf("uuid=%s\x1fgeneration=%d\x1fcgroup_id=%d\x1fprofile=%s\x1fstate=%s\x1fexpires_at=%d\x1fpid=%d\x1fexport_size=0",
				cell.UUID, cell.Generation, cell.CgroupID, cell.Profile, cell.State, cell.ExpiresAt, cell.PID))
		}
		payload := fmt.Sprintf("count=%d\n", len(rows))
		if len(rows) > 0 {
			payload += strings.Join(rows, "\n") + "\n"
		}
		return "OK", payload, nil
	case "CELL_FREEZE", "CELL_UNFREEZE":
		state := "applied"
		if command == "CELL_UNFREEZE" {
			state = "deleted"
		}
		return "OK", "state=" + state, nil
	case "CELL_BURN":
		if h.burnErr != "" {
			return "ERR", "code=" + h.burnErr, nil
		}
		fields := managerFakeFields(payload)
		delete(h.cells, fields["uuid"])
		sha := "-"
		if len(h.export) > 0 {
			sum := sha256.Sum256(h.export)
			sha = hex.EncodeToString(sum[:])
		}
		return "OK", fmt.Sprintf("burned=true\x1fexport_size=%d\x1fexport_sha256=%s", len(h.export), sha), nil
	case "CELL_EXPORT_READ":
		if len(h.export) == 0 {
			return "ERR", "code=export-missing", nil
		}
		sum := sha256.Sum256(h.export)
		payload := fmt.Sprintf("size=%d\x1fsha256=%s\x1ftype=file", len(h.export), hex.EncodeToString(sum[:]))
		fdCount := 1
		if h.exportFDMode == "zero" {
			fdCount = 0
		}
		if h.exportFDMode == "two" {
			fdCount = 2
		}
		fds := make([]int, 0, fdCount)
		for index := 0; index < fdCount; index++ {
			file, err := os.CreateTemp("", "gd-parser-export-")
			if err != nil {
				return "ERR", "code=internal", nil
			}
			_, _ = file.Write(h.export)
			path := file.Name()
			_ = file.Close()
			// A raw descriptor is deliberate: the fake must not hold an *os.File
			// whose finalizer could close the descriptor before it is sent.
			fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
			if err != nil {
				return "ERR", "code=internal", nil
			}
			fds = append(fds, fd)
		}
		return "OK", payload, fds
	case "CELL_HEALTH":
		return "OK", fmt.Sprintf("state=%s\x1factive_cells=%d\x1fburned_total=0\x1flast_error=-\x1fstarted_at=%d\x1fabi=cell-runtime-v1",
			h.healthState, len(h.cells), h.startedAt), nil
	}
	return "ERR", "code=unknown-command", nil
}
