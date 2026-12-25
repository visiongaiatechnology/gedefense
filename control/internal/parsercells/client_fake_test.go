// STATUS: DIAMANT VGT SUPREME
package parsercells

// Fake VGT5 helper for the independent Welle-3A client tests: a real Unix
// listener speaking the wire protocol (HMAC, bounded frame, SCM_RIGHTS export).
// The test-only request field map parser is deliberately independent of the
// production codec.

import (
	"bufio"
	"bytes"
	"crypto/hmac"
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

var _ Transport = (*Client)(nil)

type fakeHelper struct {
	t        *testing.T
	dir      string
	socket   string
	keyPath  string
	key      []byte
	listener net.Listener

	mu       sync.Mutex
	requests int
	calls    []string
	lastTS   string
	seq      int
	last     *Remote

	// Behaviour knobs, set before serve starts (export may be set later through
	// setExport). They exercise the client's fail-closed paths.
	capABI           string
	healthABI        string
	createErr        string
	export           []byte
	exportFDMode     string
	corruptMAC       bool
	oversizeResponse bool
	profiles         []string
	wayland          string
	startedAt        int64
}

func newFakeHelper(t *testing.T, mutate func(*fakeHelper)) *fakeHelper {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{0x42}, KeyBytes)
	keyPath := filepath.Join(dir, "cell-helper.key")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("fake helper listen: %v", err)
	}
	helper := &fakeHelper{t: t, dir: dir, socket: socket, keyPath: keyPath, key: key,
		listener: listener, profiles: []string{"pdf-viewer"}, startedAt: time.Now().Unix() - 5}
	if mutate != nil {
		mutate(helper)
	}
	go helper.serve()
	t.Cleanup(func() { _ = listener.Close() })
	return helper
}

func (h *fakeHelper) setExport(data []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.export = data
}

func (h *fakeHelper) commands() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

func (h *fakeHelper) lastTimestamp() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.lastTS
}

func (h *fakeHelper) client(t *testing.T) *Client {
	t.Helper()
	client, err := NewClient(ClientConfig{Socket: h.socket, KeyPath: h.keyPath,
		RequestTimeout: 2 * time.Second, PeerUID: os.Getuid()})
	if err != nil {
		t.Fatalf("fake helper client: %v", err)
	}
	return client
}

func (h *fakeHelper) serve() {
	for {
		conn, err := h.listener.Accept()
		if err != nil {
			return
		}
		go h.handle(conn.(*net.UnixConn))
	}
}

func (h *fakeHelper) handle(conn *net.UnixConn) {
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

func (h *fakeHelper) dispatch(rawLine string) ([]byte, []int) {
	line := strings.TrimSuffix(rawLine, "\n")
	fields := strings.Split(line, FieldSep)
	if len(fields) != 6 || fields[0] != FrameTag {
		return []byte(h.responseLine("", "ERR", "code=bad-request") + "\n"), nil
	}
	id := fields[1]
	expectedMAC := hex.EncodeToString(MAC(h.key, strings.Join(fields[:5], FieldSep)))
	if !hmac.Equal([]byte(fields[5]), []byte(expectedMAC)) {
		return []byte(h.responseLine(id, "ERR", "code=bad-mac") + "\n"), nil
	}
	h.mu.Lock()
	h.lastTS = fields[2]
	h.mu.Unlock()
	payload, err := base64.RawURLEncoding.DecodeString(fields[4])
	if err != nil {
		return []byte(h.responseLine(id, "ERR", "code=bad-request") + "\n"), nil
	}
	status, responsePayload, fds := h.commandResponse(fields[3], string(payload))
	response := h.responseLine(id, status, responsePayload)
	if h.corruptMAC && len(response) > 0 {
		last := response[len(response)-1]
		if last == '0' {
			last = '1'
		} else {
			last = '0'
		}
		response = response[:len(response)-1] + string(last)
	}
	if h.oversizeResponse {
		return []byte(strings.Repeat("A", ResponseMaxBytes+1) + "\n"), nil
	}
	return []byte(response + "\n"), fds
}

func (h *fakeHelper) responseLine(id, status, payload string) string {
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hex.EncodeToString(MAC(h.key, strings.Join([]string{ResponseTag, id, status, b64}, FieldSep)))
	return strings.Join([]string{ResponseTag, id, status, b64, mac}, FieldSep)
}

// simpleFields is a deliberately local test-only map parser; it does not use
// the production codec so the fake helper stays independent of the unit under
// test when checking request contents.
func simpleFields(payload string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Split(payload, FieldSep) {
		key, value, ok := strings.Cut(part, "=")
		if ok {
			fields[key] = value
		}
	}
	return fields
}

func (h *fakeHelper) commandResponse(command, payload string) (string, string, []int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, command)
	switch command {
	case "CELL_CAPABILITIES":
		abi := h.capABI
		if abi == "" {
			abi = ABI
		}
		body := fmt.Sprintf("abi=%s\x1fsandbox=true\x1fprofiles=%s\x1fmax_concurrent=16\x1finput_bytes=8388608\x1fexport_bytes=2097152\x1fttl_max=3600\x1fbpf_lsm=inactive",
			abi, strings.Join(h.profiles, ","))
		if h.wayland != "" {
			body += "\x1fwayland=" + h.wayland
		}
		return "OK", body, nil
	case "CELL_CREATE", "CELL_PREPARE":
		if h.createErr != "" {
			return "ERR", "code=" + h.createErr, nil
		}
		fields := simpleFields(payload)
		ttl, _ := strconv.Atoi(fields["ttl_seconds"])
		if ttl <= 0 {
			ttl = 120
		}
		h.seq++
		state := "isolated"
		if command == "CELL_PREPARE" {
			state = "spawned"
		}
		remote := &Remote{UUID: fmt.Sprintf("%032x", 0xabc000+h.seq), Generation: uint64(h.seq),
			CgroupID: uint64(4200 + h.seq), Profile: fields["profile"], State: state,
			ExpiresAt: time.Now().Unix() + int64(ttl), PID: 200 + h.seq}
		h.last = remote
		return "OK", fmt.Sprintf("uuid=%s\x1fgeneration=%d\x1fcgroup_id=%d\x1fcgroup_path=/sys/fs/cgroup/vgt-cells/parser-%s\x1fpid=%d\x1fexpires_at=%d\x1fsandbox=true\x1fnetns=true",
			remote.UUID, remote.Generation, remote.CgroupID, remote.UUID, remote.PID, remote.ExpiresAt), nil
	case "CELL_LIST":
		cell := h.last
		if cell == nil {
			return "OK", "count=0\n", nil
		}
		row := fmt.Sprintf("uuid=%s\x1fgeneration=%d\x1fcgroup_id=%d\x1fprofile=%s\x1fstate=%s\x1fexpires_at=%d\x1fpid=%d\x1fexport_size=0",
			cell.UUID, cell.Generation, cell.CgroupID, cell.Profile, cell.State, cell.ExpiresAt, cell.PID)
		return "OK", "count=1\n" + row + "\n", nil
	case "CELL_START":
		fields := simpleFields(payload)
		if h.last == nil || h.last.UUID != fields["uuid"] {
			return "ERR", "code=unknown-cell", nil
		}
		h.last.State = "isolated"
		return "OK", "state=isolated", nil
	case "CELL_FREEZE":
		return "OK", "state=applied", nil
	case "CELL_UNFREEZE":
		return "OK", "state=deleted", nil
	case "CELL_BURN":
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
		body := fmt.Sprintf("size=%d\x1fsha256=%s\x1ftype=file", len(h.export), hex.EncodeToString(sum[:]))
		fdCount := 1
		switch h.exportFDMode {
		case "zero":
			fdCount = 0
		case "two":
			fdCount = 2
		}
		fds := make([]int, 0, fdCount)
		for index := 0; index < fdCount; index++ {
			file, err := os.CreateTemp(h.dir, "export-*")
			if err != nil {
				return "ERR", "code=internal", nil
			}
			_, _ = file.Write(h.export)
			path := file.Name()
			_ = file.Close()
			fd, err := syscall.Open(path, syscall.O_RDONLY, 0)
			if err != nil {
				return "ERR", "code=internal", nil
			}
			fds = append(fds, fd)
		}
		return "OK", body, fds
	case "CELL_HEALTH":
		abi := h.healthABI
		if abi == "" {
			abi = ABI
		}
		return "OK", fmt.Sprintf("state=ok\x1factive_cells=1\x1fburned_total=0\x1flast_error=-\x1fstarted_at=%d\x1fabi=%s", h.startedAt, abi), nil
	}
	return "ERR", "code=unknown-command", nil
}
