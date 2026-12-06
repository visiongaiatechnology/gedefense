package main

// Fake VGTGC2 helper command responses split out of the large round-trip test
// file so both audit-fix test files stay within the line budget.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (h *parserCellFakeHelper) commandResponse(command, payload string) (string, string, []int) {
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
		fields := parserCellFakeFields(payload)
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
		fields := parserCellFakeFields(payload)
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
		fields := parserCellFakeFields(payload)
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
