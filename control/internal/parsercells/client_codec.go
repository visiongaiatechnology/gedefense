package parsercells

// STATUS: DIAMANT VGT SUPREME
// Code extracted from control package main (Welle 3A: internal/parsercells).
//
// POINT 2 / P2-T3: VGTGC2 command codec - bounded, all-or-nothing payload parsing.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// Capabilities negotiates the helper's ABI and hard ceilings. An unsupported
// ABI is a runtime-unavailable capability fact, not a protocol violation.
func (c *Client) Capabilities() (Capabilities, error) {
	raw, fd, err := c.request("CELL_CAPABILITIES", nil)
	if err != nil {
		return Capabilities{}, err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return Capabilities{}, ProtocolError("unexpected descriptor on a capabilities answer")
	}
	fields, wayland, err := ParseCapabilitiesPayload(raw)
	if err != nil {
		return Capabilities{}, err
	}
	if fields[0] != ABI {
		return Capabilities{}, fmt.Errorf("%w: unsupported helper abi", ErrRuntimeUnavailable)
	}
	sandbox, err := boolField(fields, 1)
	if err != nil {
		return Capabilities{}, err
	}
	profiles, err := ProfileList(fields[2])
	if err != nil {
		return Capabilities{}, err
	}
	concurrent, err := intField(fields, 3, MaxConcurrentCap)
	if err != nil {
		return Capabilities{}, err
	}
	inputBytes, err := intField(fields, 4, MaxInputBytesCap)
	if err != nil {
		return Capabilities{}, err
	}
	exportBytes, err := intField(fields, 5, MaxExportBytesCap)
	if err != nil {
		return Capabilities{}, err
	}
	ttlMax, err := intField(fields, 6, MaxTTLSeconds)
	if err != nil {
		return Capabilities{}, err
	}
	if fields[7] != "active" && fields[7] != "inactive" {
		return Capabilities{}, ProtocolError("invalid bpf_lsm capability value")
	}
	return Capabilities{ABI: ABI, Sandbox: sandbox, Profiles: profiles,
		MaxConcurrent: concurrent, InputBytes: int64(inputBytes), ExportBytes: int64(exportBytes),
		TTLMax: ttlMax, BPFLSM: fields[7] == "active", Wayland: wayland}, nil
}

// ParseCapabilitiesPayload accepts the documented eight fields plus an optional
// additive `wayland` capability, so a future helper can advertise display
// support without breaking this client. A missing field is the phase-1 fact
// false.
func ParseCapabilitiesPayload(raw []byte) ([]string, bool, error) {
	fields, err := ParsePayload(raw, "abi", "sandbox", "profiles", "max_concurrent", "input_bytes", "export_bytes", "ttl_max", "bpf_lsm")
	if err == nil {
		return fields, false, nil
	}
	extended, extendedErr := ParsePayload(raw, "abi", "sandbox", "profiles", "max_concurrent", "input_bytes", "export_bytes", "ttl_max", "bpf_lsm", "wayland")
	if extendedErr != nil {
		return nil, false, err
	}
	switch extended[8] {
	case "false":
		return extended[:8], false, nil
	case "true":
		return extended[:8], true, nil
	}
	return nil, false, ProtocolError("invalid wayland capability value")
}

// Create sends the legacy CELL_CREATE command.
func (c *Client) Create(req CreateRequest) (CreateResult, error) {
	return c.createWithCommand(CommandCreate, req)
}

// createWithCommand is shared by the legacy CELL_CREATE and the FIND-001
// CELL_PREPARE command (same bounded payload/reply shape, different state).
func (c *Client) createWithCommand(command string, req CreateRequest) (CreateResult, error) {
	maxRSS, maxPIDs := req.MaxRSSBytes, req.MaxPIDs
	if maxRSS <= 0 {
		maxRSS = CreateMaxRSSBytes
	}
	if maxPIDs <= 0 {
		maxPIDs = CreateMaxPIDs
	}
	raw, fd, err := c.request(command, []string{
		"profile=" + req.Profile, "input_token=" + req.InputToken, "input_sha256=" + req.InputSHA256,
		"input_size=" + strconv.FormatInt(req.InputSize, 10), "ttl_seconds=" + strconv.Itoa(req.TTLSeconds),
		"max_rss_bytes=" + strconv.FormatInt(maxRSS, 10), "max_pids=" + strconv.Itoa(maxPIDs),
	})
	if err != nil {
		return CreateResult{}, err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return CreateResult{}, ProtocolError("unexpected descriptor on a create answer")
	}
	fields, err := ParsePayload(raw, "uuid", "generation", "cgroup_id", "cgroup_path", "pid", "expires_at", "sandbox", "netns")
	if err != nil {
		return CreateResult{}, err
	}
	result := CreateResult{CgroupPath: fields[3]}
	if result.UUID, err = hexField(fields, 0, 32); err != nil {
		return CreateResult{}, err
	}
	var generation uint64
	if generation, err = uintField(fields, 1, 1<<32); err != nil || generation == 0 {
		return CreateResult{}, ProtocolError("invalid cell generation")
	}
	result.Generation = generation
	var cgroupID uint64
	if cgroupID, err = uintField(fields, 2, 1<<63); err != nil || cgroupID == 0 {
		return CreateResult{}, ProtocolError("invalid cgroup id")
	}
	result.CgroupID = cgroupID
	if len(result.CgroupPath) > 256 || !strings.HasPrefix(result.CgroupPath, "/") {
		return CreateResult{}, ProtocolError("invalid cgroup path")
	}
	pid, err := intField(fields, 4, 1<<22)
	if err != nil || pid <= 0 {
		return CreateResult{}, ProtocolError("invalid cell pid")
	}
	result.PID = pid
	expiresAt, err := intField(fields, 5, 1<<62)
	if err != nil || expiresAt <= 0 {
		return CreateResult{}, ProtocolError("invalid cell expiry")
	}
	result.ExpiresAt = int64(expiresAt)
	if result.Sandbox, err = boolField(fields, 6); err != nil {
		return CreateResult{}, err
	}
	if result.NetNS, err = boolField(fields, 7); err != nil {
		return CreateResult{}, err
	}
	return result, nil
}

// List returns the bounded CELL_LIST rows.
func (c *Client) List() ([]Remote, error) {
	raw, fd, err := c.request("CELL_LIST", nil)
	if err != nil {
		return nil, err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return nil, ProtocolError("unexpected descriptor on a list answer")
	}
	return ParseList(raw)
}

// Freeze acknowledges the idempotent CELL_FREEZE command.
func (c *Client) Freeze(uuid string, generation, cgroupID uint64) error {
	return c.cellStateCommand("CELL_FREEZE", "applied", uuid, generation, cgroupID)
}

// Unfreeze acknowledges the idempotent CELL_UNFREEZE command.
func (c *Client) Unfreeze(uuid string, generation, cgroupID uint64) error {
	return c.cellStateCommand("CELL_UNFREEZE", "deleted", uuid, generation, cgroupID)
}

func (c *Client) cellStateCommand(command, expected, uuid string, generation, cgroupID uint64) error {
	raw, fd, err := c.request(command, []string{"uuid=" + uuid, "generation=" + strconv.FormatUint(generation, 10), "cgroup_id=" + strconv.FormatUint(cgroupID, 10)})
	if err != nil {
		return err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return ProtocolError("unexpected descriptor on a state answer")
	}
	fields, err := ParsePayload(raw, "state")
	if err != nil {
		return err
	}
	if fields[0] != expected {
		return ProtocolError("unexpected idempotent state answer")
	}
	return nil
}

// Burn sends the idempotent CELL_BURN command and requires the helper's
// burned-attestation plus a bounded export digest.
func (c *Client) Burn(uuid string, generation, cgroupID uint64, evidenceID, reason string) (BurnResult, error) {
	raw, fd, err := c.request("CELL_BURN", []string{
		"uuid=" + uuid, "generation=" + strconv.FormatUint(generation, 10),
		"cgroup_id=" + strconv.FormatUint(cgroupID, 10),
		"evidence_id=" + Token(evidenceID), "reason=" + Token(reason),
	})
	if err != nil {
		return BurnResult{}, err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return BurnResult{}, ProtocolError("unexpected descriptor on a burn answer")
	}
	fields, err := ParsePayload(raw, "burned", "export_size", "export_sha256")
	if err != nil {
		return BurnResult{}, err
	}
	burned, err := boolField(fields, 0)
	if err != nil || !burned {
		return BurnResult{}, &Error{Code: "burn-failed"}
	}
	size, err := intField(fields, 1, MaxExportBytesCap)
	if err != nil {
		return BurnResult{}, err
	}
	sha := fields[2]
	if size > 0 {
		if sha, err = hexField(fields, 2, 64); err != nil {
			return BurnResult{}, err
		}
	} else if sha != "-" && len(sha) != 64 {
		return BurnResult{}, ProtocolError("invalid export digest")
	}
	return BurnResult{Burned: true, ExportSize: int64(size), ExportSHA: sha}, nil
}

// ExportRead receives the sealed export descriptor via SCM_RIGHTS and verifies
// its metadata, regular-file type and exact size before handing it to the
// caller. The caller owns the returned descriptor.
func (c *Client) ExportRead(uuid string, generation uint64, maxBytes int64) (*os.File, ExportMeta, error) {
	raw, fd, err := c.request(CommandExportRead, []string{"uuid=" + uuid, "generation=" + strconv.FormatUint(generation, 10)})
	fail := func(meta ExportMeta, failure error) (*os.File, ExportMeta, error) {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
		return nil, meta, failure
	}
	if err != nil {
		return nil, ExportMeta{}, err
	}
	if fd < 0 {
		return fail(ExportMeta{}, ProtocolError("export answer carries no descriptor"))
	}
	fields, err := ParsePayload(raw, "size", "sha256", "type")
	if err != nil {
		return fail(ExportMeta{}, err)
	}
	size, err := intField(fields, 0, MaxExportBytesCap)
	if err != nil {
		return fail(ExportMeta{}, err)
	}
	if maxBytes > 0 && int64(size) > maxBytes {
		return fail(ExportMeta{}, ProtocolError("export exceeds the configured export bound"))
	}
	sha, err := hexField(fields, 1, 64)
	if err != nil {
		return fail(ExportMeta{}, err)
	}
	if fields[2] != "file" && fields[2] != "memfd" {
		return fail(ExportMeta{}, ProtocolError("unsupported export type"))
	}
	var stat syscall.Stat_t
	if err := syscall.Fstat(fd, &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fail(ExportMeta{}, ProtocolError("export descriptor is not a regular file"))
	}
	if stat.Size < 0 || stat.Size != int64(size) {
		return fail(ExportMeta{}, ProtocolError("export size does not match the descriptor"))
	}
	return os.NewFile(uintptr(fd), "parser-cell-export"), ExportMeta{Size: int64(size), SHA256: sha, Kind: fields[2]}, nil
}

// Health returns the bounded helper health answer and rejects an unsupported
// ABI as runtime-unavailable.
func (c *Client) Health() (Health, error) {
	raw, fd, err := c.request("CELL_HEALTH", nil)
	if err != nil {
		return Health{}, err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return Health{}, ProtocolError("unexpected descriptor on a health answer")
	}
	fields, err := ParsePayload(raw, "state", "active_cells", "burned_total", "last_error", "started_at", "abi")
	if err != nil {
		return Health{}, err
	}
	if fields[5] != ABI {
		return Health{}, fmt.Errorf("%w: unsupported helper abi", ErrRuntimeUnavailable)
	}
	if !StateValid(fields[0]) {
		return Health{}, ProtocolError("invalid helper state")
	}
	active, err := intField(fields, 1, MaxListCells)
	if err != nil {
		return Health{}, err
	}
	burned, err := uintField(fields, 2, 1<<62)
	if err != nil {
		return Health{}, err
	}
	started, err := intField(fields, 4, 1<<62)
	if err != nil {
		return Health{}, err
	}
	return Health{State: fields[0], ActiveCells: active, BurnedTotal: burned, LastError: fields[3], StartedAt: int64(started), ABI: fields[5]}, nil
}

// Prepare is the FIND-001 phase 1: create the cell cgroup, spawn PID 1 behind
// the barrier and attach it. The parser is not forked yet.
func (c *Client) Prepare(req CreateRequest) (CreateResult, error) {
	return c.createWithCommand(CommandPrepare, req)
}

// Start is the FIND-001 phase 2: release the parser barrier after the host
// policies were applied and require the helper's verified isolated answer.
func (c *Client) Start(uuid string, generation, cgroupID uint64) error {
	raw, fd, err := c.request(CommandStart, []string{
		"uuid=" + uuid, "generation=" + strconv.FormatUint(generation, 10),
		"cgroup_id=" + strconv.FormatUint(cgroupID, 10),
	})
	if err != nil {
		return err
	}
	if fd >= 0 {
		_ = syscall.Close(fd)
		return ProtocolError("unexpected descriptor on a start answer")
	}
	fields, err := ParsePayload(raw, "state")
	if err != nil {
		return err
	}
	if fields[0] != "isolated" {
		return ProtocolError("helper did not attest the verified isolated state")
	}
	return nil
}

// CommandValid reports whether command belongs to the closed VGTGC2 command
// set this client may send.
func CommandValid(command string) bool {
	switch command {
	case "CELL_CAPABILITIES", CommandCreate, CommandPrepare,
		CommandStart, "CELL_LIST", "CELL_FREEZE", "CELL_UNFREEZE", "CELL_BURN",
		CommandExportRead, "CELL_HEALTH":
		return true
	}
	return false
}
