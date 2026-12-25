// STATUS: DIAMANT VGT SUPREME
//
// Package parsercells owns the ParserCells engine for the privileged
// gedefense-cell-helper: the VGT5 client, command codec and bounded wire-payload
// parser (extracted from package main in Welle 3A), plus the lifecycle manager,
// host-layer kernel enforcement and the periodic supervisor (moved out of the
// root composition package in Welle 3D-4 / S4e). The HTTP API, the TUF shadow
// helper and the compatibility facade stay in package main; the client core
// remains stdlib-only, while the engine reaches Layers 1-2 only through
// ports.go/aliases.go.
//
// The control plane is unprivileged (CapEff=0); every lifecycle action is one
// authenticated text request to the privileged helper over the Unix socket.
// Wire: fields separated by 0x1f, payload base64url (no padding), VGT5
// HMAC-SHA-512 tag over the exact bytes. A missing helper is a capability fact
// (ErrRuntimeUnavailable), never a mode to be papered over.
package parsercells

// POINT 2 / P2-T3: the VGTGC2 client for `gedefense-cell-helper` (§3), transport
// and framing layer. The command codec is in client_codec.go and the payload
// codec in client_payload.go.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// RequestMaxBytes is the hard bound for one authenticated request line.
	RequestMaxBytes = 8 << 10
	// ResponseMaxBytes is the hard bound for one response line and its decoded
	// payload; a larger frame is a protocol violation, never truncated.
	ResponseMaxBytes = 64 << 10
	// FrameTag is the request wire-version marker.
	FrameTag = "VGT5"
	// ResponseTag is the response wire-version marker.
	ResponseTag = "VGT5R"
	// MACDomainV2 is the versioned cross-language MAC domain; the tag inside the
	// frame is the wire-version marker, the domain separates this MAC from every
	// other HMAC in the platform.
	MACDomainV2 = "VGT-GEDEFENSE-CELL-MAC-V2\x00"
	// FieldSep separates payload fields; it is never allowed inside a field.
	FieldSep = "\x1f"
	// MaxFields bounds the number of fields in one payload.
	MaxFields = 24
	// MaxValueBytes bounds one payload value.
	MaxValueBytes = 4096
	// MaxListCells bounds one CELL_LIST answer.
	MaxListCells = 64
	// KeyBytes is the required length of the VGT5 shared key.
	KeyBytes = 32
	// IDBytes is the length of the fresh random request id (hex on the wire).
	IDBytes = 8
	// TimestampSkewSeconds is the +-30 s request timestamp window the helper
	// enforces; pinned here for tests and as part of the wire contract.
	TimestampSkewSeconds = 30
	// Command names accepted by CommandValid and sent by the client.
	CommandCreate     = "CELL_CREATE"
	CommandPrepare    = "CELL_PREPARE"
	CommandStart      = "CELL_START"
	CommandExportRead = "CELL_EXPORT_READ"
	// Bounded resource caps handed to the helper; the helper clamps them against
	// the package-managed profile (§4).
	CreateMaxRSSBytes int64 = 512 << 20
	CreateMaxPIDs           = 64

	// ABI is the only helper ABI this client speaks.
	ABI = "cell-runtime-v1"
	// The hard ceilings below mirror the settings/config layer because this
	// wire-client core is deliberately stdlib-only (no config/settings import),
	// so it can stay a small, standalone protocol package. A root contract test
	// (control/parser_cells_client_compat_test.go) locks both copies together,
	// so the client cannot silently drift from the settings validator.
	MaxConcurrentCap  = 16
	MaxInputBytesCap  = 8 << 20
	MaxExportBytesCap = 2 << 20
	MaxTTLSeconds     = 3600
	// MaxProfiles mirrors config.ParserCellsMaxProfiles.
	MaxProfiles = 16
	// MaxProfileIDBytes mirrors config.ParserCellsMaxProfileIDBytes.
	MaxProfileIDBytes = 64
	// ErrorMaxBytes mirrors settings.ParserCellsErrorMaxBytes; it bounds the
	// sanitised correlation token (burn reason / evidence id), not free text.
	ErrorMaxBytes = 240
)

var (
	// ErrRuntimeUnavailable is the capability-missing fact: no helper socket, an
	// unreadable key, an unreachable/restarting helper or an unsupported ABI.
	// Callers refuse a create with 503 and never claim a cell.
	ErrRuntimeUnavailable = errors.New("parser cell runtime unavailable")
	// ErrProtocol is a malformed or hostile frame/peer. It is never retried
	// silently as if the helper were merely absent.
	ErrProtocol = errors.New("parser cell protocol violation")
	// ErrPeer rejects a helper whose SO_PEERCRED uid is not the configured
	// privileged owner.
	ErrPeer = errors.New("parser cell helper peer rejected")
	// errorCodes is the closed §3 error set; a code outside it is a protocol
	// violation, not an operator-visible helper message.
	errorCodes = map[string]struct{}{
		"bad-request": {}, "bad-mac": {}, "stale": {}, "replay": {},
		"unknown-command": {}, "capability-missing": {}, "profile-unknown": {},
		"profile-invalid": {}, "input-invalid": {}, "input-missing": {},
		"sandbox-unavailable": {}, "cell-limit": {}, "unknown-cell": {},
		"stale-generation": {}, "export-missing": {}, "export-overflow": {},
		"burn-failed": {}, "internal": {},
	}
)

// Error is one helper ERR line. Only the closed code crosses the wire; the
// helper must not send internal paths and the client accepts none.
type Error struct{ Code string }

func (e *Error) Error() string {
	if e == nil {
		return "parser cell helper error"
	}
	return "parser cell helper rejected the request: " + e.Code
}

// ErrorCode maps err to the closed §3 code set: a helper *Error keeps its
// validated code, a capability-missing runtime fact is reported as such and
// everything else stays an opaque "internal".
func ErrorCode(err error) string {
	var helperErr *Error
	if errors.As(err, &helperErr) {
		return helperErr.Code
	}
	if errors.Is(err, ErrRuntimeUnavailable) {
		return "capability-missing"
	}
	return "internal"
}

// Capabilities is the negotiated CELL_CAPABILITIES answer (§3).
type Capabilities struct {
	ABI           string
	Sandbox       bool
	Profiles      []string
	MaxConcurrent int
	InputBytes    int64
	ExportBytes   int64
	TTLMax        int
	BPFLSM        bool
	// Wayland is an additive capability: the phase-1 helper does not advertise it,
	// so a missing field is an honest false (session-socket display is unsupported).
	Wayland bool
}

// CreateRequest carries only operator-chosen, bounded values. Binary, argv and
// environment come from the helper's root-owned profile table (§1.2).
type CreateRequest struct {
	Profile     string
	InputToken  string
	InputSHA256 string
	InputSize   int64
	TTLSeconds  int
	MaxRSSBytes int64
	MaxPIDs     int
}

// CreateResult is the helper's attestation of one spawned cell.
type CreateResult struct {
	UUID       string
	Generation uint64
	CgroupID   uint64
	CgroupPath string
	PID        int
	ExpiresAt  int64
	Sandbox    bool
	NetNS      bool
}

// Remote is one CELL_LIST row.
type Remote struct {
	UUID       string
	Generation uint64
	CgroupID   uint64
	Profile    string
	State      string
	ExpiresAt  int64
	PID        int
	ExportSize int64
}

// BurnResult is the idempotent CELL_BURN answer.
type BurnResult struct {
	Burned     bool
	ExportSize int64
	ExportSHA  string
}

// Health is the CELL_HEALTH answer.
type Health struct {
	State       string
	ActiveCells int
	BurnedTotal uint64
	LastError   string
	StartedAt   int64
	ABI         string
}

// ExportMeta is the wire-level CELL_EXPORT_READ answer metadata. The root
// settings projection ParserCellExportMeta adds the persisted Path, Scan and
// ImportedAt fields; this package deliberately stays independent of settings.
type ExportMeta struct {
	Size   int64
	SHA256 string
	Kind   string
}

// Transport is the complete helper surface the manager needs. It exists as an
// interface so the lifecycle contract is testable against a real Unix listener
// speaking the wire protocol (P2-T3 test plan §9.3).
type Transport interface {
	Capabilities() (Capabilities, error)
	Create(CreateRequest) (CreateResult, error)
	Prepare(CreateRequest) (CreateResult, error)
	Start(uuid string, generation, cgroupID uint64) error
	List() ([]Remote, error)
	Freeze(uuid string, generation, cgroupID uint64) error
	Unfreeze(uuid string, generation, cgroupID uint64) error
	Burn(uuid string, generation, cgroupID uint64, evidenceID, reason string) (BurnResult, error)
	ExportRead(uuid string, generation uint64, maxBytes int64) (*os.File, ExportMeta, error)
	Health() (Health, error)
}

// ClientConfig is the narrow bootstrap input the VGT5 client needs. Policy,
// staging roots and profile declarations stay in the root ParserCellsConfig and
// are intentionally not part of this package's dependency surface.
type ClientConfig struct {
	// Socket is the privileged helper's Unix listener path.
	Socket string
	// KeyPath is the 32-byte VGT5 key file (0640 root:gedefense; no world access,
	// regular file, not a symlink).
	KeyPath string
	// RequestTimeout bounds one request/response exchange; <= 0 selects 2500 ms.
	RequestTimeout time.Duration
	// PeerUID is the SO_PEERCRED uid the helper must present. The helper is a
	// root unit, so the shipped value is 0; a negative value disables the check
	// (local test rigs only, never production).
	PeerUID int
}

const defaultRequestTimeout = 2500 * time.Millisecond

// Client is the authenticated VGTGC2/VGT5 helper client. Concurrent requests are
// safe (per-request state is local and key/config are immutable); SetClock is a
// test hook and must not race a request.
type Client struct {
	path    string
	key     []byte
	timeout time.Duration
	peerUID int
	now     func() time.Time
}

// NewClient builds the client from the narrow bootstrap config only. A missing
// or unreadable key is runtime-unavailable; it must never stop the control
// plane from starting (§8).
func NewClient(cfg ClientConfig) (*Client, error) {
	if strings.TrimSpace(cfg.Socket) == "" {
		return nil, fmt.Errorf("%w: helper socket is not configured", ErrRuntimeUnavailable)
	}
	key, err := LoadKey(cfg.KeyPath)
	if err != nil {
		return nil, err
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = defaultRequestTimeout
	}
	return &Client{path: cfg.Socket, key: key, timeout: timeout, peerUID: cfg.PeerUID,
		now: func() time.Time { return time.Now() }}, nil
}

// SetClock replaces the time source used for the request timestamp. It exists
// for deterministic tests (the root compatibility client wires its historical
// `now` hook through this method); nil restores the wall clock.
func (c *Client) SetClock(now func() time.Time) {
	if c == nil {
		return
	}
	if now == nil {
		c.now = func() time.Time { return time.Now() }
		return
	}
	c.now = now
}

func (c *Client) currentTime() time.Time {
	if c.now == nil {
		return time.Now()
	}
	return c.now()
}

// LoadKey reads the 32-byte VGTGC2 key. The packaged mode is 0640 root:gedefense,
// so group read is allowed; world access is refused and the file must be
// regular and not a symlink.
func LoadKey(path string) ([]byte, error) {
	if strings.TrimSpace(path) == "" {
		return nil, fmt.Errorf("%w: helper key is not configured", ErrRuntimeUnavailable)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("%w: helper key: %v", ErrRuntimeUnavailable, err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: helper key must be a regular non-symlink file", ErrProtocol)
	}
	if info.Mode().Perm()&0o007 != 0 {
		return nil, fmt.Errorf("%w: helper key must not be world accessible", ErrProtocol)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: helper key: %v", ErrRuntimeUnavailable, err)
	}
	if len(data) != KeyBytes {
		return nil, fmt.Errorf("%w: helper key must contain exactly %d bytes", ErrProtocol, KeyBytes)
	}
	return data, nil
}

// request performs one authenticated round trip. Every request carries a fresh
// 64-bit random id, a current Unix timestamp and the command payload; the answer
// must echo the id, authenticate and carry no trailing data (replay/stray-answer
// defence). The caller owns a returned export descriptor and must close it.
func (c *Client) request(command string, fields []string) ([]byte, int, error) {
	if !CommandValid(command) {
		return nil, -1, ProtocolError("unknown command")
	}
	payload, err := BuildPayload(fields)
	if err != nil {
		return nil, -1, err
	}
	b64 := base64.RawURLEncoding.EncodeToString([]byte(payload))
	idBytes := make([]byte, IDBytes)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, -1, fmt.Errorf("parser cell request id: %w", err)
	}
	id := hex.EncodeToString(idBytes)
	ts := strconv.FormatInt(c.currentTime().Unix(), 10)
	macInput := strings.Join([]string{FrameTag, id, ts, command, b64}, FieldSep)
	line := macInput + FieldSep + hex.EncodeToString(MAC(c.key, macInput)) + "\n"
	if len(line) > RequestMaxBytes {
		return nil, -1, ProtocolError("request line exceeds the 8 KiB bound")
	}
	sock, err := c.dial()
	if err != nil {
		return nil, -1, err
	}
	defer syscall.Close(sock)
	response, fds, err := roundTrip(sock, []byte(line))
	if err != nil {
		closeFDs(fds)
		return nil, -1, err
	}
	if len(fds) > 1 {
		closeFDs(fds)
		return nil, -1, ProtocolError("answer carries more than one descriptor")
	}
	raw, err := ParseResponse(response, id, c.key)
	if err != nil {
		closeFDs(fds)
		return nil, -1, err
	}
	if len(fds) == 1 && command != CommandExportRead {
		closeFDs(fds)
		return nil, -1, ProtocolError("descriptor on a non-export answer")
	}
	fd := -1
	if len(fds) == 1 {
		fd = fds[0]
	}
	return raw, fd, nil
}
