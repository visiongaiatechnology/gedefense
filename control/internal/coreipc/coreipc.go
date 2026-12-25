// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// maxCoreResponseBytes bounds one authenticated VGT4 response line. V6.2
	// raises the StyX flow batch to 64 records / 16 KiB payload, so the old 4 KiB
	// line bound would truncate and reject every full burst batch. The value stays
	// a hard, bounded ceiling for every command family.
	maxCoreResponseBytes = 64 << 10
	// maxCoreResponsePayloadBytes mirrors MAX_RESPONSE_BYTES (24 KiB) in
	// rust/gedefense-core/src/main.rs before base64url encoding.
	maxCoreResponsePayloadBytes           = 24 << 10
	maxCoreIngressEventsPerResponse       = 12
	cellLSMDenyNonUnixSocket        uint8 = 1
)

type Client struct {
	socket string
	// timeoutNanos is read on every command, so it is held in an atomic rather
	// than behind a mutex on the IPC hot path. The administrable System namespace
	// can retune it without a restart.
	timeoutNanos atomic.Int64
	peerPID      atomic.Int64
	key          []byte
	// Domain validators injected once by the composition root (NewCoreClient).
	// Keeping them as callbacks avoids upward imports from Layer 2a into the
	// policy/domain packages; a nil validator fails closed in every caller.
	quarantinePathValidator func(string) error
	hardeningStateValidator func(string) bool
	titanPathCanonicalizer  func(string) (string, error)
}

func protocolFieldValid(v string) bool {
	return v != "" && len(v) <= 3072 && !strings.ContainsAny(v, " \t\r\n\x00\x1f")
}

func randomNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

// deadline returns the active command deadline.
func (c *Client) deadline() time.Duration {
	value := time.Duration(c.timeoutNanos.Load())
	if value <= 0 {
		return 2 * time.Second
	}
	return value
}

func (c *Client) command(parts ...string) (string, error) {
	if len(parts) == 0 || len(parts) > 16 {
		return "", errors.New("invalid core command arity")
	}
	for _, p := range parts {
		if !protocolFieldValid(p) {
			return "", errors.New("invalid core protocol field")
		}
	}
	nonce, err := randomNonce()
	if err != nil {
		return "", err
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	requestFields := append([]string{coreProtocol, stamp, nonce}, parts...)
	mac := coreIPCMAC(c.key, requestFields...)

	conn, err := net.DialTimeout("unix", c.socket, c.deadline())
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if unixConn, ok := conn.(*net.UnixConn); ok {
		if rawConn, rawErr := unixConn.SyscallConn(); rawErr == nil {
			_ = rawConn.Control(func(fd uintptr) {
				if ucred, uerr := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); uerr == nil && ucred.Pid > 0 {
					c.peerPID.Store(int64(ucred.Pid))
				}
			})
		}
	}
	if err := conn.SetDeadline(time.Now().Add(c.deadline())); err != nil {
		return "", fmt.Errorf("core IPC deadline configuration failed: %w", err)
	}
	line := strings.Join(append(requestFields, mac), " ") + "\n"
	if len(line) > 4096 {
		return "", errors.New("core request exceeds protocol limit")
	}
	if _, err = conn.Write([]byte(line)); err != nil {
		return "", err
	}
	responseReader := bufio.NewReaderSize(io.LimitReader(conn, maxCoreResponseBytes+1), maxCoreResponseBytes+1)
	response, err := responseReader.ReadString('\n')
	if err != nil {
		// A VGT3 core rejects the VGT4 tag and closes the connection without an
		// answer. Classify this observable signature honestly instead of surfacing
		// a bare EOF; the caller never falls back to the legacy verifier.
		if response == "" && errors.Is(err, io.EOF) {
			return "", &coreIPCUnansweredError{detail: "the core closed the connection without an authenticated VGT4 response"}
		}
		return "", err
	}
	return parseCoreResponse(response, nonce, c.key)
}

// parseCoreResponse authenticates and decodes one VGT4 response line. Parsing is
// strict and ordered: framing, tag, nonce and MAC width are checked before any
// cryptographic comparison, and the comparison itself is constant time. A VGT3
// response tag or tag shape is reported as a protocol mismatch, never verified
// with the retired SHA-256 scheme.
func parseCoreResponse(response, nonce string, key []byte) (string, error) {
	if len(response) > maxCoreResponseBytes || !strings.HasSuffix(response, "\n") {
		return "", errors.New("core response exceeds protocol limit or is unterminated")
	}
	fields := strings.Fields(strings.TrimSpace(response))
	if len(fields) != 5 {
		return "", errors.New("invalid authenticated core response")
	}
	if fields[0] != coreProtocol+"R" {
		if fields[0] == coreProtocolLegacy+"R" {
			return "", errCoreIPCProtocolMismatch
		}
		return "", errors.New("invalid authenticated core response")
	}
	if fields[1] != nonce {
		return "", errors.New("invalid authenticated core response")
	}
	status, encoded, gotMAC := fields[2], fields[3], fields[4]
	if len(gotMAC) != coreIPCMACHexLen {
		return "", errCoreIPCMACLength
	}
	wantMAC := coreIPCMAC(key, fields[0], fields[1], status, encoded)
	gotBytes, err1 := hex.DecodeString(gotMAC)
	wantBytes, err2 := hex.DecodeString(wantMAC)
	if err1 != nil || err2 != nil || len(gotBytes) != coreIPCMACBytes || !hmac.Equal(gotBytes, wantBytes) {
		return "", errors.New("core response authentication failed")
	}
	payload, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(payload) > maxCoreResponsePayloadBytes {
		return "", errors.New("invalid core response payload")
	}
	message := string(payload)
	if status != "OK" {
		if message == "" {
			message = "request rejected"
		}
		return "", errors.New("core rejected command: " + message)
	}
	return message, nil
}

func (c *Client) ClearBlocklist() error {
	state, err := c.command("CLEAR_BLOCKLIST")
	if err != nil {
		return err
	}
	if state != "cleared" {
		return fmt.Errorf("core returned unexpected blocklist clear state %q", state)
	}
	return nil
}
func (c *Client) VerifyBlocklistEmpty() error {
	state, err := c.command("VERIFY_EMPTY")
	if err != nil {
		return err
	}
	if state != "empty" {
		return fmt.Errorf("core returned unexpected blocklist state %q", state)
	}
	return nil
}

func (c *Client) ExecEvents() ([]CoreExecEvent, error) {
	response, err := c.command("EXEC_EVENTS")
	if err != nil {
		return nil, err
	}
	return parseCoreExecEvents(response)
}

func (c *Client) EgressEvents() ([]CoreEgressDropEvent, error) {
	response, err := c.command("EGRESS_EVENTS")
	if err != nil {
		return nil, err
	}
	return parseCoreEgressDropEvents(response)
}

func (c *Client) CellPolicyEpoch() (string, error) {
	response, err := c.command("CELL_POLICY_EPOCH")
	if err != nil {
		return "", err
	}
	decoded, decodeErr := hex.DecodeString(response)
	if decodeErr != nil || len(decoded) != 16 || len(response) != 32 {
		return "", errors.New("core returned an invalid Cell policy epoch")
	}
	return response, nil
}

func (c *Client) CellPolicySet(cgroupID uint64, flags uint8) error {
	if cgroupID == 0 || flags != cellLSMDenyNonUnixSocket {
		return errors.New("Cell LSM policy identity or flags are invalid")
	}
	response, err := c.command("CELL_POLICY_SET", strconv.FormatUint(cgroupID, 10), strconv.FormatUint(uint64(flags), 10))
	if err != nil {
		return err
	}
	if response != "applied" {
		return errors.New("core returned an invalid Cell policy state")
	}
	return nil
}

func (c *Client) CellPolicyDelete(cgroupID uint64) error {
	if cgroupID == 0 {
		return errors.New("Cell LSM policy identity is invalid")
	}
	response, err := c.command("CELL_POLICY_DEL", strconv.FormatUint(cgroupID, 10))
	if err != nil {
		return err
	}
	if response != "deleted" {
		return errors.New("core returned an invalid Cell policy deletion state")
	}
	return nil
}

func (c *Client) CellLSMEvents() ([]CoreCellLSMDenyEvent, error) {
	response, err := c.command("CELL_LSM_EVENTS")
	if err != nil {
		return nil, err
	}
	return parseCoreCellLSMDenyEvents(response)
}

type CoreMalwareStatus struct {
	State     string
	Failures  uint64
	Dropped   uint64
	LastError string
}

func (c *Client) MalwareEvents() (CoreMalwareEventBatch, error) {
	response, err := c.command("MALWARE_EVENTS")
	if err != nil {
		return CoreMalwareEventBatch{}, err
	}
	return parseCoreMalwareEvents(response)
}

func (c *Client) MalwareStatus() (CoreMalwareStatus, error) {
	response, err := c.command("MALWARE_STATUS")
	if err != nil {
		return CoreMalwareStatus{}, err
	}
	return parseCoreMalwareStatus(response)
}

func parseCoreMalwareStatus(response string) (CoreMalwareStatus, error) {
	if len(response) == 0 || len(response) > 1024 {
		return CoreMalwareStatus{}, errors.New("core returned an invalid malware status length")
	}
	parts := strings.Split(response, "|")
	if len(parts) != 4 {
		return CoreMalwareStatus{}, errors.New("core returned a malformed malware status")
	}
	kv := make(map[string]string, 4)
	for _, part := range parts {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return CoreMalwareStatus{}, errors.New("core returned a malformed malware status field")
		}
		kv[k] = v
	}
	switch kv["state"] {
	case "starting", "online", "degraded":
	default:
		return CoreMalwareStatus{}, errors.New("core returned an unknown malware status state")
	}
	failures, err := strconv.ParseUint(kv["failures"], 10, 64)
	if err != nil {
		return CoreMalwareStatus{}, errors.New("core returned invalid malware failure count")
	}
	dropped, err := strconv.ParseUint(kv["dropped"], 10, 64)
	if err != nil {
		return CoreMalwareStatus{}, errors.New("core returned invalid malware dropped count")
	}
	errBytes, err := hex.DecodeString(kv["error"])
	if err != nil || len(errBytes) > 256 {
		return CoreMalwareStatus{}, errors.New("core returned invalid malware error string")
	}
	return CoreMalwareStatus{
		State:     kv["state"],
		Failures:  failures,
		Dropped:   dropped,
		LastError: string(errBytes),
	}, nil
}
