// STATUS: DIAMANT VGT SUPREME
package coreipc

import (
	"bufio"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type QuarantineIdentity struct {
	Size          uint64 `json:"size"`
	Mode          uint32 `json:"mode"`
	UID           uint32 `json:"uid"`
	GID           uint32 `json:"gid"`
	Device        uint64 `json:"device"`
	Inode         uint64 `json:"inode"`
	ModifiedNanos int64  `json:"modified_nanos"`
	SHA256        string `json:"sha256"`
}

func (identity QuarantineIdentity) protocolToken() (string, error) {
	if err := validateQuarantineIdentity(identity); err != nil {
		return "", err
	}
	return fmt.Sprintf(
		"v1:%d:%d:%d:%d:%d:%d:%d:%s",
		identity.Size,
		identity.Mode,
		identity.UID,
		identity.GID,
		identity.Device,
		identity.Inode,
		identity.ModifiedNanos,
		identity.SHA256,
	), nil
}

// ProtocolToken renders the canonical v1 quarantine identity token. The
// historical unexported helper stays internal; the root wire test uses this
// exported entry point until Welle 3/5 moves the quarantine domain types.
func (identity QuarantineIdentity) ProtocolToken() (string, error) {
	return identity.protocolToken()
}

func parseQuarantineIdentity(value string) (QuarantineIdentity, error) {
	fields := strings.Split(value, ":")
	if len(fields) != 9 || fields[0] != "v1" {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine identity")
	}
	parseUint := func(index, bits int) (uint64, error) {
		return strconv.ParseUint(fields[index], 10, bits)
	}
	size, err := parseUint(1, 64)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine size")
	}
	mode, err := parseUint(2, 32)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine mode")
	}
	uid, err := parseUint(3, 32)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine uid")
	}
	gid, err := parseUint(4, 32)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine gid")
	}
	device, err := parseUint(5, 64)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine device")
	}
	inode, err := parseUint(6, 64)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine inode")
	}
	modifiedNanos, err := strconv.ParseInt(fields[7], 10, 64)
	if err != nil {
		return QuarantineIdentity{}, errors.New("core returned an invalid quarantine timestamp")
	}
	identity := QuarantineIdentity{
		Size: size, Mode: uint32(mode), UID: uint32(uid), GID: uint32(gid),
		Device: device, Inode: inode, ModifiedNanos: modifiedNanos,
		SHA256: fields[8],
	}
	if err := validateQuarantineIdentity(identity); err != nil {
		return QuarantineIdentity{}, err
	}
	return identity, nil
}

func validateQuarantineIdentity(identity QuarantineIdentity) error {
	if identity.Size > 256<<20 || identity.Mode > 0o7777 ||
		len(identity.SHA256) != sha256.Size*2 {
		return errors.New("quarantine identity violates typed bounds")
	}
	digest, err := hex.DecodeString(identity.SHA256)
	if err != nil || len(digest) != sha256.Size {
		return errors.New("quarantine identity digest is invalid")
	}
	return nil
}

func validQuarantineObjectID(value string) bool {
	if len(value) != 19 || !strings.HasPrefix(value, "QV-") {
		return false
	}
	for _, character := range value[3:] {
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

func quarantinePathToken(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path ||
		len(path) == 0 || len(path) > 2048 || strings.ContainsRune(path, '\x00') {
		return "", errors.New("quarantine path is invalid")
	}
	token := base64.RawURLEncoding.EncodeToString([]byte(path))
	if !protocolFieldValid(token) {
		return "", errors.New("quarantine path token exceeds protocol bounds")
	}
	return token, nil
}

// ScanMalware asks the privileged core to scan one path through the malware
// scanner. validatePath is the caller-owned quarantine path policy: the root
// adapter passes the immutable built-in boundary (never an operator relaxation).
func ScanMalware(c *Client, path string, validatePath func(string) error) (MalwareScanResult, error) {
	if validatePath == nil {
		return MalwareScanResult{}, errors.New("malware scan path validator is unavailable")
	}
	if err := validatePath(path); err != nil {
		return MalwareScanResult{}, errors.New("malware scan path is outside the permitted boundary")
	}
	token, err := quarantinePathToken(path)
	if err != nil {
		return MalwareScanResult{}, err
	}
	value, err := c.command("MALWARE_SCAN", token)
	if err != nil {
		return MalwareScanResult{}, err
	}
	return parseMalwareScanResult(value)
}

// MalwareScan asks the privileged core to scan one path. The immutable built-in
// quarantine path boundary is injected by the composition root; a missing
// validator fails closed before any transport activity.
func (c *Client) MalwareScan(path string) (MalwareScanResult, error) {
	if c == nil || c.quarantinePathValidator == nil {
		return MalwareScanResult{}, errors.New("malware scan path is outside the permitted boundary")
	}
	return ScanMalware(c, path, c.quarantinePathValidator)
}

func (c *Client) QuarantineInspect(path string) (QuarantineIdentity, error) {
	token, err := quarantinePathToken(path)
	if err != nil {
		return QuarantineIdentity{}, err
	}
	value, err := c.command("QUARANTINE_INSPECT", token)
	if err != nil {
		return QuarantineIdentity{}, err
	}
	return parseQuarantineIdentity(value)
}

func (c *Client) QuarantineApply(
	path, objectID string,
	identity QuarantineIdentity,
) error {
	token, err := quarantinePathToken(path)
	if err != nil {
		return err
	}
	if !validQuarantineObjectID(objectID) {
		return errors.New("quarantine object ID is invalid")
	}
	identityToken, err := identity.protocolToken()
	if err != nil {
		return err
	}
	state, err := c.command("QUARANTINE_APPLY", token, objectID, identityToken)
	if err != nil {
		return err
	}
	return verifyQuarantineIdentityResponse(state, identity)
}

func (c *Client) QuarantineVerify(
	objectID string,
	identity QuarantineIdentity,
) error {
	if !validQuarantineObjectID(objectID) {
		return errors.New("quarantine object ID is invalid")
	}
	identityToken, err := identity.protocolToken()
	if err != nil {
		return err
	}
	state, err := c.command("QUARANTINE_VERIFY", objectID, identityToken)
	if err != nil {
		return err
	}
	if state != "verified" {
		return errors.New("core returned an invalid quarantine verification state")
	}
	return nil
}

func (c *Client) QuarantineRestore(
	path, objectID string,
	identity QuarantineIdentity,
) error {
	token, err := quarantinePathToken(path)
	if err != nil {
		return err
	}
	if !validQuarantineObjectID(objectID) {
		return errors.New("quarantine object ID is invalid")
	}
	identityToken, err := identity.protocolToken()
	if err != nil {
		return err
	}
	state, err := c.command("QUARANTINE_RESTORE", token, objectID, identityToken)
	if err != nil {
		return err
	}
	if state != "restored" {
		return errors.New("core returned an invalid quarantine restore state")
	}
	return nil
}

func verifyQuarantineIdentityResponse(
	value string,
	expected QuarantineIdentity,
) error {
	actual, err := parseQuarantineIdentity(value)
	if err != nil {
		return err
	}
	expectedToken, err := expected.protocolToken()
	if err != nil {
		return err
	}
	actualToken, err := actual.protocolToken()
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(actualToken), []byte(expectedToken)) {
		return errors.New("core returned a mismatched quarantine identity")
	}
	return nil
}

// UserMalwareScanWithValidator runs the bounded user-scanner protocol for a path
// after the caller-owned quarantine path validator accepted it. The root
// adapter passes validateQuarantinePathBuiltin; nil fails closed.
func UserMalwareScanWithValidator(socketPath, path string, timeout time.Duration, validatePath func(string) error) (MalwareScanResult, error) {
	if socketPath != "/run/gedefense-scan/scan.sock" || timeout < time.Second || timeout > time.Minute {
		return MalwareScanResult{}, errors.New("user malware scan endpoint rejected")
	}
	if validatePath == nil {
		return MalwareScanResult{}, errors.New("user malware scan path rejected")
	}
	if err := validatePath(path); err != nil {
		return MalwareScanResult{}, errors.New("user malware scan path rejected")
	}
	token, err := quarantinePathToken(path)
	if err != nil {
		return MalwareScanResult{}, err
	}
	connection, err := net.DialTimeout("unix", socketPath, timeout)
	if err != nil {
		return MalwareScanResult{}, err
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return MalwareScanResult{}, err
	}
	if _, err := io.WriteString(connection, "VGTSCAN1 "+token+"\n"); err != nil {
		return MalwareScanResult{}, err
	}
	if unixConnection, ok := connection.(*net.UnixConn); ok {
		if err := unixConnection.CloseWrite(); err != nil {
			return MalwareScanResult{}, err
		}
	}
	reader := bufio.NewReaderSize(io.LimitReader(connection, maxCoreResponseBytes+1), maxCoreResponseBytes+1)
	response, err := reader.ReadString('\n')
	if err != nil || len(response) > maxCoreResponseBytes {
		return MalwareScanResult{}, errors.New("user malware scan response rejected")
	}
	response = strings.TrimSpace(response)
	encoded, ok := strings.CutPrefix(response, "OK ")
	if !ok {
		return MalwareScanResult{}, errors.New("user malware scan was rejected")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(decoded) > 2048 {
		return MalwareScanResult{}, errors.New("user malware scan response encoding rejected")
	}
	return parseMalwareScanResult(string(decoded))
}
