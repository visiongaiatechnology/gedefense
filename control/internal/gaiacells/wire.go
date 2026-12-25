// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package gaiacells

// Authenticated Gaia Cells v1 wire protocol: fixed request/response envelopes,
// bounded framing, peer credentials (SO_PEERCRED, UID 0) and constant-time MAC
// comparison. The shared primitives come from internal/coreipc; their semantics
// are byte-identical to the historical root wrappers.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

type cellWireRequest struct {
	Version   string `json:"version"`
	Timestamp int64  `json:"timestamp"`
	Nonce     string `json:"nonce"`
	Command   string `json:"command"`
	Payload   string `json:"payload"`
	MAC       string `json:"mac"`
}

type cellWireResponse struct {
	Version string `json:"version"`
	Nonce   string `json:"nonce"`
	Status  string `json:"status"`
	Payload string `json:"payload"`
	MAC     string `json:"mac"`
}

func (a *Adapter) commandLocked(command string, payload, destination any) error {
	if len(command) < 3 || len(command) > 32 {
		return errors.New("Gaia Cells command is invalid")
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if len(payloadJSON) > 16<<10 {
		return errors.New("Gaia Cells payload exceeds boundary")
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	nonce, err := coreipc.RandomNonce()
	if err != nil {
		return err
	}
	timestamp := a.now().Unix()
	timestampText := strconv.FormatInt(timestamp, 10)
	request := cellWireRequest{
		Version: cellProtocol, Timestamp: timestamp, Nonce: nonce,
		Command: command, Payload: encodedPayload,
	}
	request.MAC = coreipc.CoreMAC(
		a.key, request.Version, timestampText, request.Nonce,
		request.Command, request.Payload,
	)
	message, err := json.Marshal(request)
	if err != nil || len(message) > cellMaxMessageBytes {
		return errors.New("Gaia Cells request encoding failed")
	}
	timeout := time.Duration(a.cfg.RequestTimeoutMillis) * time.Millisecond
	connection, err := a.dial(a.cfg.Socket, timeout)
	if err != nil {
		return err
	}
	defer connection.Close()
	if err := a.verifyPeer(connection); err != nil {
		return err
	}
	if err := connection.SetDeadline(time.Now().Add(timeout)); err != nil {
		return err
	}
	if _, err := connection.Write(append(message, '\n')); err != nil {
		return err
	}
	reader := bufio.NewReaderSize(
		io.LimitReader(connection, cellMaxMessageBytes+1),
		cellMaxMessageBytes+1,
	)
	line, err := reader.ReadBytes('\n')
	if err != nil || len(line) > cellMaxMessageBytes {
		return errors.New("Gaia Cells response is malformed")
	}
	var response cellWireResponse
	decoder := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(line)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return errors.New("Gaia Cells response decoding failed")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("Gaia Cells response contains trailing data")
	}
	if response.Version != cellProtocol || response.Nonce != nonce ||
		(response.Status != "OK" && response.Status != "ERR") {
		return errors.New("Gaia Cells response header is invalid")
	}
	wantMAC := coreipc.CoreMAC(
		a.key, response.Version, response.Nonce, response.Status, response.Payload,
	)
	got, gotErr := hex.DecodeString(response.MAC)
	want, wantErr := hex.DecodeString(wantMAC)
	if gotErr != nil || wantErr != nil || !constantTimeBytesEqual(got, want) {
		return errors.New("Gaia Cells response authentication failed")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(response.Payload)
	if err != nil || len(decoded) > 32<<10 {
		return errors.New("Gaia Cells response payload is invalid")
	}
	if response.Status != "OK" {
		return errors.New("Gaia Cells runtime rejected the typed request")
	}
	payloadDecoder := json.NewDecoder(bytes.NewReader(decoded))
	payloadDecoder.DisallowUnknownFields()
	if err := payloadDecoder.Decode(destination); err != nil {
		return errors.New("Gaia Cells response payload decoding failed")
	}
	if err := payloadDecoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("Gaia Cells response payload contains trailing data")
	}
	return nil
}

func verifyGaiaCellsPeer(connection net.Conn) error {
	unixConnection, ok := connection.(*net.UnixConn)
	if !ok {
		return errors.New("Gaia Cells transport is not an AF_UNIX connection")
	}
	raw, err := unixConnection.SyscallConn()
	if err != nil {
		return err
	}
	var credential *syscall.Ucred
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		credential, socketErr = syscall.GetsockoptUcred(
			int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED,
		)
	}); err != nil {
		return err
	}
	if socketErr != nil {
		return socketErr
	}
	if credential == nil || credential.Uid != cellRuntimeRootUID {
		return errors.New("Gaia Cells peer credential was rejected")
	}
	return nil
}

func constantTimeBytesEqual(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}
