// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3B compatibility facade for control/internal/capture.
//
// The capture-helper wire contract, unprivileged client and Linux server moved
// into the Layer-3 package internal/capture. This file keeps every historical
// package-main name available for main.go, tls_sensor.go,
// worker_guard_sources.go and the frozen capture_helper_test.go. It contains no
// wire, bound, path, peer or session logic: aliases and thin wrappers map the
// historical flowguard.CaptureConfig / flowguard.Packet / workerguard.ExitRecord
// and the flowguard/workerguard sentinel identities onto the neutral internal
// types, and select between the helper and the local in-process fallback (the
// composition-root policy). The Linux-only server registration and runtime
// wiring live in capture_helper_compat_linux.go.

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/visiongaiatechnology/gedefense/control/internal/capture"
	"github.com/visiongaiatechnology/gedefense/control/internal/flowguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/workerguard"
)

// Constant aliases keep the historical package-main wire names. The single
// source of truth is internal/capture.
const (
	defaultCaptureHelperSocket = capture.DefaultHelperSocket
	captureHelperSocketEnv     = capture.HelperSocketEnv
	captureHelperMaxReqBytes   = capture.MaxRequestBytes
	captureHelperMaxLineBytes  = capture.MaxLineBytes
	captureHelperDialTimeout   = capture.DialTimeout
	captureHelperAckTimeout    = capture.AckTimeout
	captureHelperReadTimeout   = capture.ReadTimeout
	maxCaptureHelperConns      = capture.MaxConns
	captureHelperWriteBudget   = capture.WriteBudget
)

// Wire DTO aliases: field layout and JSON tags are those of internal/capture.
type (
	captureHelperRequest = capture.Request
	captureHelperAck     = capture.Ack
	captureHelperPacket  = capture.WirePacket
	captureHelperExit    = capture.WireExit
)

// packetSource abstracts local AF_PACKET capture and the Unix-socket helper
// stream behind the same minimal Read/Close contract (historical root view).
type packetSource interface {
	Read() (flowguard.Packet, error)
	Close() error
}

// captureHelperSocketPath resolves the helper Unix socket path. An empty env
// uses the canonical systemd runtime socket.
func captureHelperSocketPath() string {
	return capture.HelperSocketPath()
}

// validHelperSocketPath reports whether raw is a clean, absolute socket path.
func validHelperSocketPath(raw string) bool {
	return capture.ValidSocketPath(raw)
}

// helperSocketPresent reports whether socketPath is an existing Unix socket.
func helperSocketPresent(socketPath string) bool {
	return capture.SocketPresent(socketPath)
}

// validateCaptureHelperRequest checks the closed operation vocabulary and the
// request bounds (delegates to internal/capture).
func validateCaptureHelperRequest(req *captureHelperRequest) error {
	return capture.ValidateRequest(req)
}

// openPacketSource prefers the dedicated capture helper socket when present so
// gedefense-control needs zero capabilities; otherwise it falls back to direct
// AF_PACKET (e.g. direct root execution or local tests). The fallback is wired
// through flowguard.OpenCapture in this root adapter.
func openPacketSource(ctx context.Context, cfg flowguard.CaptureConfig) (packetSource, error) {
	socketPath := captureHelperSocketPath()
	if helperSocketPresent(socketPath) {
		return openCaptureHelperStream(ctx, socketPath, cfg)
	}
	local, err := flowguard.OpenCapture(cfg)
	if err != nil {
		return nil, fmt.Errorf("%w (capture helper socket %s absent)", err, socketPath)
	}
	return local, nil
}

// runProcExitSource prefers the dedicated capture helper for CN_PROC netlink
// events when present and falls back to in-process RunProcConnector otherwise.
func runProcExitSource(ctx context.Context, onReady func(), emit func(workerguard.ExitRecord)) error {
	socketPath := captureHelperSocketPath()
	if helperSocketPresent(socketPath) {
		return runProcExitHelperStream(ctx, socketPath, onReady, emit)
	}
	return workerguard.RunProcConnector(ctx, onReady, emit)
}

// captureHelperClient is the historical package-main view of the helper packet
// stream. It wraps the extracted capture.Client and maps packets and sentinels
// back to the historical flowguard types.
type captureHelperClient struct {
	inner *capture.Client
}

// Read returns the next flowguard.Packet; an idle read maps to
// flowguard.ErrTimeout and a closed/invalid client to flowguard.ErrUnsupported.
func (c *captureHelperClient) Read() (flowguard.Packet, error) {
	if c == nil || c.inner == nil {
		return flowguard.Packet{}, flowguard.ErrUnsupported
	}
	pkt, err := c.inner.Read()
	if err != nil {
		switch {
		case errors.Is(err, capture.ErrTimeout):
			return flowguard.Packet{}, flowguard.ErrTimeout
		case errors.Is(err, capture.ErrUnsupported):
			return flowguard.Packet{}, flowguard.ErrUnsupported
		}
		return flowguard.Packet{}, err
	}
	return toFlowguardPacket(pkt), nil
}

// Close closes the underlying helper stream (idempotent).
func (c *captureHelperClient) Close() error {
	if c == nil || c.inner == nil {
		return nil
	}
	return c.inner.Close()
}

// dialCaptureHelper validates the socket path, sends one request line and waits
// for the ack; errors keep the historical flowguard.ErrUnsupported identity
// (and the internal capture.ErrUnsupported identity).
func dialCaptureHelper(ctx context.Context, socketPath string, req captureHelperRequest) (net.Conn, *bufio.Reader, error) {
	conn, reader, err := capture.Dial(ctx, socketPath, req)
	return conn, reader, mapCaptureError(err)
}

// openCaptureHelperStream normalizes the historical flowguard scope, requests a
// "capture" stream and returns the historical packetSource view.
func openCaptureHelperStream(ctx context.Context, socketPath string, cfg flowguard.CaptureConfig) (packetSource, error) {
	client, err := capture.OpenStream(ctx, socketPath, toCaptureConfig(cfg))
	if err != nil {
		return nil, mapCaptureError(err)
	}
	return &captureHelperClient{inner: client}, nil
}

// runProcExitHelperStream opens the helper proc-exit stream, maps exit records
// onto workerguard.ExitRecord and keeps the historical
// workerguard.ErrProcConnectorUnsupported identity on dial/stream failures.
func runProcExitHelperStream(ctx context.Context, socketPath string, onReady func(), emit func(workerguard.ExitRecord)) error {
	err := capture.RunProcExitHelperStream(ctx, socketPath, onReady, func(record capture.ExitRecord) {
		emit(toFlowguardExitRecord(record))
	})
	return mapCaptureError(err)
}

// ---- neutral <-> historical type mapping (field copies only) ---------------

// toCaptureConfig maps the historical flowguard capture scope onto the neutral
// capture.Config.
func toCaptureConfig(cfg flowguard.CaptureConfig) capture.Config {
	return capture.Config{
		Interfaces:      cfg.Interfaces,
		Ports:           cfg.Ports,
		MaxPayloadBytes: cfg.MaxPayloadBytes,
	}
}

// toFlowguardConfig maps a neutral capture.Config back onto
// flowguard.CaptureConfig.
func toFlowguardConfig(cfg capture.Config) flowguard.CaptureConfig {
	return flowguard.CaptureConfig{
		Interfaces:      cfg.Interfaces,
		Ports:           cfg.Ports,
		MaxPayloadBytes: cfg.MaxPayloadBytes,
	}
}

// toCapturePacket maps a historical flowguard.Packet onto capture.Packet.
func toCapturePacket(pkt flowguard.Packet) capture.Packet {
	return capture.Packet{
		Peer:     pkt.Peer,
		PeerPort: pkt.PeerPort,
		Port:     pkt.Port,
		Payload:  pkt.Payload,
		UDP:      pkt.UDP,
		At:       pkt.At,
	}
}

// toFlowguardPacket maps a neutral capture.Packet back onto flowguard.Packet.
func toFlowguardPacket(pkt capture.Packet) flowguard.Packet {
	return flowguard.Packet{
		Peer:     pkt.Peer,
		PeerPort: pkt.PeerPort,
		Port:     pkt.Port,
		Payload:  pkt.Payload,
		UDP:      pkt.UDP,
		At:       pkt.At,
	}
}

// toCaptureExitRecord maps a workerguard.ExitRecord onto capture.ExitRecord.
func toCaptureExitRecord(record workerguard.ExitRecord) capture.ExitRecord {
	return capture.ExitRecord{
		PID:      record.PID,
		Signal:   record.Signal,
		ExitCode: record.ExitCode,
		At:       record.At,
	}
}

// toFlowguardExitRecord maps a neutral capture.ExitRecord back onto
// workerguard.ExitRecord.
func toFlowguardExitRecord(record capture.ExitRecord) workerguard.ExitRecord {
	return workerguard.ExitRecord{
		PID:      record.PID,
		Signal:   record.Signal,
		ExitCode: record.ExitCode,
		At:       record.At,
	}
}

// ---- sentinel identity mapping ---------------------------------------------

// captureCompatError keeps the internal error message while letting errors.Is
// match the historical root sentinel. Unwrap exposes both identities.
type captureCompatError struct {
	err    error
	target error
}

func (e *captureCompatError) Error() string { return e.err.Error() }

func (e *captureCompatError) Unwrap() []error { return []error{e.err, e.target} }

// mapCaptureError maps the neutral capture sentinels onto the historical
// flowguard/workerguard sentinels without changing the error text. Errors that
// already carry the historical identity are returned unchanged.
func mapCaptureError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, capture.ErrTimeout):
		if errors.Is(err, flowguard.ErrTimeout) {
			return err
		}
		return &captureCompatError{err: err, target: flowguard.ErrTimeout}
	case errors.Is(err, capture.ErrUnsupported):
		if errors.Is(err, flowguard.ErrUnsupported) {
			return err
		}
		return &captureCompatError{err: err, target: flowguard.ErrUnsupported}
	case errors.Is(err, capture.ErrProcConnectorUnsupported):
		if errors.Is(err, workerguard.ErrProcConnectorUnsupported) {
			return err
		}
		return &captureCompatError{err: err, target: workerguard.ErrProcConnectorUnsupported}
	}
	return err
}

// mapToCaptureError maps the historical flowguard sentinels from an injected
// root packet source onto the neutral capture sentinels the extracted server
// checks (ErrTimeout keeps a capture session alive, ErrUnsupported ends it).
func mapToCaptureError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, flowguard.ErrTimeout):
		return capture.ErrTimeout
	case errors.Is(err, flowguard.ErrUnsupported):
		return capture.ErrUnsupported
	}
	return err
}
