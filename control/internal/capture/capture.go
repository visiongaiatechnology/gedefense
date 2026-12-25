// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
//
// Package capture is the read-only capture-helper protocol core (Welle 3B).
// It owns the bounded newline-delimited JSON wire contract, the unprivileged
// client (packet stream and proc-exit stream), the Linux helper server, the
// socket-path validation, the 0660 socket creation and the SO_PEERCRED peer
// check.
//
// The helper process (`gedefense-capture-helper.service`, running
// `gedefense-control --capture-helper`) holds the two network capabilities
// (`CAP_NET_RAW`, `CAP_NET_ADMIN`) and `AF_PACKET` in an isolated sandbox with
// `IPAddressDeny=any`, no AF_INET/AF_INET6, and no access to secrets or state.
// The control plane (`gedefense-control.service`) holds zero Linux capabilities
// and consumes strictly read-only bounded telemetry records over a 0660,
// SO_PEERCRED-verified Unix socket.
//
// Layer 3 package: it imports only the standard library, knows no Layer-3 peer
// and no root package. The three former root/peer dependencies are inverted
// through Runtime callbacks and neutral types:
//
//   - flowguard.OpenCapture        -> Runtime.OpenCapture(Config) (PacketSource, error)
//   - workerguard.RunProcConnector -> Runtime.RunProcConnector(ctx, onReady, emit)
//   - root sdNotify                -> Runtime.Notify(message)
//
// The root compatibility adapter (`control/capture_helper_compat*.go`) maps
// `flowguard.CaptureConfig`/`flowguard.Packet` and `workerguard.ExitRecord`
// onto the neutral Config, Packet and ExitRecord defined here, maps the
// sentinel errors and supplies the real callbacks.
package capture

import (
	"context"
	"errors"
	"time"
)

const (
	// DefaultHelperSocket is the canonical systemd runtime socket path.
	DefaultHelperSocket = "/run/vgt-gedefense-capture/capture.sock"
	// HelperSocketEnv overrides the helper socket path when it holds a clean,
	// absolute path; an empty or invalid value falls back to DefaultHelperSocket.
	HelperSocketEnv = "GEDEFENSE_CAPTURE_HELPER_SOCKET"

	// MaxRequestBytes bounds one newline-terminated helper request line.
	MaxRequestBytes = 4096
	// MaxLineBytes bounds one newline-delimited helper response or stream line.
	MaxLineBytes = 16 << 10
	// MaxConns is the maximum number of concurrently served helper connections.
	MaxConns = 4

	// DialTimeout bounds the Unix-socket dial.
	DialTimeout = 2 * time.Second
	// AckTimeout bounds the capture request write and the wait for the first ack.
	AckTimeout = 5 * time.Second
	// ReadTimeout is the per-read poll interval of a stream client; an idle read
	// returns ErrTimeout without latching the client.
	ReadTimeout = 500 * time.Millisecond
	// WriteBudget bounds one newline-delimited helper write.
	WriteBudget = 5 * time.Second

	// MaxInterfaces is the maximum number of capture interfaces per request.
	MaxInterfaces = 8
	// MaxPorts is the maximum number of capture ports per request.
	MaxPorts = 8
	// MinPayloadBytes and MaxPayloadBytes bound the configurable capture payload.
	MinPayloadBytes = 512
	MaxPayloadBytes = 2048
	// DefaultPayloadBytes is the documented fallback capture payload bound.
	DefaultPayloadBytes = 1536

	// ReadyMessage is the systemd READY notification emitted once listening.
	ReadyMessage = "READY=1\nSTATUS=GeDefense capture helper online"
)

// Sentinels mirror the error classes of the inverted Layer-3 producers. The root
// adapter maps their identity onto flowguard.ErrUnsupported, flowguard.ErrTimeout
// and workerguard.ErrProcConnectorUnsupported, so callers keep errors.Is-compatible
// behaviour without this package importing a peer.
var (
	// ErrUnsupported reports that the helper/capture path is unavailable. The
	// text mirrors flowguard.ErrUnsupported so the root error strings do not drift.
	ErrUnsupported = errors.New("flow sensor is only available on Linux")
	// ErrTimeout reports an idle capture read inside the poll interval.
	ErrTimeout = errors.New("capture poll timed out")
	// ErrProcConnectorUnsupported reports an unreachable proc-connector source.
	ErrProcConnectorUnsupported = errors.New("proc connector netlink source is unavailable")
)

// Config is the administrable capture scope requested from the helper. It is the
// neutral copy of flowguard.CaptureConfig.
type Config struct {
	Interfaces      []string
	Ports           []uint16
	MaxPayloadBytes int
}

// Normalize keeps the capture bounds inside the documented settings limits. It
// is the neutral copy of flowguard.CaptureConfig.Normalize; the helper client
// normalizes before sending so the request stays inside the validated scope.
func (in Config) Normalize() Config {
	out := in
	if len(out.Ports) == 0 {
		out.Ports = []uint16{443, 8443}
	}
	if len(out.Ports) > MaxPorts {
		out.Ports = out.Ports[:MaxPorts]
	}
	if out.MaxPayloadBytes < MinPayloadBytes || out.MaxPayloadBytes > MaxPayloadBytes {
		out.MaxPayloadBytes = DefaultPayloadBytes
	}
	if len(out.Interfaces) > MaxInterfaces {
		out.Interfaces = out.Interfaces[:MaxInterfaces]
	}
	return out
}

// Packet is one bounded handshake candidate delivered by the helper. It is the
// neutral copy of flowguard.Packet.
type Packet struct {
	Peer     string
	PeerPort uint16
	Port     uint16
	Payload  []byte
	UDP      bool
	At       time.Time
}

// ExitRecord is one process exit reported by the CN_PROC connector, either
// directly or through the helper. It is the neutral copy of
// workerguard.ExitRecord.
type ExitRecord struct {
	PID      int
	Signal   int
	ExitCode int
	At       time.Time
}

// PacketSource abstracts local AF_PACKET capture and the Unix-socket helper
// stream behind the same minimal Read/Close contract.
type PacketSource interface {
	Read() (Packet, error)
	Close() error
}

// Runtime is the injected set of Layer-3 dependencies of the helper. The root
// composition adapter decides whether the helper or the local in-process
// fallback is used and wires the real functions here; this package never
// imports flowguard, workerguard or the root package.
type Runtime struct {
	// OpenCapture opens the bounded capture source for one validated "capture"
	// request. Root wires flowguard.OpenCapture.
	OpenCapture func(Config) (PacketSource, error)
	// RunProcConnector runs the CN_PROC exit source for one validated "proc_exit"
	// request. Root wires workerguard.RunProcConnector.
	RunProcConnector func(ctx context.Context, onReady func(), emit func(ExitRecord)) error
	// Notify delivers the systemd READY datagram once the socket is listening.
	// Root wires sdNotify; nil disables the notification.
	Notify func(string) error
}
