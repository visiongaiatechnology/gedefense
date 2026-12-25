//go:build linux

// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3B root adapter (Linux): the historical captureOpener / procExitRunner
// callback shapes are adapted onto capture.Runtime, and the helper subcommand
// wires flowguard.OpenCapture, workerguard.RunProcConnector and sdNotify as the
// injected Layer-3 runtime.

import (
	"context"
	"errors"
	"syscall"

	"github.com/visiongaiatechnology/gedefense/control/internal/capture"
	"github.com/visiongaiatechnology/gedefense/control/internal/flowguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/workerguard"
)

// captureOpener and procExitRunner are the historical package-main callback
// shapes used by capture_helper_test.go; the adapter maps them to the neutral
// capture types.
type captureOpener func(flowguard.CaptureConfig) (packetSource, error)
type procExitRunner func(ctx context.Context, onReady func(), emit func(workerguard.ExitRecord)) error

// rootPacketSource adapts an injected historical packetSource (flowguard.Packet)
// to the neutral capture.PacketSource consumed by the extracted server. There is
// no logic here beyond the type and sentinel mapping.
type rootPacketSource struct {
	inner packetSource
}

// Read maps one flowguard.Packet onto capture.Packet and maps the historical
// flowguard sentinel identities onto the neutral capture sentinels.
func (s *rootPacketSource) Read() (capture.Packet, error) {
	if s == nil || s.inner == nil {
		return capture.Packet{}, capture.ErrUnsupported
	}
	pkt, err := s.inner.Read()
	if err != nil {
		return capture.Packet{}, mapToCaptureError(err)
	}
	return toCapturePacket(pkt), nil
}

// Close closes the injected packet source.
func (s *rootPacketSource) Close() error {
	if s == nil || s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

// openLocalCapture is the real flowguard producer for the helper runtime, mapped
// onto the neutral capture.PacketSource.
func openLocalCapture(cfg capture.Config) (capture.PacketSource, error) {
	source, err := flowguard.OpenCapture(toFlowguardConfig(cfg))
	if err != nil {
		return nil, err
	}
	return &rootPacketSource{inner: source}, nil
}

// runCaptureHelper runs the isolated Linux capture helper until SIGTERM/SIGINT.
// The runtime callbacks are the real root Layer-3 producers plus sdNotify; the
// signal handling, socket setup, peer check and wire sessions live in
// internal/capture.
func runCaptureHelper(socketPath string) error {
	return capture.Run(socketPath, capture.Runtime{
		OpenCapture: openLocalCapture,
		RunProcConnector: func(ctx context.Context, onReady func(), emit func(capture.ExitRecord)) error {
			return workerguard.RunProcConnector(ctx, onReady, func(record workerguard.ExitRecord) {
				emit(toCaptureExitRecord(record))
			})
		},
		Notify: sdNotify,
	})
}

// serveCaptureHelper keeps the historical test/caller signature and delegates to
// capture.Serve with the historical callbacks mapped onto capture.Runtime.
func serveCaptureHelper(ctx context.Context, socketPath string, openCapture captureOpener, runProc procExitRunner, onListening func()) error {
	runtime := capture.Runtime{
		OpenCapture: func(cfg capture.Config) (capture.PacketSource, error) {
			if openCapture == nil {
				return nil, errors.New("capture helper: no capture opener configured")
			}
			source, err := openCapture(toFlowguardConfig(cfg))
			if err != nil {
				return nil, err
			}
			return &rootPacketSource{inner: source}, nil
		},
		RunProcConnector: func(pctx context.Context, onReady func(), emit func(capture.ExitRecord)) error {
			if runProc == nil {
				return errors.New("capture helper: no proc-exit runner configured")
			}
			return runProc(pctx, onReady, func(record workerguard.ExitRecord) {
				emit(toCaptureExitRecord(record))
			})
		},
	}
	return capture.Serve(ctx, socketPath, runtime, onListening)
}

// verifyCaptureHelperPeerCredentials keeps the historical test helper name; the
// SO_PEERCRED peer allowlist logic is capture.VerifyPeerCredentials.
func verifyCaptureHelperPeerCredentials(cred syscall.Ucred, selfUID uint32, selfPID int32, controlUID uint32, hasControlUID bool) error {
	return capture.VerifyPeerCredentials(cred, selfUID, selfPID, controlUID, hasControlUID)
}
