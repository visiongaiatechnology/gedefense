//go:build linux

// STATUS: DIAMANT VGT SUPREME
package capture

// Run is the helper subcommand entrypoint: SIGTERM/SIGINT cancel the accept
// loop, and the injected Notify callback receives the systemd READY datagram
// once the socket is listening. The root adapter wires the real capture and
// proc-connector callbacks into Runtime before calling Run.

import (
	"context"
	"os/signal"
	"syscall"
)

// Run serves the capture helper on socketPath until SIGTERM or SIGINT.
func Run(socketPath string, rt Runtime) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	return Serve(ctx, socketPath, rt, func() {
		if rt.Notify != nil {
			_ = rt.Notify(ReadyMessage)
		}
	})
}
