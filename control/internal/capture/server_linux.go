//go:build linux

// STATUS: DIAMANT VGT SUPREME
package capture

// Linux helper server: validated socket path, symlink-safe socket setup with
// mode 0660, SO_PEERCRED peer check, 4-connection cap, bounded request parsing
// and the two streaming sessions. The capture/connector callbacks come from the
// injected Runtime; this file knows neither flowguard nor workerguard.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// captureOpener and procExitRunner are the narrow callback shapes the server
// consumes from Runtime.
type captureOpener func(Config) (PacketSource, error)
type procExitRunner func(ctx context.Context, onReady func(), emit func(ExitRecord)) error

// Serve runs the helper accept loop on socketPath until ctx is cancelled. It
// refuses an unclean/relative path, a missing or symlinked socket directory, a
// non-socket or symlink at the socket path, and creates the socket with mode
// 0660 after removing a stale socket. Every accepted peer must pass VerifyPeer;
// at most MaxConns sessions run concurrently, further connections receive a
// closed "connection limit reached" ack.
func Serve(ctx context.Context, socketPath string, rt Runtime, onListening func()) error {
	if !ValidSocketPath(socketPath) {
		return errors.New("capture helper socket path must be clean and absolute")
	}
	dir := filepath.Dir(socketPath)
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("capture helper socket directory %q is missing or invalid", dir)
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return fmt.Errorf("refusing to replace non-socket or symlink path %q", socketPath)
		}
		if rmErr := os.Remove(socketPath); rmErr != nil {
			return fmt.Errorf("remove stale capture helper socket: %w", rmErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("listen capture helper socket: %w", err)
	}
	defer func() {
		_ = listener.Close()
		_ = os.Remove(socketPath)
	}()
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return fmt.Errorf("chmod capture helper socket: %w", err)
	}
	if onListening != nil {
		onListening()
	}
	log.Printf("capture helper listening on %s (mode=0660, uid=%d)", socketPath, os.Getuid())

	sem := make(chan struct{}, MaxConns)
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		_ = listener.Close()
	}()

	for {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			if ctx.Err() != nil {
				break
			}
			var netErr net.Error
			if errors.As(acceptErr, &netErr) && netErr.Temporary() {
				time.Sleep(50 * time.Millisecond)
				continue
			}
			return acceptErr
		}
		if peerErr := VerifyPeer(conn); peerErr != nil {
			log.Printf("capture helper refused peer: %v", peerErr)
			_ = conn.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = writeHelperJSONLine(conn, Ack{OK: false, Error: "capture helper connection limit reached"})
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { <-sem }()
			defer c.Close()
			handleCaptureHelperConn(ctx, c, rt.OpenCapture, rt.RunProcConnector)
		}(conn)
	}
	wg.Wait()
	return nil
}

// handleCaptureHelperConn reads and validates exactly one bounded request line
// under AckTimeout, then streams the selected session until the peer closes,
// sends unexpected extra bytes, or ctx is cancelled.
func handleCaptureHelperConn(ctx context.Context, conn net.Conn, openCapture captureOpener, runProc procExitRunner) {
	_ = conn.SetReadDeadline(time.Now().Add(AckTimeout))
	reader := bufio.NewReader(io.LimitReader(conn, MaxRequestBytes+1))
	line, err := reader.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: "invalid request read"})
		return
	}
	if len(line) == 0 || len(line) > MaxRequestBytes {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: "request empty or oversized"})
		return
	}
	var req Request
	decoder := json.NewDecoder(bufio.NewReader(io.NewSectionReader(bytesReaderAt(line), 0, int64(len(line)))))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: "malformed JSON request"})
		return
	}
	if err := ValidateRequest(&req); err != nil {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: err.Error()})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// Detect peer close or unexpected extra client writes immediately.
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		cancel()
	}()

	switch req.Op {
	case "capture":
		streamCaptureSession(connCtx, conn, req, openCapture)
	case "proc_exit":
		streamProcExitSession(connCtx, conn, runProc)
	}
}

type bytesReaderAt []byte

func (b bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(b)) {
		return 0, io.EOF
	}
	n := copy(p, b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// streamCaptureSession opens the injected capture source, acknowledges, and
// streams bounded packet frames until the source ends or the session is
// cancelled. ErrTimeout from the source is an idle poll and keeps the session.
func streamCaptureSession(ctx context.Context, conn net.Conn, req Request, openCapture captureOpener) {
	source, err := openCapture(Config{
		Interfaces:      req.Interfaces,
		Ports:           req.Ports,
		MaxPayloadBytes: req.MaxPayloadBytes,
	})
	if err != nil {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: err.Error()})
		return
	}
	defer source.Close()
	if err := writeHelperJSONLine(conn, Ack{OK: true}); err != nil {
		return
	}
	for {
		if ctx.Err() != nil {
			return
		}
		packet, readErr := source.Read()
		if readErr != nil {
			if errors.Is(readErr, ErrTimeout) {
				continue
			}
			return
		}
		if err := writeHelperJSONLine(conn, wirePacketFromPacket(packet)); err != nil {
			return
		}
	}
}

// streamProcExitSession runs the injected proc-connector source. The ack is
// written exactly once from onReady; exit records emitted before the ack are
// dropped. A run failure before the ack becomes a closed error ack.
func streamProcExitSession(ctx context.Context, conn net.Conn, runProc procExitRunner) {
	var writeMu sync.Mutex
	acked := false
	err := runProc(ctx, func() {
		writeMu.Lock()
		defer writeMu.Unlock()
		if !acked {
			acked = true
			_ = writeHelperJSONLine(conn, Ack{OK: true})
		}
	}, func(record ExitRecord) {
		writeMu.Lock()
		defer writeMu.Unlock()
		if !acked {
			return
		}
		_ = writeHelperJSONLine(conn, wireExitFromRecord(record))
	})
	writeMu.Lock()
	wasAcked := acked
	writeMu.Unlock()
	if !wasAcked && err != nil && ctx.Err() == nil {
		_ = writeHelperJSONLine(conn, Ack{OK: false, Error: err.Error()})
	}
}
