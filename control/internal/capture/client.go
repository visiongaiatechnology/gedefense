// STATUS: DIAMANT VGT SUPREME
package capture

// Unprivileged capture-helper client: bounded request/ack dial, packet stream,
// proc-exit stream and the historical timeout semantics. The wire frames live in
// wire.go; the server lives in server_linux.go.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Client is one open helper stream. Read returns ErrTimeout on an idle poll
// (500 ms) and keeps the stream usable; Close is idempotent.
type Client struct {
	conn   net.Conn
	reader *bufio.Reader
	mu     sync.Mutex
	closed bool
}

// Dial validates the socket path, dials the helper with the bounded dial
// timeout, writes one request line under the ack budget and waits for the ack.
// A missing/refusing helper is reported as ErrUnsupported.
func Dial(ctx context.Context, socketPath string, req Request) (net.Conn, *bufio.Reader, error) {
	if !ValidSocketPath(socketPath) {
		return nil, nil, errors.New("invalid capture helper socket path")
	}
	dialer := &net.Dialer{Timeout: DialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: capture helper dial: %v", ErrUnsupported, err)
	}
	payload, err := json.Marshal(req)
	if err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	payload = append(payload, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(AckTimeout))
	_, writeErr := conn.Write(payload)
	reader := bufio.NewReaderSize(conn, 4096)
	line, readErr := readHelperLine(conn, reader, AckTimeout)
	if readErr == nil && len(line) > 0 {
		var ack Ack
		if err := json.Unmarshal(line, &ack); err != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("capture helper malformed ack: %w", err)
		}
		if !ack.OK {
			_ = conn.Close()
			if ack.Error == "" {
				ack.Error = "request rejected"
			}
			return nil, nil, fmt.Errorf("%w: capture helper: %s", ErrUnsupported, ack.Error)
		}
		if writeErr != nil {
			_ = conn.Close()
			return nil, nil, fmt.Errorf("capture helper request write: %w", writeErr)
		}
		_ = conn.SetDeadline(time.Time{})
		return conn, reader, nil
	}
	_ = conn.Close()
	if writeErr != nil {
		return nil, nil, fmt.Errorf("capture helper request write: %w", writeErr)
	}
	return nil, nil, fmt.Errorf("capture helper ack: %w", readErr)
}

// OpenStream normalizes the capture scope, requests a "capture" stream and
// returns the bounded packet client.
func OpenStream(ctx context.Context, socketPath string, cfg Config) (*Client, error) {
	normalized := cfg.Normalize()
	req := Request{
		Op:              "capture",
		Interfaces:      append([]string(nil), normalized.Interfaces...),
		Ports:           append([]uint16(nil), normalized.Ports...),
		MaxPayloadBytes: normalized.MaxPayloadBytes,
	}
	conn, reader, err := Dial(ctx, socketPath, req)
	if err != nil {
		return nil, err
	}
	return &Client{conn: conn, reader: reader}, nil
}

// Read decodes the next packet frame. An idle read timeout maps to ErrTimeout;
// malformed JSON, invalid base64 and an empty/oversized payload map to
// ErrTimeout as well (historical behaviour). A closed/invalid client reports
// ErrUnsupported.
func (c *Client) Read() (Packet, error) {
	if c == nil || c.conn == nil || c.reader == nil {
		return Packet{}, ErrUnsupported
	}
	line, err := readHelperLine(c.conn, c.reader, ReadTimeout)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return Packet{}, ErrTimeout
		}
		return Packet{}, err
	}
	var wire WirePacket
	if err := json.Unmarshal(line, &wire); err != nil {
		return Packet{}, ErrTimeout
	}
	return packetFromWire(wire)
}

// Close closes the underlying connection once; repeated calls are no-ops. A nil
// or partially constructed client is safe to close.
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		return conn.Close()
	}
	return nil
}

// RunProcExitHelperStream opens the "proc_exit" helper stream, invokes onReady
// once the helper acknowledged, and forwards every valid exit record to emit
// until the context is cancelled or the stream ends. A dial failure is reported
// as ErrProcConnectorUnsupported.
func RunProcExitHelperStream(ctx context.Context, socketPath string, onReady func(), emit func(ExitRecord)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	conn, reader, err := Dial(ctx, socketPath, Request{Op: "proc_exit"})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrProcConnectorUnsupported, err)
	}
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)
	if onReady != nil {
		onReady()
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line, readErr := readHelperLine(conn, reader, ReadTimeout)
		if readErr != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			var netErr net.Error
			if errors.As(readErr, &netErr) && netErr.Timeout() {
				continue
			}
			if errors.Is(readErr, io.EOF) {
				return errors.New("capture helper closed proc_exit stream")
			}
			return readErr
		}
		var wire WireExit
		if err := json.Unmarshal(line, &wire); err != nil {
			continue
		}
		record, ok := exitRecordFromWire(wire)
		if !ok {
			continue
		}
		emit(record)
	}
}
