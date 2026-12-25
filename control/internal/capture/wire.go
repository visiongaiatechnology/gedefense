// STATUS: DIAMANT VGT SUPREME
package capture

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"
)

// Request is one newline-delimited helper request. The op vocabulary is closed:
// "capture" (bounded packet stream) and "proc_exit" (CN_PROC exit stream).
type Request struct {
	Op              string   `json:"op"`
	Interfaces      []string `json:"interfaces,omitempty"`
	Ports           []uint16 `json:"ports,omitempty"`
	MaxPayloadBytes int      `json:"max_payload_bytes,omitempty"`
}

// Ack is the helper's first answer to a request: OK with the stream following,
// or a closed error text and an immediate close.
type Ack struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// WirePacket is the newline-delimited JSON packet frame. The payload is
// canonical base64 and is bounded to 1..2048 bytes by the client decoder.
type WirePacket struct {
	Peer       string    `json:"peer"`
	PeerPort   uint16    `json:"peer_port"`
	Port       uint16    `json:"port"`
	PayloadB64 string    `json:"payload_b64"`
	UDP        bool      `json:"udp,omitempty"`
	At         time.Time `json:"at"`
}

// WireExit is the newline-delimited JSON process-exit frame.
type WireExit struct {
	PID      int       `json:"pid"`
	Signal   int       `json:"signal"`
	ExitCode int       `json:"exit_code"`
	At       time.Time `json:"at"`
}

// wirePacketFromPacket encodes one bounded packet as its base64 JSON frame.
func wirePacketFromPacket(packet Packet) WirePacket {
	return WirePacket{
		Peer:       packet.Peer,
		PeerPort:   packet.PeerPort,
		Port:       packet.Port,
		PayloadB64: base64.StdEncoding.EncodeToString(packet.Payload),
		UDP:        packet.UDP,
		At:         packet.At,
	}
}

// packetFromWire decodes a WirePacket and enforces the 1..2048 byte payload
// bound. Malformed base64, an empty payload or an oversized payload is reported
// as ErrTimeout, exactly like the historical client (an unusable frame is
// treated like an idle poll so the caller keeps polling).
func packetFromWire(wire WirePacket) (Packet, error) {
	raw, err := base64.StdEncoding.DecodeString(wire.PayloadB64)
	if err != nil || len(raw) == 0 || len(raw) > MaxPayloadBytes {
		return Packet{}, ErrTimeout
	}
	return Packet{
		Peer:     wire.Peer,
		PeerPort: wire.PeerPort,
		Port:     wire.Port,
		Payload:  raw,
		UDP:      wire.UDP,
		At:       wire.At,
	}, nil
}

// wireExitFromRecord encodes one exit record as its JSON frame.
func wireExitFromRecord(record ExitRecord) WireExit {
	return WireExit{
		PID:      record.PID,
		Signal:   record.Signal,
		ExitCode: record.ExitCode,
		At:       record.At,
	}
}

// exitRecordFromWire converts a WireExit; PID <= 0 is not a process exit and is
// dropped by the caller.
func exitRecordFromWire(wire WireExit) (ExitRecord, bool) {
	if wire.PID <= 0 {
		return ExitRecord{}, false
	}
	return ExitRecord{
		PID:      wire.PID,
		Signal:   wire.Signal,
		ExitCode: wire.ExitCode,
		At:       wire.At,
	}, true
}

// readHelperLine reads one newline-delimited JSON line without latching errors
// across Read timeouts. The accumulated line (including a trailing partial line
// at EOF) is hard-bounded to MaxLineBytes.
func readHelperLine(conn net.Conn, reader *bufio.Reader, timeout time.Duration) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	var line []byte
	for {
		frag, err := reader.ReadSlice('\n')
		if len(frag) > 0 {
			if len(line)+len(frag) > MaxLineBytes {
				return nil, errors.New("capture helper line exceeds bound")
			}
			line = append(line, frag...)
		}
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(line) > 0 && errors.Is(err, io.EOF) {
			return line, nil
		}
		return nil, err
	}
}

// writeHelperJSONLine writes one JSON value plus newline under the per-write
// budget. It is used by the server for acks, packets and exit records.
func writeHelperJSONLine(conn net.Conn, value any) error {
	encoded, err := json.Marshal(value)
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(WriteBudget))
	_, err = conn.Write(encoded)
	return err
}
