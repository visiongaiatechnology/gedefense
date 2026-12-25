// STATUS: DIAMANT VGT SUPREME
package capture

import (
	"errors"
	"fmt"
	"strings"
)

// ValidateRequest checks the closed capture-helper request vocabulary and all
// numeric/interface bounds before any runtime callback is reached. It is the
// same contract the former root helper enforced.
func ValidateRequest(req *Request) error {
	if req == nil {
		return errors.New("empty capture helper request")
	}
	switch req.Op {
	case "proc_exit":
		if len(req.Interfaces) > 0 || len(req.Ports) > 0 || req.MaxPayloadBytes != 0 {
			return errors.New("proc_exit does not accept capture parameters")
		}
		return nil
	case "capture":
		if len(req.Interfaces) > MaxInterfaces {
			return errors.New("capture interfaces exceed 8 entries")
		}
		for _, iface := range req.Interfaces {
			if iface == "" || len(iface) > 15 || strings.ContainsAny(iface, "\x00\r\n/ \t") {
				return fmt.Errorf("invalid capture interface %q", iface)
			}
		}
		if len(req.Ports) == 0 || len(req.Ports) > MaxPorts {
			return errors.New("capture requires 1..8 ports")
		}
		for _, port := range req.Ports {
			if port == 0 {
				return errors.New("capture port must be non-zero")
			}
		}
		if req.MaxPayloadBytes < MinPayloadBytes || req.MaxPayloadBytes > MaxPayloadBytes {
			return errors.New("capture max_payload_bytes must be between 512 and 2048")
		}
		return nil
	default:
		return errors.New("unknown capture helper operation")
	}
}
