//go:build !linux

// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"fmt"
	"net"
)

type PeerCredentials struct {
	PID int32
	UID uint32
	GID uint32
}

func PeerCredentialsFromConn(net.Conn) (PeerCredentials, error) {
	return PeerCredentials{}, fmt.Errorf("%w: peer credentials unsupported on this platform", ErrL7Unauthorized)
}
