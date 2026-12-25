//go:build linux

// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"fmt"
	"net"
	"syscall"
)

type PeerCredentials struct {
	PID int32
	UID uint32
	GID uint32
}

func PeerCredentialsFromConn(conn net.Conn) (PeerCredentials, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return PeerCredentials{}, fmt.Errorf("%w: non-unix connection", ErrL7Unauthorized)
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return PeerCredentials{}, fmt.Errorf("peer syscall handle: %w", err)
	}
	var cred *syscall.Ucred
	var socketErr error
	if controlErr := raw.Control(func(fd uintptr) {
		cred, socketErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); controlErr != nil {
		return PeerCredentials{}, fmt.Errorf("peer credential control: %w", controlErr)
	}
	if socketErr != nil || cred == nil {
		return PeerCredentials{}, fmt.Errorf("peer credential query: %w", socketErr)
	}
	return PeerCredentials{PID: cred.Pid, UID: cred.Uid, GID: cred.Gid}, nil
}
