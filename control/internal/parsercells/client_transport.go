// STATUS: DIAMANT VGT SUPREME
package parsercells

// VGT5 Unix-socket transport: dial with SO_PEERCRED and socket timeouts, the
// bounded newline-framed round trip with SCM_RIGHTS descriptor receipt, and
// descriptor cleanup. Frame authentication lives in client_frame.go and the
// authenticated request builder in client.go.

import (
	"bytes"
	"errors"
	"fmt"
	"syscall"
)

func (c *Client) dial() (int, error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}
	for {
		err = syscall.Connect(fd, &syscall.SockaddrUnix{Name: c.path})
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if errors.Is(err, syscall.EISCONN) {
			err = nil
		}
		break
	}
	if err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}
	if c.peerUID >= 0 {
		cred, err := syscall.GetsockoptUcred(fd, syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			_ = syscall.Close(fd)
			return -1, ProtocolError("peer credentials unavailable")
		}
		if int(cred.Uid) != c.peerUID {
			_ = syscall.Close(fd)
			return -1, fmt.Errorf("%w: uid %d", ErrPeer, cred.Uid)
		}
	}
	timeout := syscall.NsecToTimeval(c.timeout.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &timeout); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &timeout); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("%w: %v", ErrRuntimeUnavailable, err)
	}
	return fd, nil
}

func roundTrip(sock int, line []byte) (string, []int, error) {
	for offset := 0; offset < len(line); {
		written, err := syscall.Write(sock, line[offset:])
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				continue
			}
			return "", nil, fmt.Errorf("%w: write: %v", ErrRuntimeUnavailable, err)
		}
		offset += written
	}
	buffer := make([]byte, 4096)
	data := make([]byte, 0, 4096)
	fds := make([]int, 0, 1)
	for {
		oob := make([]byte, syscall.CmsgSpace(4))
		n, oobn, _, _, err := syscall.Recvmsg(sock, buffer, oob, syscall.MSG_CMSG_CLOEXEC)
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				// The Go runtime delivers signals for asynchronous preemption; a
				// blocking recvmsg must be resumed, not reported as a helper failure.
				continue
			}
			closeFDs(fds)
			if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) {
				return "", nil, fmt.Errorf("%w: response timeout", ErrRuntimeUnavailable)
			}
			return "", nil, fmt.Errorf("%w: read: %v", ErrRuntimeUnavailable, err)
		}
		if n > 0 {
			if len(data)+n > ResponseMaxBytes {
				closeFDs(fds)
				return "", nil, ProtocolError("response exceeds the 64 KiB bound")
			}
			data = append(data, buffer[:n]...)
		}
		if oobn > 0 {
			received, err := parseRights(oob[:oobn])
			if err != nil {
				closeFDs(fds)
				return "", nil, err
			}
			// `MSG_CMSG_CLOEXEC` is the primary guard; explicitly enforce it as
			// defense in depth for kernels that predate the flag (fail closed).
			for _, fd := range received {
				if _, _, fcntlErr := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), uintptr(syscall.F_SETFD), uintptr(syscall.FD_CLOEXEC)); fcntlErr != 0 {
					closeFDs(fds)
					closeFDs(received)
					return "", nil, ProtocolError("received descriptor could not be marked close-on-exec")
				}
			}
			fds = append(fds, received...)
		}
		if index := bytes.IndexByte(data, '\n'); index >= 0 {
			if index+1 != len(data) {
				closeFDs(fds)
				return "", nil, ProtocolError("trailing data after the response line")
			}
			return string(data[:index]), fds, nil
		}
		if n == 0 {
			closeFDs(fds)
			return "", nil, ProtocolError("connection closed before a response line")
		}
	}
}

func parseRights(oob []byte) ([]int, error) {
	messages, err := syscall.ParseSocketControlMessage(oob)
	if err != nil {
		return nil, ProtocolError("unparseable control message")
	}
	fds := make([]int, 0, 1)
	for index := range messages {
		rights, err := syscall.ParseUnixRights(&messages[index])
		if err != nil || len(rights) == 0 {
			closeFDs(fds)
			return nil, ProtocolError("invalid SCM_RIGHTS control message")
		}
		fds = append(fds, rights...)
		if len(fds) > 1 {
			closeFDs(fds)
			return nil, ProtocolError("more than one SCM_RIGHTS descriptor")
		}
	}
	return fds, nil
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}
}
