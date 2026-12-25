//go:build linux

// STATUS: DIAMANT VGT SUPREME
package capture

// SO_PEERCRED peer authorisation for the helper Unix socket. The helper accepts
// only root, the control-plane account ("gedefense") or a same-process test
// peer on its own uid/PID; everything else is refused before the request is
// read.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// lookupControlUID resolves the control-plane account used for the peer
// allowlist. A missing account or unparsable uid is reported as absent; the
// root and same-process rules still apply.
func lookupControlUID() (uint32, bool) {
	acct, err := user.Lookup("gedefense")
	if err != nil || acct == nil {
		return 0, false
	}
	parsed, err := strconv.ParseUint(acct.Uid, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(parsed), true
}

// VerifyPeerCredentials decides whether the SO_PEERCRED triple may talk to the
// helper:
//
//   - root (uid 0) is always allowed;
//   - the control-plane uid is allowed;
//   - the helper's own uid is allowed only when no distinct control uid exists,
//     or when the peer PID is the helper process itself.
//
// Any other uid or PID is refused with the peer uid/pid in the error.
func VerifyPeerCredentials(cred syscall.Ucred, selfUID uint32, selfPID int32, controlUID uint32, hasControlUID bool) error {
	if cred.Uid == 0 {
		return nil
	}
	if hasControlUID && cred.Uid == controlUID {
		return nil
	}
	if cred.Uid == selfUID && (!hasControlUID || cred.Pid == selfPID) {
		return nil
	}
	return fmt.Errorf("peer uid %d pid %d is not permitted (expected control uid or root)", cred.Uid, cred.Pid)
}

// VerifyPeer reads SO_PEERCRED from a connected Unix socket and applies
// VerifyPeerCredentials against the helper's own uid/PID and the resolved
// control uid.
func VerifyPeer(conn net.Conn) error {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return errors.New("connection is not a Unix domain socket")
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return fmt.Errorf("inspect peer credentials: %w", err)
	}
	var cred *syscall.Ucred
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	if sockErr != nil {
		return sockErr
	}
	if cred == nil {
		return errors.New("missing peer credentials")
	}
	controlUID, hasControlUID := lookupControlUID()
	return VerifyPeerCredentials(*cred, uint32(os.Getuid()), int32(os.Getpid()), controlUID, hasControlUID)
}
