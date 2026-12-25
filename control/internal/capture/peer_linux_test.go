//go:build linux

package capture

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestVerifyPeerCredentials(t *testing.T) {
	t.Parallel()
	const (
		selfUID    uint32 = 995
		selfPID    int32  = 1234
		controlUID uint32 = 998
		accessUID  uint32 = 996
	)

	allowed := []struct {
		name       string
		cred       syscall.Ucred
		hasControl bool
	}{
		{name: "root peer", cred: syscall.Ucred{Pid: 10, Uid: 0, Gid: 0}, hasControl: true},
		{name: "root peer without control account", cred: syscall.Ucred{Pid: 10, Uid: 0, Gid: 0}, hasControl: false},
		{name: "control-plane peer", cred: syscall.Ucred{Pid: 2222, Uid: controlUID, Gid: controlUID}, hasControl: true},
		{name: "same-process test peer", cred: syscall.Ucred{Pid: selfPID, Uid: selfUID, Gid: selfUID}, hasControl: true},
		{name: "helper uid without configured control account", cred: syscall.Ucred{Pid: 9999, Uid: selfUID, Gid: selfUID}, hasControl: false},
	}
	for _, tc := range allowed {
		if err := VerifyPeerCredentials(tc.cred, selfUID, selfPID, controlUID, tc.hasControl); err != nil {
			t.Fatalf("%s rejected: %v", tc.name, err)
		}
	}

	denied := []struct {
		name       string
		cred       syscall.Ucred
		hasControl bool
	}{
		{name: "external process sharing helper uid with distinct control uid", cred: syscall.Ucred{Pid: 9999, Uid: selfUID, Gid: selfUID}, hasControl: true},
		{name: "helper uid with wrong pid", cred: syscall.Ucred{Pid: selfPID + 1, Uid: selfUID, Gid: selfUID}, hasControl: true},
		{name: "gateway/unrelated uid", cred: syscall.Ucred{Pid: 3333, Uid: accessUID, Gid: accessUID}, hasControl: true},
		{name: "unrelated uid without control account", cred: syscall.Ucred{Pid: 3333, Uid: accessUID, Gid: accessUID}, hasControl: false},
		{name: "control uid when no control account is configured", cred: syscall.Ucred{Pid: 2222, Uid: controlUID, Gid: controlUID}, hasControl: false},
	}
	for _, tc := range denied {
		if err := VerifyPeerCredentials(tc.cred, selfUID, selfPID, controlUID, tc.hasControl); err == nil {
			t.Fatalf("%s unexpectedly allowed", tc.name)
		}
	}

	// Mismatch error text names the refused uid and pid.
	err := VerifyPeerCredentials(syscall.Ucred{Pid: 3333, Uid: accessUID, Gid: accessUID}, selfUID, selfPID, controlUID, true)
	const want = "peer uid 996 pid 3333 is not permitted (expected control uid or root)"
	if err == nil || err.Error() != want {
		t.Fatalf("mismatch error = %v, want %q", err, want)
	}
}

func TestVerifyPeerRejectsNonUnixConn(t *testing.T) {
	t.Parallel()
	left, right := pipePair(t)
	if err := VerifyPeer(left); err == nil || err.Error() != "connection is not a Unix domain socket" {
		t.Fatalf("VerifyPeer(net.Pipe) error = %v, want non-Unix refusal", err)
	}
	_ = right.Close()
}

func TestVerifyPeerAcceptsSameProcessUnixSocket(t *testing.T) {
	// The same process is the helper's own uid/PID, which the allowlist accepts
	// even when a distinct control account exists. This exercises the real
	// SO_PEERCRED getsockopt path on a bound Unix socket.
	sock := shortSocketPath(t)
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer listener.Close()

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	clientConn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial unix: %v", err)
	}
	defer clientConn.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for accepted connection")
	}
	defer serverConn.Close()
	if err := VerifyPeer(serverConn); err != nil {
		t.Fatalf("same-process Unix peer rejected: %v", err)
	}
}
