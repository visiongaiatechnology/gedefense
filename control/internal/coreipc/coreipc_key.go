// STATUS: DIAMANT VGT SUPREME
package coreipc

// Core-IPC client construction and key-material handling (F-20), split out of
// coreipc.go so the audited authenticated-core-client file keeps the protocol,
// nonce/MAC and response parser together and stays within its size bound.
//
// F-20: the 32-byte shared key is opened exactly once with O_NOFOLLOW and every
// property (type, mode, owner, size) is verified on that same file descriptor
// before it is read, so the path cannot be swapped between check and read.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// CorePID returns the kernel-verified peer PID (SO_PEERCRED) of the connected
// gedefense-core daemon, or 0 before the first successful IPC exchange.
func (c *Client) CorePID() int {
	if c == nil {
		return 0
	}
	return int(c.peerPID.Load())
}

func NewCoreClient(socket, keyPath string, timeout time.Duration) (*Client, error) {
	key, err := loadCoreIPCKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("core IPC key: %w", err)
	}
	client := &Client{socket: socket, key: key}
	client.timeoutNanos.Store(int64(timeout))
	return client, nil
}

func loadCoreIPCKey(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("core IPC key path must be absolute")
	}
	if err := secguard.RejectSymlink(path); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		// Development and unit-test path. Production installers create the key
		// beforehand with the strict root:gedefense 0640 shared-secret profile.
		return secguard.LoadOrCreateBinaryKey(path)
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		_ = syscall.Close(fd)
		return nil, errors.New("core IPC key descriptor is invalid")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return nil, errors.New("core IPC key must be a regular file")
	}
	mode := info.Mode().Perm()
	productionProfile := stat.Uid == 0 && mode == 0o640 && (stat.Gid == uint32(os.Getegid()) || os.Geteuid() == 0)
	localProfile := stat.Uid == uint32(os.Geteuid()) && mode == 0o600
	if !productionProfile && !localProfile {
		return nil, fmt.Errorf("core IPC key ownership/mode invalid: uid=%d gid=%d mode=%#o", stat.Uid, stat.Gid, mode)
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("core IPC key must contain exactly 32 bytes")
	}
	return append([]byte(nil), b...), nil
}
