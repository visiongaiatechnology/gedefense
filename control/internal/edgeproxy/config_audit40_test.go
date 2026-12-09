package edgeproxy

// Audit VGT-AUDIT-20261206-6410 FIND-023: unix upstreams must not be symlinks or
// non-socket objects; a not-yet-created socket path stays valid for start order.

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestUnixUpstreamRejectsSymlinkAndRegularFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.Upstream = "unix://" + filepath.Join(dir, "edge.sock")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("future socket path rejected: %v", err)
	}

	regular := filepath.Join(dir, "regular")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Upstream = "unix://" + regular
	if err := cfg.Validate(); err == nil {
		t.Fatal("regular file accepted as unix upstream")
	}

	target := filepath.Join(dir, "socket")
	listener, err := net.Listen("unix", target)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer listener.Close()
	link := filepath.Join(dir, "link.sock")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	cfg.Upstream = "unix://" + link
	if err := cfg.Validate(); err == nil {
		t.Fatal("symlink accepted as unix upstream")
	}
	cfg.Upstream = "unix://" + target
	if err := cfg.Validate(); err != nil {
		t.Fatalf("real unix socket rejected: %v", err)
	}
}
