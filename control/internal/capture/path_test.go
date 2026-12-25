package capture

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidSocketPath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		path string
		want bool
	}{
		{name: "canonical runtime socket", path: "/run/vgt-gedefense-capture/capture.sock", want: true},
		{name: "short absolute path", path: "/tmp/c.sock", want: true},
		{name: "dotted file name", path: "/run/vgt.capture/capture.sock", want: true},
		{name: "exactly 256 bytes", path: "/" + strings.Repeat("a", 255), want: true},
		{name: "257 bytes", path: "/" + strings.Repeat("a", 256), want: false},
		{name: "empty", path: "", want: false},
		{name: "relative", path: "run/capture.sock", want: false},
		{name: "dot relative", path: "./capture.sock", want: false},
		{name: "dotdot segment", path: "/run/../capture.sock", want: false},
		{name: "double slash", path: "/run//capture.sock", want: false},
		{name: "trailing slash", path: "/run/vgt/capture/", want: false},
		{name: "dot segment", path: "/run/./capture.sock", want: false},
		{name: "NUL byte", path: "/run/cap\x00ture.sock", want: false},
		{name: "carriage return", path: "/run/capture.sock\r", want: false},
		{name: "line feed", path: "/run/capture\n.sock", want: false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ValidSocketPath(tc.path); got != tc.want {
				t.Fatalf("ValidSocketPath(%q) = %t, want %t", tc.path, got, tc.want)
			}
		})
	}
}

func TestHelperSocketPath(t *testing.T) {
	// t.Setenv forbids t.Parallel; these cases mutate one env variable.
	t.Setenv(HelperSocketEnv, "")
	if got := HelperSocketPath(); got != DefaultHelperSocket {
		t.Fatalf("empty env: HelperSocketPath() = %q, want %q", got, DefaultHelperSocket)
	}

	t.Setenv(HelperSocketEnv, "   ")
	if got := HelperSocketPath(); got != DefaultHelperSocket {
		t.Fatalf("blank env: HelperSocketPath() = %q, want %q", got, DefaultHelperSocket)
	}

	valid := "/run/vgt-gedefense-capture/override.sock"
	t.Setenv(HelperSocketEnv, "  "+valid+"  ")
	if got := HelperSocketPath(); got != valid {
		t.Fatalf("valid env: HelperSocketPath() = %q, want %q", got, valid)
	}

	for _, bad := range []string{"relative.sock", "/run/../escape.sock", "/run//double.sock", "/" + strings.Repeat("a", 256)} {
		t.Setenv(HelperSocketEnv, bad)
		if got := HelperSocketPath(); got != DefaultHelperSocket {
			t.Fatalf("invalid env %q: HelperSocketPath() = %q, want default %q", bad, got, DefaultHelperSocket)
		}
	}
}

func TestSocketPresent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	if SocketPresent("relative.sock") {
		t.Fatal("relative path must never be reported present")
	}
	if SocketPresent(filepath.Join(dir, "missing.sock")) {
		t.Fatal("missing path reported present")
	}

	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if SocketPresent(file) {
		t.Fatal("regular file reported as socket")
	}
	linkToFile := filepath.Join(dir, "file-link.sock")
	if err := os.Symlink(file, linkToFile); err != nil {
		t.Fatal(err)
	}
	if SocketPresent(linkToFile) {
		t.Fatal("symlink to regular file reported as socket")
	}

	sock := filepath.Join(dir, "real.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix listener unavailable on this platform: %v", err)
	}
	defer listener.Close()
	if !SocketPresent(sock) {
		t.Fatal("bound Unix socket not reported present")
	}
	linkToSocket := filepath.Join(dir, "socket-link.sock")
	if err := os.Symlink(sock, linkToSocket); err != nil {
		t.Fatal(err)
	}
	if SocketPresent(linkToSocket) {
		t.Fatal("symlink to Unix socket reported present (Lstat must be used)")
	}
}
