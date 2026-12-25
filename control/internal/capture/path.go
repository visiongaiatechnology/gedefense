// STATUS: DIAMANT VGT SUPREME
package capture

import (
	"os"
	"path/filepath"
	"strings"
)

// HelperSocketPath resolves the helper Unix socket path. An empty env uses the
// canonical systemd runtime socket; an invalid override also falls back to it.
func HelperSocketPath() string {
	raw := strings.TrimSpace(os.Getenv(HelperSocketEnv))
	if raw == "" {
		return DefaultHelperSocket
	}
	if !ValidSocketPath(raw) {
		return DefaultHelperSocket
	}
	return raw
}

// ValidSocketPath reports whether raw is a clean, absolute, bounded Unix socket
// path: non-empty, at most 256 bytes, no NUL/CR/LF, absolute, already cleaned and
// free of ".." segments. The helper server refuses anything else before it
// touches the filesystem.
func ValidSocketPath(raw string) bool {
	if raw == "" || len(raw) > 256 || strings.ContainsAny(raw, "\x00\r\n") {
		return false
	}
	if !filepath.IsAbs(raw) {
		return false
	}
	cleaned := filepath.Clean(raw)
	return cleaned == raw && !strings.Contains(cleaned, "..")
}

// SocketPresent reports whether socketPath exists and is a Unix socket. It uses
// Lstat so a symlink never counts as a socket.
func SocketPresent(socketPath string) bool {
	if !ValidSocketPath(socketPath) {
		return false
	}
	info, err := os.Lstat(socketPath)
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSocket != 0
}
