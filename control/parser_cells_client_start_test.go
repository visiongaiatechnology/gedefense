package main

// FIND-022: received SCM_RIGHTS export descriptors must be close-on-exec.

import (
	"strings"
	"syscall"
	"testing"
)

func TestParserCellsExportDescriptorIsCloseOnExec(t *testing.T) {
	t.Parallel()
	helper := newParserCellFakeHelper(t)
	helper.set(func(h *parserCellFakeHelper) { h.export = []byte("cloexec-export") })
	client := helper.client(t)
	file, _, err := client.ExportRead(strings.Repeat("ab", 16), 1, 4096)
	if err != nil {
		t.Fatalf("export read: %v", err)
	}
	defer file.Close()
	fd := file.Fd()
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_GETFD, 0)
	if errno != 0 {
		t.Fatalf("fcntl F_GETFD: %v", errno)
	}
	if flags&syscall.FD_CLOEXEC == 0 {
		t.Fatalf("received export descriptor is not close-on-exec: flags=%#x", flags)
	}
}
