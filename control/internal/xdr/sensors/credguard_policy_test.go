// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package sensors

// V6.4.1 AP E4 tests: the PQC session path is trusted narrowly; everything else stays
// blocked and missing installations are not an error.

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
)

type pqcFakeFileInfo struct {
	mode os.FileMode
	uid  uint32
	err  error
}

func (i pqcFakeFileInfo) Name() string       { return "sshd-session" }
func (i pqcFakeFileInfo) Size() int64        { return 1 }
func (i pqcFakeFileInfo) Mode() os.FileMode  { return i.mode }
func (i pqcFakeFileInfo) ModTime() time.Time { return time.Time{} }
func (i pqcFakeFileInfo) IsDir() bool        { return i.mode.IsDir() }
func (i pqcFakeFileInfo) Sys() any           { return &syscall.Stat_t{Uid: i.uid} }

func TestPQCSSHSessionTrustIsNarrow(t *testing.T) {
	previous := pqcSSHTrustStat
	defer func() { pqcSSHTrustStat = previous }()
	pqcSSHTrustStat = func(path string) (os.FileInfo, error) {
		return pqcFakeFileInfo{mode: 0o755, uid: 0}, nil
	}
	if flags, reason := pqcSSHTrustFlags(pqcSSHExecutablePath); flags != coreipc.ExecInodeAllowCredRead || reason != "" {
		t.Fatalf("root-owned PQC session was not granted credential trust: flags=%d reason=%s", flags, reason)
	}
	if flags, _ := pqcSSHTrustFlags("/usr/sbin/sshd-session"); flags != 0 {
		t.Fatal("an unrelated path was trusted")
	}
	for _, unsafe := range []pqcFakeFileInfo{
		{mode: 0o777, uid: 0},
		{mode: 0o755, uid: 1000},
		{mode: os.ModeSymlink | 0o777, uid: 0},
		{mode: os.ModeDir | 0o755, uid: 0},
	} {
		info := unsafe
		pqcSSHTrustStat = func(path string) (os.FileInfo, error) { return info, nil }
		if flags, _ := pqcSSHTrustFlags(pqcSSHExecutablePath); flags != 0 {
			t.Fatalf("unsafe PQC session node was trusted: %+v", info)
		}
	}
	pqcSSHTrustStat = func(path string) (os.FileInfo, error) { return nil, os.ErrNotExist }
	if flags, reason := pqcSSHTrustFlags(pqcSSHExecutablePath); flags != 0 || reason != "not-installed" {
		t.Fatalf("missing installation must not error: flags=%d reason=%s", flags, reason)
	}
	pqcSSHTrustStat = func(path string) (os.FileInfo, error) { return nil, errors.New("stat failed") }
	if flags, reason := pqcSSHTrustFlags(pqcSSHExecutablePath); flags != 0 || reason != "stat-failed" {
		t.Fatalf("stat failure handling: flags=%d reason=%s", flags, reason)
	}
}
