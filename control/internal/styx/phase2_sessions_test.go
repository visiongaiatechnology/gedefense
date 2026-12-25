// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package styx

// Welle 4 / S2: bounded logind session-reader tests moved verbatim from
// control/styx_phase2_test.go (IdleHint honesty, WSL fixture without SEAT,
// hostile-file rejection). They run against the pure phase-2 engine; no root
// state or correlator is involved.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------------
// IdleHint / session reader
// ---------------------------------------------------------------------------

// styxPhase2WSLSessionFile is the real Ubuntu-24.04 WSL logind session file
// (`/run/systemd/sessions/5`), which has no SEAT= line: the parser must tolerate
// the missing optional field.
const styxPhase2WSLSessionFile = `# This is private data. Do not parse.
UID=1000
USER=masterboard
ACTIVE=1
IS_DISPLAY=1
STATE=active
REMOTE=0
TYPE=tty
ORIGINAL_TYPE=tty
CLASS=user
SCOPE=session-9.scope
FIFO=/run/systemd/sessions/9.ref
TTY=pts/1
TTY_VALIDITY=from-pam
SERVICE=login
POSITION=0
LEADER=607
AUDIT=5
REALTIME=1795516709994241
MONOTONIC=276151245
`

func styxPhase2WriteSession(t *testing.T, root, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write session fixture %s: %v", name, err)
	}
}

func styxPhase2InactiveSessionDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	styxPhase2WriteSession(t, root, "3", "UID=0\nACTIVE=0\nSTATE=closing\nCLASS=greeter\nTYPE=tty\nSEAT=seat0\n")
	return root
}

func TestStyxPhase2IdleHintParser(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	// Real WSL fixture: active session, missing SEAT tolerated.
	styxPhase2WriteSession(t, root, "5", styxPhase2WSLSessionFile)
	// Inactive session WITH a SEAT: presence is tolerated too.
	styxPhase2WriteSession(t, root, "12", "UID=0\nACTIVE=0\nSTATE=closing\nCLASS=greeter\nTYPE=tty\nSEAT=seat0\n")
	// systemd keeps a companion `.ref` FIFO; a non-decimal name is never a
	// session record (a regular file here is skipped by the name rule).
	styxPhase2WriteSession(t, root, "5.ref", "not a session record")
	// Malformed: no ACTIVE= field -> unreadable, never counted as active.
	styxPhase2WriteSession(t, root, "7", "UID=1000\nSTATE=active\n")
	// Oversized: > 16 KiB -> unreadable, bounded reader.
	styxPhase2WriteSession(t, root, "8", "UID=1000\nACTIVE=1\n"+strings.Repeat("#", 17*1024))

	summary, err := readStyxSessions(root)
	if err != nil {
		t.Fatalf("readStyxSessions: %v", err)
	}
	if summary.Total != 2 || summary.Active != 1 || summary.Inactive != 1 {
		t.Fatalf("session counters = %+v, want total=2 active=1 inactive=1", summary)
	}
	if summary.Unreadable != 2 {
		t.Fatalf("unreadable = %d, want 2", summary.Unreadable)
	}
	if summary.IdleHint != "active" {
		t.Fatalf("idlehint = %q, want active", summary.IdleHint)
	}

	// No active session: the only honest statement is "inactive" (never locked).
	inactive, err := readStyxSessions(styxPhase2InactiveSessionDir(t))
	if err != nil {
		t.Fatalf("readStyxSessions(inactive): %v", err)
	}
	if inactive.IdleHint != "inactive" || inactive.Total != 1 || inactive.Active != 0 {
		t.Fatalf("inactive projection = %+v", inactive)
	}

	// Missing directory: unavailable, not an error path in the poll.
	missing, err := readStyxSessions(filepath.Join(root, "missing"))
	if err == nil {
		t.Fatalf("missing session directory returned no error")
	}
	if missing.IdleHint != "unavailable" || missing.Total != 0 {
		t.Fatalf("missing-directory projection = %+v", missing)
	}
}

func TestStyxPhase2SessionParserRejectsHostileFiles(t *testing.T) {
	t.Parallel()
	hostile := []string{
		"",                     // empty
		"UID=abc\nACTIVE=1\n",  // non-decimal uid
		"UID=1000\nACTIVE=2\n", // out-of-range active flag
		"UID=1000\nACTIVE=1\nSTATE=locked-bogus\n", // unknown state
		"UID=1000\nACTIVE=1\nACTIVE=1\n",           // duplicate key
		"UID=1000\nACTIVE=1\nBAD-KEY=x\n",          // invalid key syntax
		"UID=1000\nACTIVE=1\nCLASS=User\n",         // invalid token vocabulary
		"UID=1000\x00\nACTIVE=1\n",                 // NUL byte
	}
	for index, content := range hostile {
		if _, ok := parseStyxSessionFile([]byte(content)); ok {
			t.Fatalf("hostile session fixture %d was accepted: %q", index, content)
		}
	}
	// Missing SEAT is explicitly valid.
	if _, ok := parseStyxSessionFile([]byte("UID=1000\nACTIVE=1\nSTATE=online\nCLASS=user\nTYPE=tty\n")); !ok {
		t.Fatalf("valid session without SEAT was rejected")
	}
}
