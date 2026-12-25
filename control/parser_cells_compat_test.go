// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3D-4 (S4e) root-side contract pins for the ParserCells extraction. The
// port assertions are compile-time; the alias/constant test pins the historical
// names, the mirrored Titan-exec constants and the free TUF helper signature.
// The Airlock adapter is tested against the real AirlockInspector. No production
// compatibility wrapper for *State or *AirlockInspector lives in
// parser_cells_compat.go.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/gaiacells"
	"github.com/visiongaiatechnology/gedefense/control/internal/parsercells"
	statecore "github.com/visiongaiatechnology/gedefense/control/internal/state"
)

var (
	_ parsercells.StatePort             = (*State)(nil)
	_ statecore.ParserCellsStatusSource = (*ParserCellManager)(nil)
	_ parsercells.ExportScanner         = parserCellAirlockScanner{}
	_ parserCellsRuntime                = (*ParserCellManager)(nil)
	_ gaiacells.ParserCellsBurner       = (*ParserCellManager)(nil)
)

func TestParserCellsCompatAliasesAndConstants(t *testing.T) {
	t.Parallel()
	if got, want := reflect.TypeOf((*ParserCellManager)(nil)), reflect.TypeOf((*parsercells.ParserCellManager)(nil)); got != want {
		t.Fatalf("ParserCellManager alias identity drifted: got %v, want %v", got, want)
	}
	pairs := []struct {
		name string
		got  string
		want string
	}{
		{"parserCellLayerUnavailable", parserCellLayerUnavailable, parsercells.LayerUnavailable},
		{"parserCellStateIsolated", parserCellStateIsolated, parsercells.StateIsolated},
		{"parserCellStateBurned", parserCellStateBurned, parsercells.StateBurned},
		{"titanExecPathBPFLSM", titanExecPathBPFLSM, parsercells.TitanExecPathBPFLSM},
		{"titanExecLSMActive", titanExecLSMActive, parsercells.TitanExecLSMActive},
	}
	for _, pair := range pairs {
		if pair.got != pair.want {
			t.Errorf("%s alias drifted: got %q, want %q", pair.name, pair.got, pair.want)
		}
	}
	if parserCellLayerUnavailable != "unavailable" || parserCellStateIsolated != "isolated" || parserCellStateBurned != "burned" {
		t.Fatalf("compatibility constants lost their historical values: %q %q %q",
			parserCellLayerUnavailable, parserCellStateIsolated, parserCellStateBurned)
	}
}

func TestParserCellsAirlockAdapterMapping(t *testing.T) {
	t.Parallel()
	// A zero adapter without an inspector fails closed with an error, not a panic:
	// main_wire only installs the adapter when xdr.Airlock() is non-nil.
	if _, err := (parserCellAirlockScanner{}).ScanExport("missing.bin", []byte("x")); err == nil {
		t.Fatal("zero parserCellAirlockScanner did not fail closed")
	}
	dir := t.TempDir()
	inspector, err := NewAirlockInspector(dir, 1<<20)
	if err != nil {
		t.Fatalf("airlock constructor: %v", err)
	}
	name := strings.Repeat("a", 32) + ".bin"
	data := []byte("plain untrusted parser export bytes")
	want, err := inspector.InspectBytes(name, data)
	if err != nil {
		t.Fatalf("direct InspectBytes: %v", err)
	}
	got, err := (parserCellAirlockScanner{airlock: inspector}).ScanExport(name, data)
	if err != nil {
		t.Fatalf("adapter ScanExport: %v", err)
	}
	if got.IsClean != want.IsClean || got.Sanitized != want.Sanitized || got.ThreatType != want.ThreatType {
		t.Fatalf("adapter mapping drifted: got %+v, want clean=%v sanitized=%v threat=%q",
			got, want.IsClean, want.Sanitized, want.ThreatType)
	}
	if !got.IsClean {
		t.Fatalf("benign text export was not reported clean: %+v", got)
	}
}

// TestParserCellsSandboxShadowParseFeedSignature pins D3: the former method on
// *ParserCellManager (which moved to Layer 3) is now a free root function with
// the manager as its first argument; nil manager keeps the plain shadow parse.
func TestParserCellsSandboxShadowParseFeedSignature(t *testing.T) {
	t.Parallel()
	document, err := SandboxShadowParseFeed(nil, []byte("# comment\n203.0.113.7\n"), 1000, 1<<20)
	if err != nil {
		t.Fatalf("free SandboxShadowParseFeed rejected a bounded document: %v", err)
	}
	if document == nil || document.Candidates != 1 || document.Format != "lines" {
		t.Fatalf("free SandboxShadowParseFeed parse view drifted: %+v", document)
	}
}
