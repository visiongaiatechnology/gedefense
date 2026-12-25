// STATUS: DIAMANT VGT SUPREME
package main

// Welle-3A compatibility contract tests for internal/parsercells.
//
// The VGT5 client core is Layer 3 and imports stdlib only. Its hard ceilings and
// profile-id validator therefore mirror the root settings/config values; these
// tests lock both copies together and pin the alias/sentinel identity of the
// root facade. The unchanged root parser-cell suites exercise the actual wire
// and manager behaviour through the facade.

import (
	"errors"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/parsercells"
)

var (
	_ parserCellTransport = (*parserCellClient)(nil)
	_ parserCellTransport = (*parsercells.Client)(nil)
)

func TestParserCellsClientCompatMirrors(t *testing.T) {
	t.Parallel()
	mirrors := []struct {
		name       string
		root, want int64
	}{
		{"max-concurrent", parserCellsMaxConcurrentCap, parsercells.MaxConcurrentCap},
		{"max-input-bytes", parserCellsMaxInputBytesCap, parsercells.MaxInputBytesCap},
		{"max-export-bytes", parserCellsMaxExportBytesCap, parsercells.MaxExportBytesCap},
		{"max-ttl-seconds", parserCellsMaxTTLSeconds, parsercells.MaxTTLSeconds},
		{"max-profiles", parserCellsMaxProfiles, parsercells.MaxProfiles},
		{"max-profile-id-bytes", parserCellsMaxProfileIDBytes, parsercells.MaxProfileIDBytes},
		{"error-max-bytes", parserCellsErrorMaxBytes, parsercells.ErrorMaxBytes},
		{"request-max-bytes", parserCellRequestMaxBytes, parsercells.RequestMaxBytes},
		{"response-max-bytes", parserCellResponseMaxBytes, parsercells.ResponseMaxBytes},
		{"max-fields", parserCellMaxFields, parsercells.MaxFields},
		{"max-value-bytes", parserCellMaxValueBytes, parsercells.MaxValueBytes},
		{"max-list-cells", parserCellMaxListCells, parsercells.MaxListCells},
		{"key-bytes", parserCellKeyBytes, parsercells.KeyBytes},
		{"id-bytes", parserCellIDBytes, parsercells.IDBytes},
		{"timestamp-skew-seconds", parserCellTimestampSkewSecs, parsercells.TimestampSkewSeconds},
		{"create-max-rss-bytes", parserCellCreateMaxRSSBytes, parsercells.CreateMaxRSSBytes},
		{"create-max-pids", parserCellCreateMaxPIDs, parsercells.CreateMaxPIDs},
	}
	for _, mirror := range mirrors {
		if mirror.root != mirror.want {
			t.Fatalf("%s mirror drifted: root=%d internal=%d", mirror.name, mirror.root, mirror.want)
		}
	}
	wireValues := []struct {
		name       string
		root, want string
	}{
		{"abi", parserCellsABI, parsercells.ABI},
		{"frame-tag", parserCellFrameTag, parsercells.FrameTag},
		{"response-tag", parserCellResponseTag, parsercells.ResponseTag},
		{"mac-domain", parserCellMACDomainV2, parsercells.MACDomainV2},
		{"field-sep", parserCellSep, parsercells.FieldSep},
		{"command-create", parserCellCommandCreate, parsercells.CommandCreate},
		{"command-prepare", parserCellCommandPrepare, parsercells.CommandPrepare},
		{"command-start", parserCellCommandStart, parsercells.CommandStart},
		{"command-export-read", parserCellCommandExportRead, parsercells.CommandExportRead},
	}
	for _, mirror := range wireValues {
		if mirror.root != mirror.want {
			t.Fatalf("%s mirror drifted: root=%q internal=%q", mirror.name, mirror.root, mirror.want)
		}
	}
}

func TestParserCellsProfileValidatorMirror(t *testing.T) {
	t.Parallel()
	profiles := []string{
		"pdf-viewer", "1profile", "a.b_c-9", "A_B-C.9",
		"", "a/b", "a b", "ä", "a:b",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	for _, profile := range profiles {
		if got, want := parserCellProfileValid(profile), parsercells.ProfileValid(profile); got != want {
			t.Fatalf("profile validator mirror drifted for %q: root=%v internal=%v", profile, got, want)
		}
	}
}

func TestParserCellsClientCompatSentinelAndErrorIdentity(t *testing.T) {
	t.Parallel()
	if !errors.Is(ErrParserCellsRuntimeUnavailable, parsercells.ErrRuntimeUnavailable) ||
		!errors.Is(parsercells.ErrRuntimeUnavailable, ErrParserCellsRuntimeUnavailable) {
		t.Fatal("runtime-unavailable sentinel identity lost across the root facade")
	}
	if !errors.Is(ErrParserCellsProtocol, parsercells.ErrProtocol) ||
		!errors.Is(ErrParserCellsPeer, parsercells.ErrPeer) {
		t.Fatal("protocol/peer sentinel identity lost across the root facade")
	}
	if _, err := newParserCellClient(ParserCellsConfig{}); !errors.Is(err, ErrParserCellsRuntimeUnavailable) ||
		!errors.Is(err, parsercells.ErrRuntimeUnavailable) || parserCellErrorCode(err) != "capability-missing" {
		t.Fatalf("newParserCellClient error identity: err=%v code=%q", err, parserCellErrorCode(err))
	}
	protoErr := parserCellProtocol("compat contract")
	if !errors.Is(protoErr, ErrParserCellsProtocol) || !errors.Is(protoErr, parsercells.ErrProtocol) ||
		parserCellErrorCode(protoErr) != "internal" {
		t.Fatalf("protocol error identity: err=%v code=%q", protoErr, parserCellErrorCode(protoErr))
	}
	var helperErr *ParserCellError = &parsercells.Error{Code: "stale"}
	if parserCellErrorCode(helperErr) != "stale" {
		t.Fatalf("ParserCellError alias not honoured: %q", parserCellErrorCode(helperErr))
	}
}
