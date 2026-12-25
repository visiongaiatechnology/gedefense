// STATUS: DIAMANT VGT SUPREME
package main

// Welle 3A compatibility facade for control/internal/parsercells.
//
// The VGT5 client, command codec and bounded payload codec live in the Layer-3
// package internal/parsercells. The historical package-main names stay
// available through type/const/error aliases and thin wrappers below so every
// root caller and unchanged root test keeps compiling and behaving identically.
// No framing, MAC, codec or payload logic is duplicated here. The manager,
// kernel, supervision and HTTP API intentionally remain in package main
// (documented Welle-3A remainder; see internal/parsercells/README.md).

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/parsercells"
)

// Type aliases: every field layout and method set is that of the extracted
// package. ParserCellExportMeta intentionally stays the settings projection
// (internal/settings) with Path/Scan/ImportedAt; the wire answer metadata is
// parsercells.ExportMeta and only Size/SHA256/Kind are consumed by the manager.
type (
	ParserCellError         = parsercells.Error
	ParserCellCapabilities  = parsercells.Capabilities
	ParserCellCreateRequest = parsercells.CreateRequest
	ParserCellCreateResult  = parsercells.CreateResult
	ParserCellRemote        = parsercells.Remote
	ParserCellBurnResult    = parsercells.BurnResult
	ParserCellHealth        = parsercells.Health
	parserCellTransport     = parsercells.Transport
)

// Constant aliases keep the historical package-main wire names for not-yet-
// migrated callers/tests. The single source of truth is internal/parsercells.
const (
	parserCellRequestMaxBytes   = parsercells.RequestMaxBytes
	parserCellResponseMaxBytes  = parsercells.ResponseMaxBytes
	parserCellFrameTag          = parsercells.FrameTag
	parserCellResponseTag       = parsercells.ResponseTag
	parserCellMACDomainV2       = parsercells.MACDomainV2
	parserCellSep               = parsercells.FieldSep
	parserCellMaxFields         = parsercells.MaxFields
	parserCellMaxValueBytes     = parsercells.MaxValueBytes
	parserCellMaxListCells      = parsercells.MaxListCells
	parserCellKeyBytes          = parsercells.KeyBytes
	parserCellIDBytes           = parsercells.IDBytes
	parserCellTimestampSkewSecs = parsercells.TimestampSkewSeconds
	parserCellCommandCreate     = parsercells.CommandCreate
	parserCellCommandPrepare    = parsercells.CommandPrepare
	parserCellCommandStart      = parsercells.CommandStart
	parserCellCommandExportRead = parsercells.CommandExportRead
	parserCellCreateMaxRSSBytes = parsercells.CreateMaxRSSBytes
	parserCellCreateMaxPIDs     = parsercells.CreateMaxPIDs
)

// Sentinel identities are shared with internal/parsercells, so errors.Is works
// with both the historical root names and the extracted package's names.
var (
	ErrParserCellsRuntimeUnavailable = parsercells.ErrRuntimeUnavailable
	ErrParserCellsProtocol           = parsercells.ErrProtocol
	ErrParserCellsPeer               = parsercells.ErrPeer
)

// parserCellClient is the root compatibility view of parsercells.Client. It
// embeds the extracted client, so every method is promoted rather than copied.
// The historical package-main `now` clock hook is kept because the unchanged
// root test parser_cells_client_test.go injects a stale clock through it; the
// embedded client's clock is a closure over this field, so a later assignment is
// observed without any forwarding methods and without test changes.
type parserCellClient struct {
	*parsercells.Client
	now func() time.Time
}

// newParserCellClient maps the large root bootstrap ParserCellsConfig onto the
// narrow parsercells.ClientConfig (socket, key path, request timeout, peer uid).
// The staging/import roots and Wayland profile declarations stay root policy
// and are not consumed by the client core. Errors keep their sentinel identity.
func newParserCellClient(cfg ParserCellsConfig) (*parserCellClient, error) {
	inner, err := parsercells.NewClient(parsercells.ClientConfig{
		Socket:         cfg.Socket,
		KeyPath:        cfg.AuthKeyFile,
		RequestTimeout: time.Duration(cfg.RequestTimeoutMillis) * time.Millisecond,
		PeerUID:        cfg.PeerUID,
	})
	if err != nil {
		return nil, err
	}
	client := &parserCellClient{Client: inner, now: func() time.Time { return time.Now() }}
	inner.SetClock(func() time.Time {
		if client.now == nil {
			return time.Now()
		}
		return client.now()
	})
	return client, nil
}

// loadParserCellKey keeps the historical package-main helper name; the key
// permission/symlink/size checks are parsercells.LoadKey.
func loadParserCellKey(path string) ([]byte, error) {
	return parsercells.LoadKey(path)
}

// parserCellErrorCode keeps the historical package-main helper name; the closed
// code mapping is parsercells.ErrorCode.
func parserCellErrorCode(err error) string {
	return parsercells.ErrorCode(err)
}

// parserCellProtocol keeps the historical package-main helper name; the
// ErrParserCellsProtocol-wrapping constructor is parsercells.ProtocolError.
func parserCellProtocol(detail string) error {
	return parsercells.ProtocolError(detail)
}

// The wrappers below keep the historical package-main codec/payload function
// names while the implementation (and every bound/charset/MAC rule) lives in
// internal/parsercells. No logic is copied into the root.
func buildParserCellPayload(fields []string) (string, error) {
	return parsercells.BuildPayload(fields)
}

func parseParserCellPayload(raw []byte, keys ...string) ([]string, error) {
	return parsercells.ParsePayload(raw, keys...)
}

func parseParserCellList(raw []byte) ([]ParserCellRemote, error) {
	return parsercells.ParseList(raw)
}

func parseParserCellResponse(line, id string, key []byte) ([]byte, error) {
	return parsercells.ParseResponse(line, id, key)
}

func parseParserCellError(payload []byte) error {
	return parsercells.ParseError(payload)
}

func parseParserCellCapabilitiesPayload(raw []byte) ([]string, bool, error) {
	return parsercells.ParseCapabilitiesPayload(raw)
}

func parserCellCommandValid(command string) bool {
	return parsercells.CommandValid(command)
}

func parserCellPayloadKeyValid(key string) bool {
	return parsercells.PayloadKeyValid(key)
}

func parserCellPayloadValueValid(value string) bool {
	return parsercells.PayloadValueValid(value)
}

func parserCellStateValid(state string) bool {
	return parsercells.StateValid(state)
}

func parserCellToken(value string) string {
	return parsercells.Token(value)
}

func parserCellMAC(key []byte, input string) []byte {
	return parsercells.MAC(key, input)
}
