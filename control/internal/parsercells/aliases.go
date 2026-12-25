// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): local aliases/wrappers for the moved manager/kernel/
// supervision engine. They keep the historical package-main names (and the
// audit anchors that spell them) while this Layer-3 package imports only
// Layers 1-2: config, coreipc, evidence, settings and state. No logic is
// duplicated here except the narrow bootstrap mapping in newParserCellClient
// and the randomID delegation, both as before the move.
//
// SCC note: internal/parsercells never imports package main; Layer 3 imports
// Layers 1-2 only (arch_boundaries_test.go).

import (
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// Bootstrap config / runtime settings aliases.
type ParserCellsConfig = config.ParserCellsConfig
type Config = config.Config
type RuntimeSettings = settings.RuntimeSettings
type SettingsStore = settings.SettingsStore

func parserCellProfileValid(profile string) bool { return config.ParserCellProfileValid(profile) }

// State / evidence aliases: the manager's event and evidence surface is the
// narrowed StatePort; these names keep the moved bodies and audit anchors literal.
type Event = state.Event
type EvidenceRecord = evidence.Record

func randomID() string { return state.RandomID() }

// ParserCellKernel is the exported alias of the engine-local host-layer kernel
// (the unexported parserCellKernel name stays the audit anchor).
type ParserCellKernel = parserCellKernel

// Parser-cell DTO aliases: the settings layer owns the wire/JSON types.
type (
	ParserCellLayerStatus     = settings.ParserCellLayerStatus
	ParserCellExportMeta      = settings.ParserCellExportMeta
	ParserCellRuntime         = settings.ParserCellRuntime
	ParserCellInput           = settings.ParserCellInput
	ParserCellResult          = settings.ParserCellResult
	ParserCellsStatus         = settings.ParserCellsStatus
	ParserCellsFabricSettings = settings.ParserCellsFabricSettings
	StyxFabricSettings        = settings.StyxFabricSettings
)

func defaultParserCellsFabricSettings() ParserCellsFabricSettings {
	return settings.DefaultParserCellsFabricSettings()
}

func effectiveParserCellsSettings(in RuntimeSettings) ParserCellsFabricSettings {
	return settings.EffectiveParserCellsSettings(in)
}

func parserCellProfileAllowed(in ParserCellsFabricSettings, profile string) bool {
	return settings.ParserCellProfileAllowed(in, profile)
}

func parserCellBoundedError(err error) string { return settings.ParserCellBoundedError(err) }

func defaultRuntimeSettings(cfg Config) RuntimeSettings { return settings.DefaultRuntimeSettings(cfg) }

func defaultStyxFabricSettings() StyxFabricSettings { return settings.DefaultStyxFabricSettings() }

func effectiveStyxFabricSettings(in RuntimeSettings) StyxFabricSettings {
	return settings.EffectiveStyxFabricSettings(in)
}

const (
	parserCellsClassEphemeral   = settings.ParserCellsClassEphemeral
	parserCellsMinTTLSeconds    = settings.ParserCellsMinTTLSeconds
	parserCellsMaxConcurrentCap = settings.ParserCellsMaxConcurrentCap
	parserCellsErrorMaxBytes    = settings.ParserCellsErrorMaxBytes
)

// VGT5 client aliases: the client core, its wire DTOs and sentinels live in this
// package since Welle 3A; the historical names stay available to the engine.
type (
	ParserCellError         = Error
	ParserCellCapabilities  = Capabilities
	ParserCellCreateRequest = CreateRequest
	ParserCellCreateResult  = CreateResult
	ParserCellRemote        = Remote
	ParserCellBurnResult    = BurnResult
	ParserCellHealth        = Health
	parserCellTransport     = Transport
)

const (
	parserCellMaxListCells = MaxListCells
)

var (
	ErrParserCellsRuntimeUnavailable = ErrRuntimeUnavailable
	ErrStyxUnavailable               = coreipc.ErrStyxUnavailable
	ErrTitanExecUnavailable          = coreipc.ErrTitanExecUnavailable
)

// CoreIPC aliases: the host-layer kernel talks to the privileged core through
// the Layer-2a client; the small mirrored vocabulary is pinned by root tests.
type (
	CoreClient          = coreipc.Client
	TitanExecCoreStatus = coreipc.TitanExecCoreStatus
)

const (
	cellLSMDenyNonUnixSocket = coreipc.CellLSMDenyNonUnixSocket
	// Mirrors of int/titan_exec_syncer_status.go (root) for the L4 probe. The
	// root compatibility test pins the two copies together.
	titanExecPathBPFLSM = "bpf-lsm"
	titanExecLSMActive  = "active"
)

func parserCellToken(value string) string    { return Token(value) }
func parserCellProtocol(detail string) error { return ProtocolError(detail) }

// Exported parity constants for the root compatibility facade (pure aliases:
// parser_cells_compat.go references no root SCC type).
const (
	LayerUnavailable    = parserCellLayerUnavailable
	StateIsolated       = parserCellStateIsolated
	StateBurned         = parserCellStateBurned
	TitanExecPathBPFLSM = titanExecPathBPFLSM
	TitanExecLSMActive  = titanExecLSMActive
)

// newParserCellClient maps the large bootstrap ParserCellsConfig onto the narrow
// ClientConfig (socket, key path, request timeout, peer uid). The staging/import
// roots and Wayland profile declarations stay manager policy and are not consumed
// by the client core. Errors keep their sentinel identity; a missing socket/key
// is a capability fact, never a reason to stop the control plane.
func newParserCellClient(cfg ParserCellsConfig) (*Client, error) {
	return NewClient(ClientConfig{
		Socket:         cfg.Socket,
		KeyPath:        cfg.AuthKeyFile,
		RequestTimeout: time.Duration(cfg.RequestTimeoutMillis) * time.Millisecond,
		PeerUID:        cfg.PeerUID,
	})
}
