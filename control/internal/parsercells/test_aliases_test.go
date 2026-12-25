// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package parsercells

// Welle 3D-4 (S4e): test-only aliases for the historical package-main names the
// moved manager/kernel/supervision tests used. Production code never needs them.

import (
	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func defaultConfig() Config { return config.DefaultConfig() }

const (
	StyxModeMonitor           = settings.StyxModeMonitor
	styxWireVersion           = settings.StyxWireVersion
	titanExecSupportedVersion = settings.TitanExecSupportedVersion
	titanExecPathNone         = "none"
	titanExecLSMInactive      = "inactive"
	titanExecOffsetsValid     = "valid"
)

func parserCellErrorCode(err error) string { return ErrorCode(err) }
