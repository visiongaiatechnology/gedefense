// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package witness

// Welle 3D-2 (S4c): witness-local type aliases, settings/secguard wrappers and
// the exported spellings of contract constants. The aliases keep the moved
// engine source text-identical (and the Audit-07 anchors literal) while this
// package imports only L1/L2: internal/state, internal/evidence,
// internal/settings and internal/secguard. There is no Root import, no Layer-3
// peer and no logic in this file.

import (
	"net/netip"
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

type (
	// StorageCipher is the L1 AEAD document cipher used by the outbox and the ack
	// baseline.
	StorageCipher = secguard.StorageCipher
	// SettingsStore is the authenticated runtime settings store (L2b).
	SettingsStore = settings.SettingsStore
	// RuntimeSettings is the canonical operator policy document (L2b).
	RuntimeSettings = settings.RuntimeSettings
	// WitnessFabricSettings is the witness namespace of RuntimeSettings (L2b).
	WitnessFabricSettings = settings.WitnessFabricSettings
	// EvidenceRecord is one chained evidence record (L2a); the historical name.
	EvidenceRecord = evidence.Record
	// Event is the operator-visible event DTO (L2c); the historical name.
	Event = state.Event
	// XDRIncident is the incident DTO (L2c); the historical name.
	XDRIncident = state.XDRIncident
	// WitnessStatus and its sub-DTOs are the S1 status views (L2c).
	WitnessStatus           = state.WitnessStatus
	WitnessCheckpointStatus = state.WitnessCheckpointStatus
	WitnessAckStatus        = state.WitnessAckStatus
	WitnessOutboxStatus     = state.WitnessOutboxStatus

	// ExportDocument is the exported name of the deterministic GET export payload.
	ExportDocument = witnessExportDocument
	// ClientConfig is the exported construction set of the hardened HTTP client.
	ClientConfig = witnessClientConfig
	// HTTPClient is the exported name of the hardened HTTP client implementation.
	HTTPClient = witnessHTTPClient
)

const (
	witnessModeOff    = settings.WitnessModeOff
	witnessModeHTTP   = settings.WitnessModeHTTP
	witnessModeExport = settings.WitnessModeExport

	// witnessMinOutboxEntries keeps the white-box engine test text identical to
	// the root original; it is the settings floor, not a second bound.
	witnessMinOutboxEntries = settings.WitnessMinOutboxEntries

	// SBCFamilyEvidence mirrors the root SBC-EVID-08 constant. The priority
	// trigger set stays in the root XDR engine (Option A); the local copy keeps
	// one named, contract-tested spelling of the evidence family in Layer 3.
	SBCFamilyEvidence = "SBC-EVID-08"

	// Exported spellings of the unexported contract constants. The internal
	// names stay unchanged so the Audit-07 source anchors remain literal.
	CheckpointVersion    = witnessCheckpointVersion
	CheckpointMaxBytes   = witnessCheckpointMaxBytes
	CheckpointMaxCounter = witnessCheckpointMaxCounter
	CheckpointIDBytes    = witnessCheckpointIDBytes
	ReceiptMaxBytes      = witnessReceiptMaxBytes
	QuoteKindNone        = witnessQuoteKindNone
	KeyBinding           = witnessKeyBinding
	MaxReasonBytes       = witnessMaxReasonBytes
)

func defaultWitnessFabricSettings() WitnessFabricSettings {
	return settings.DefaultWitnessFabricSettings()
}

func effectiveWitnessSettings(in RuntimeSettings) WitnessFabricSettings {
	return settings.EffectiveWitnessSettings(in)
}

func validateWitnessFabricSettings(in *WitnessFabricSettings) error {
	return settings.ValidateWitnessFabricSettings(in)
}

func validateWitnessEndpoint(in string) error {
	return settings.ValidateWitnessEndpoint(in)
}

func validateWitnessHost(host string) error {
	return settings.ValidateWitnessHost(host)
}

func witnessIPAllowed(ip netip.Addr) bool {
	return settings.WitnessIPAllowed(ip)
}

func witnessModeActive(in WitnessFabricSettings) bool {
	return settings.WitnessModeActive(in)
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	return secguard.AtomicWriteFile(path, data, mode)
}

func randomID() string {
	return state.RandomID()
}
