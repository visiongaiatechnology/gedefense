// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// TLSHelloSummary is the engine-local projection of the L7 TLS ClientHello
// fields Kinetic correlates into L7 events. The root adapter in main_runtime.go
// maps the L7 DTO to this type; internal/kinetic does not import the L7 layer.
type TLSHelloSummary struct {
	SNI     string
	JA3Hash string
}

// SignalFinding is the engine-local projection of one L7 detection finding.
// Field names and meaning match the L7 finding; only the fields Kinetic reads
// are carried (RuleID, Score, Confidence, Location, EvidenceSHA256,
// FingerprintType, Fingerprint, Summary). Category and Severity come from the
// rule registry.
type SignalFinding struct {
	RuleID          string
	Score           int
	Confidence      int
	Location        string
	EvidenceSHA256  string
	FingerprintType string
	Fingerprint     string
	Summary         string
}
