// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

import "time"

const (
	PairSchema        = "vgt-guardian-pair-v1"
	MessageSchema     = "vgt-guardian-msg-v1"
	CompactPairPrefix = "vgtg1:"
	AuthDomain        = "VGT-GUARDIAN-AUTH-V1\n"

	DefaultListenAddr = "0.0.0.0:9846"
	DefaultPort       = 9846
	MaxClients             = 16
	MaxFrameBytes          = 4096
	MaxHandshakeFrameBytes = 12288 // accommodates ML-DSA-87 (4627 B sig / 2592 B pubkey) base64 JSON frame
	MaxLabelLen            = 48
	PairTokenBytes    = 32
	PairTokenTTL      = 120 * time.Second
	MaxPairAttempts   = 3
	HeartbeatInterval = 30 * time.Second
	HandshakeTimeout  = 10 * time.Second
	WriteTimeout      = 10 * time.Second
	MaxHandshakesPerS = 2
	AuthNonceBytes    = 32

	ProductLinux = "gedefense-linux"
)

// Config holds the persisted Guardian listener configuration. Enabled defaults
// to false (zero listening port until explicitly enabled by an operator).
type Config struct {
	Enabled            bool   `json:"enabled"`
	ListenAddr         string `json:"listen_addr"`
	AdvertisedEndpoint string `json:"advertised_endpoint"`
}

// DefaultConfig returns the safe default-off Guardian configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:    false,
		ListenAddr: DefaultListenAddr,
	}
}

// PairedClient stores only public identity metadata for an authorized Guardian
// receiver (PC or mobile). No private key ever enters this record.
type PairedClient struct {
	ID              string    `json:"id"`
	Label           string    `json:"label"`
	ClientKeySHA256 string    `json:"client_key_sha256"`
	MLDSA87PubB64   string    `json:"ml_dsa_87_public_key_base64"`
	PairedAt        time.Time `json:"paired_at"`
	LastSeen        time.Time `json:"last_seen,omitempty"`
	Connected       bool      `json:"connected"`
}

// PairDocument is the JSON pairing artifact embedded into the QR code,
// vgtg1:... compact string and hardened .vgtg.json download file.
type PairDocument struct {
	Schema          string   `json:"schema"`
	NodeID          string   `json:"node_id"`
	Product         string   `json:"product"`
	Endpoints       []string `json:"endpoints"`
	ServerKeySHA256 string   `json:"server_key_sha256"`
	TLSCertSHA256   string   `json:"tls_cert_sha256"`
	PairToken       string   `json:"pair_token"`
	ExpiresAt       string   `json:"expires_at"`
}

// QRMatrix is the pure module grid emitted by the local Go QR encoder. The
// dashboard renders it as SVG rect elements via createElementNS (zero innerHTML,
// zero external CDN dependencies).
type QRMatrix struct {
	Version int      `json:"version"`
	Size    int      `json:"size"`
	Rows    []string `json:"rows"`
}

// PairOffer is returned once to the authenticated operator when starting a
// pairing window. PairToken is never persisted to disk and never logged.
type PairOffer struct {
	Document  PairDocument `json:"document"`
	Compact   string       `json:"compact"`
	QR        QRMatrix     `json:"qr"`
	ExpiresAt time.Time    `json:"expires_at"`
	TTLSec    int          `json:"ttl_seconds"`
	Filename  string       `json:"filename"`
}

// PairingStatus reports non-secret state about the active pairing window.
type PairingStatus struct {
	Active       bool       `json:"active"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	RemainingSec int        `json:"remaining_seconds"`
	AttemptsLeft int        `json:"attempts_left,omitempty"`
}

// StatusResponse is the public-metadata status projection for GET /api/v1/guardian/status.
type StatusResponse struct {
	Config          Config         `json:"config"`
	Listening       bool           `json:"listening"`
	ListenError     string         `json:"listen_error,omitempty"`
	NodeID          string         `json:"node_id"`
	ServerKeySHA256 string         `json:"server_key_sha256"`
	TLSCertSHA256   string         `json:"tls_cert_sha256"`
	Pairing         PairingStatus  `json:"pairing"`
	Clients         []PairedClient `json:"clients"`
	MaxClients      int            `json:"max_clients"`
	ConnectedCount  int            `json:"connected_count"`
	Protocol        string         `json:"protocol"`
	ReadOnly        bool           `json:"read_only"`
}

// Message is the unified vgt-guardian-msg-v1 read-only payload pushed from a
// GeDefense sender to authenticated Guardian clients.
type Message struct {
	Schema          string `json:"schema"`
	Type            string `json:"type"` // snapshot | alert | heartbeat
	NodeID          string `json:"node_id"`
	Product         string `json:"product"`
	Version         string `json:"version"`
	BootNonce       string `json:"boot_nonce"`
	Seq             uint64 `json:"seq"`
	SentAt          string `json:"sent_at"`
	Level           string `json:"level,omitempty"`
	Phase           string `json:"phase,omitempty"`
	ProtectionLevel string `json:"protection_level,omitempty"`
	ModulesActive   int    `json:"modules_active,omitempty"`
	ModulesTotal    int    `json:"modules_total,omitempty"`
	Blocked24h      int    `json:"blocked_24h,omitempty"`
	ActiveBans      int    `json:"active_bans,omitempty"`
	HardeningScore  int    `json:"hardening_score,omitempty"`
	OpenCritical    int    `json:"open_critical,omitempty"`
	Severity        string `json:"severity,omitempty"`
	Code            string `json:"code,omitempty"`
	Mitigated       bool   `json:"mitigated,omitempty"`
	Action          string `json:"action,omitempty"`
	Summary         string `json:"summary,omitempty"`
}

// SnapshotProvider supplies the sanitized, read-only status message content
// from the host control plane without exposing tokens, keys or raw logs.
type SnapshotProvider func() Message
