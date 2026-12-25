package l7

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

const (
	maxTLSFingerprintFileBytes = 4 << 20
	tlsBehaviorWindow          = 10 * time.Second
	tlsHostCorrelationWindow   = 60 * time.Second
	tlsSNIStrikeWindow         = 5 * time.Minute
	maxTLSCipherSuites         = 512
	maxTLSExtensions           = 256
	maxTLSGroups               = 256
	maxTLSPointFormats         = 64
)

// TLSClientHelloSummary is the bounded metadata extracted from one TLS
// ClientHello. Payload bytes are never retained after inspection.
type TLSClientHelloSummary struct {
	JA3Hash         string   `json:"ja3_hash"`
	RawJA3String    string   `json:"raw_ja3_string"`
	SNI             string   `json:"sni,omitempty"`
	HasALPN         bool     `json:"has_alpn"`
	HasGREASE       bool     `json:"has_grease"`
	CipherSuites    []uint16 `json:"cipher_suites,omitempty"`
	Extensions      []uint16 `json:"extensions,omitempty"`
	Curves          []uint16 `json:"curves,omitempty"`
	PointFormats    []uint8  `json:"point_formats,omitempty"`
	Malformed       bool     `json:"malformed"`
	DirectIPInSNI   bool     `json:"direct_ip_in_sni"`
	StructuralSpoof bool     `json:"structural_spoof"`
	MaliciousThreat string   `json:"malicious_threat,omitempty"`
}

type TLSBehaviorState struct {
	Handshakes      int
	Requests        int
	LastReset       time.Time
	FirstSeen       time.Time
	LastSeen        time.Time
	LastTLS         time.Time
	LastSNI         string
	LastJA3         string
	LastFloodAt     time.Time
	SNIViolations   int
	SNIWindowStart  time.Time
	LastSNIStrikeAt time.Time
}

type TLSFingerprintSignature struct {
	JA3      string `json:"ja3"`
	Name     string `json:"name"`
	Severity string `json:"severity,omitempty"`
}

type TLSFingerprintProfile struct {
	JA3           string `json:"ja3"`
	Name          string `json:"name"`
	RequireALPN   bool   `json:"require_alpn"`
	RequireGREASE bool   `json:"require_grease"`
}

type TLSFingerprintSet struct {
	Version    int                       `json:"version"`
	Signatures []TLSFingerprintSignature `json:"signatures"`
	Profiles   []TLSFingerprintProfile   `json:"profiles"`
}

// TLSSecurityEngine provides native, bounded TLS/SNI/JA3 telemetry. JA3 data
// is operator supplied from a local file. GeDefense deliberately ships no
// made-up "malicious" hashes and never performs a network lookup here.
type TLSSecurityEngine struct {
	mu                 sync.RWMutex
	allowedDomains     map[string]struct{}
	maliciousJA3       map[string]TLSFingerprintSignature
	profiles           map[string]TLSFingerprintProfile
	behavior           map[string]*TLSBehaviorState
	behaviorRing       []string
	behaviorNext       int
	floodThreshold     int
	sniStrikeThreshold int
	antiSpoof          bool
	maxTrackedClients  int
	fingerprintVersion int
	fingerprintSource  string
}

func NewTLSSecurityEngine(allowedDomains []string, floodThreshold, sniStrikeThreshold int, antiSpoof bool, maxTracked ...int) *TLSSecurityEngine {
	if floodThreshold <= 0 {
		floodThreshold = 15
	}
	if sniStrikeThreshold <= 0 {
		sniStrikeThreshold = 10
	}
	limit := 65536
	if len(maxTracked) > 0 && maxTracked[0] > 0 {
		limit = maxTracked[0]
	}
	eng := &TLSSecurityEngine{
		allowedDomains:     make(map[string]struct{}),
		maliciousJA3:       make(map[string]TLSFingerprintSignature),
		profiles:           make(map[string]TLSFingerprintProfile),
		behavior:           make(map[string]*TLSBehaviorState),
		behaviorRing:       make([]string, 0, limit),
		floodThreshold:     floodThreshold,
		sniStrikeThreshold: sniStrikeThreshold,
		antiSpoof:          antiSpoof,
		maxTrackedClients:  limit,
	}
	for _, d := range allowedDomains {
		d = config.NormalizeTLSHostname(d)
		if d != "" {
			eng.allowedDomains[d] = struct{}{}
		}
	}
	return eng
}

// UpdatePolicy republishes the administrable TLS detection policy. The write
// lock guarantees that a handshake in flight observes either the previous
// policy or the new one, never a mixture of the two.
func (e *TLSSecurityEngine) UpdatePolicy(allowedDomains []string, floodThreshold, sniStrikeThreshold int, antiSpoof bool) {
	if e == nil {
		return
	}
	if floodThreshold <= 0 {
		floodThreshold = 15
	}
	if sniStrikeThreshold <= 0 {
		sniStrikeThreshold = 10
	}
	domains := make(map[string]struct{}, len(allowedDomains))
	for _, domain := range allowedDomains {
		domain = config.NormalizeTLSHostname(domain)
		if domain != "" {
			domains[domain] = struct{}{}
		}
	}
	e.mu.Lock()
	e.allowedDomains = domains
	e.floodThreshold = floodThreshold
	e.sniStrikeThreshold = sniStrikeThreshold
	e.antiSpoof = antiSpoof
	e.mu.Unlock()
}

// KnowsFingerprint reports whether a JA3 hash is present in the local signature
// set or the local behavioural profile set. It is the only authority for the
// administrable unknown-fingerprint behaviour.
func (e *TLSSecurityEngine) KnowsFingerprint(ja3 string) bool {
	if e == nil || ja3 == "" {
		return false
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	if _, ok := e.maliciousJA3[ja3]; ok {
		return true
	}
	_, ok := e.profiles[ja3]
	return ok
}

func isValidJA3Hash(v string) bool {
	if len(v) != 32 {
		return false
	}
	_, err := hex.DecodeString(v)
	return err == nil
}

// LoadFingerprintFile replaces the complete local JA3 signature/profile set
// atomically after strict validation. Symlinks and oversized files are rejected.
func (e *TLSSecurityEngine) LoadFingerprintFile(path string) error {
	if e == nil || strings.TrimSpace(path) == "" {
		return nil
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("open TLS fingerprint set: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("TLS fingerprint set must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > maxTLSFingerprintFileBytes {
		return fmt.Errorf("TLS fingerprint set size must be 1..%d bytes", maxTLSFingerprintFileBytes)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return errors.New("TLS fingerprint set must not be group- or world-writable")
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open TLS fingerprint set: %w", err)
	}
	defer f.Close()
	openedInfo, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat opened TLS fingerprint set: %w", err)
	}
	if !os.SameFile(info, openedInfo) {
		return errors.New("TLS fingerprint set changed between validation and open")
	}
	dec := json.NewDecoder(io.LimitReader(f, maxTLSFingerprintFileBytes+1))
	dec.DisallowUnknownFields()
	var set TLSFingerprintSet
	if err := dec.Decode(&set); err != nil {
		return fmt.Errorf("decode TLS fingerprint set: %w", err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return fmt.Errorf("decode TLS fingerprint set: %w", err)
	}
	if set.Version != 1 {
		return fmt.Errorf("unsupported TLS fingerprint set version %d", set.Version)
	}
	if len(set.Signatures) > 10000 || len(set.Profiles) > 10000 {
		return errors.New("TLS fingerprint set exceeds 10000 signatures/profiles")
	}

	sigs := make(map[string]TLSFingerprintSignature, len(set.Signatures))
	for _, sig := range set.Signatures {
		sig.JA3 = strings.ToLower(strings.TrimSpace(sig.JA3))
		sig.Name = strings.TrimSpace(sig.Name)
		if !isValidJA3Hash(sig.JA3) || sig.Name == "" || len(sig.Name) > 200 {
			return fmt.Errorf("invalid TLS JA3 signature entry %q", sig.JA3)
		}
		switch sig.Severity {
		case "", "low", "medium", "high", "critical":
		default:
			return fmt.Errorf("invalid TLS JA3 severity %q", sig.Severity)
		}
		if _, exists := sigs[sig.JA3]; exists {
			return fmt.Errorf("duplicate TLS JA3 signature %q", sig.JA3)
		}
		sigs[sig.JA3] = sig
	}
	profiles := make(map[string]TLSFingerprintProfile, len(set.Profiles))
	for _, profile := range set.Profiles {
		profile.JA3 = strings.ToLower(strings.TrimSpace(profile.JA3))
		profile.Name = strings.TrimSpace(profile.Name)
		if !isValidJA3Hash(profile.JA3) || profile.Name == "" || len(profile.Name) > 200 {
			return fmt.Errorf("invalid TLS JA3 profile entry %q", profile.JA3)
		}
		if _, exists := profiles[profile.JA3]; exists {
			return fmt.Errorf("duplicate TLS JA3 profile %q", profile.JA3)
		}
		profiles[profile.JA3] = profile
	}

	e.mu.Lock()
	e.maliciousJA3 = sigs
	e.profiles = profiles
	e.fingerprintVersion = set.Version
	e.fingerprintSource = path
	e.mu.Unlock()
	return nil
}

func (e *TLSSecurityEngine) FingerprintStatus() (version int, source string, signatures, profiles int) {
	if e == nil {
		return 0, "", 0, 0
	}
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.fingerprintVersion, e.fingerprintSource, len(e.maliciousJA3), len(e.profiles)
}

func isGREASE(v uint16) bool { return (v&0x0f0f) == 0x0a0a && byte(v>>8) == byte(v) }

// ParseClientHello parses one complete TLS ClientHello record. It uses only
// length-checked slices, strips GREASE values from JA3 as required by JA3, and
// does not retain packet payloads.
