// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

const RuntimeSettingsSchema = "vgt-gedefense-runtime-settings-v1"

var SupportedRuleModules = []string{
	"baseline",
	"command",
	"lineage",
	"masquerading",
	"origin",
	"threat-intel",
}

// The settings document version is bumped only when an upgrade actually has to
// migrate something. v13 adds the StyX kernel-egress namespace: a document
// written before it existed loads unchanged, receives the namespace with
// enabled=false/mode=off and therefore keeps the exact kernel behaviour of 5.2.0.
// v14 adds the Titan exec-gate namespace (docs/POINT1-TITAN-EXEC-GATE.md §7.1) with
// the same additive contract: enabled=false/mode=off and empty lists leave the
// kernel behaviour of a 5.2.0 node unchanged.
// v15 adds the ephemeral parser-cell namespace (docs/POINT2-PARSER-CELLS.md §6):
// enabled=false and no cell may be created; the helper is not contacted and the
// upgrade changes no host behaviour at all.
// v16 adds the Emergency Lockdown namespace (docs/POINT5-LOCKDOWN.md §7): enabled=false
// means no LOCKDOWN_* command, no trigger ticker traffic and no event; an upgrade keeps
// the exact host behaviour of 5.2.0 and the namespace is named in the migration record
// for a v15 document.
// v17 adds the Out-of-Band Witness namespace (docs/POINT4-WITNESS.md §7): enabled=false
// and mode=off mean no checkpoint, no witness request, no export and no event; an
// upgrade keeps the exact host behaviour of 5.2.0 and the namespace is named in the
// migration record for a v16 document.
// v18 adds the five 6.1.0 namespaces (docs/V6.1.0-BLUEPRINT.md §3.3):
// web_exposure (read-only sensor, enabled), worker_guard, tls_sensor and lpe_guard
// (disabled) and edge_proxy (enabled=false, loopback listener unbound). A v17
// document receives each namespace with its inert default and the migration record
// names it; no kernel or host behaviour changes on upgrade.
const FabricSettingsVersion = 18

const RuntimeSettingsHistoryLimit = 32

func NewSettingsStore(path, keyPath string, cfg config.Config) (*SettingsStore, error) {
	if path == "" {
		return nil, errors.New("runtime settings path is empty")
	}
	key, err := loadPrivateKeyFile(keyPath, 32)
	if err != nil {
		return nil, fmt.Errorf("runtime settings key: %w", err)
	}
	storage, err := secguard.NewStorageCipher(cfg.Runtime.StorageKeyFile, cfg.Node.Name)
	if err != nil {
		return nil, fmt.Errorf("runtime settings encryption: %w", err)
	}
	defaults := defaultRuntimeSettings(cfg)
	s := &SettingsStore{path: path, key: key, crypto: storage, defaults: cloneRuntimeSettings(defaults), current: defaults}
	if err := s.load(); err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err := s.persistLocked(s.current); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *SettingsStore) Get() RuntimeSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRuntimeSettings(s.current)
}

func (s *SettingsStore) History() []RuntimeSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneRuntimeSettingsHistory(s.history)
}

func (s *SettingsStore) Revision(revision uint64) (RuntimeSettings, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.current.Revision == revision {
		return cloneRuntimeSettings(s.current), nil
	}
	for i := len(s.history) - 1; i >= 0; i-- {
		if s.history[i].Revision == revision {
			return cloneRuntimeSettings(s.history[i]), nil
		}
	}
	return RuntimeSettings{}, os.ErrNotExist
}

func (s *SettingsStore) Update(next RuntimeSettings) (RuntimeSettings, error) {
	return s.updateLocked(next, 0, false)
}

// UpdateIfRevision atomically commits next only if the current revision still matches expectedRevision.
func (s *SettingsStore) UpdateIfRevision(expectedRevision uint64, next RuntimeSettings) (RuntimeSettings, error) {
	return s.updateLocked(next, expectedRevision, true)
}

func (s *SettingsStore) updateLocked(next RuntimeSettings, expectedRevision uint64, checkRevision bool) (RuntimeSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if checkRevision && (expectedRevision == 0 || s.current.Revision != expectedRevision) {
		return cloneRuntimeSettings(s.current), fmt.Errorf("runtime settings revision conflict: expected %d current %d", expectedRevision, s.current.Revision)
	}
	next.FabricVersion = FabricSettingsVersion
	if err := validateRuntimeSettings(&next); err != nil {
		return cloneRuntimeSettings(s.current), err
	}
	if effectiveForensicsSettings(next).Quarantine.RestoreFileMode & ^effectiveForensicsSettings(s.current).Quarantine.RestoreFileMode != 0 {
		return cloneRuntimeSettings(s.current), errors.New("quarantine restore permissions must not widen")
	}
	next.Revision = s.current.Revision + 1
	next.UpdatedAt = time.Now().UTC()
	oldHistory := cloneRuntimeSettingsHistory(s.history)
	s.history = append(s.history, cloneRuntimeSettings(s.current))
	if len(s.history) > RuntimeSettingsHistoryLimit {
		s.history = append([]RuntimeSettings(nil), s.history[len(s.history)-RuntimeSettingsHistoryLimit:]...)
	}
	if err := s.persistLocked(next); err != nil {
		s.history = oldHistory
		return cloneRuntimeSettings(s.current), err
	}
	return cloneRuntimeSettings(s.current), nil
}

func (s *SettingsStore) Rollback(revision uint64) (RuntimeSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var target *RuntimeSettings
	for i := len(s.history) - 1; i >= 0; i-- {
		if s.history[i].Revision == revision {
			copy := cloneRuntimeSettings(s.history[i])
			target = &copy
			break
		}
	}
	if target == nil {
		return cloneRuntimeSettings(s.current), os.ErrNotExist
	}
	next := cloneRuntimeSettings(*target)
	if effectiveForensicsSettings(next).Quarantine.RestoreFileMode & ^effectiveForensicsSettings(s.current).Quarantine.RestoreFileMode != 0 {
		return cloneRuntimeSettings(s.current), errors.New("quarantine restore permissions must not widen")
	}
	next.FabricVersion = FabricSettingsVersion
	next.Revision = s.current.Revision + 1
	next.UpdatedAt = time.Now().UTC()
	if err := validateRuntimeSettings(&next); err != nil {
		return cloneRuntimeSettings(s.current), err
	}
	oldHistory := cloneRuntimeSettingsHistory(s.history)
	s.history = append(s.history, cloneRuntimeSettings(s.current))
	if len(s.history) > RuntimeSettingsHistoryLimit {
		s.history = append([]RuntimeSettings(nil), s.history[len(s.history)-RuntimeSettingsHistoryLimit:]...)
	}
	if err := s.persistLocked(next); err != nil {
		s.history = oldHistory
		return cloneRuntimeSettings(s.current), err
	}
	return cloneRuntimeSettings(s.current), nil
}

func (s *SettingsStore) AddAllowlist(target string) (RuntimeSettings, string, error) {
	normalized, err := config.NormalizeTarget(target)
	if err != nil {
		return s.Get(), "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := cloneRuntimeSettings(s.current)
	for _, value := range next.ManagementAllowlist {
		if value == normalized {
			return next, normalized, nil
		}
	}
	next.ManagementAllowlist = append(next.ManagementAllowlist, normalized)
	next.Revision++
	next.UpdatedAt = time.Now().UTC()
	if err := s.persistLocked(next); err != nil {
		return cloneRuntimeSettings(s.current), "", err
	}
	return cloneRuntimeSettings(s.current), normalized, nil
}

func (s *SettingsStore) RemoveAllowlist(target string) (RuntimeSettings, string, error) {
	normalized, err := config.NormalizeTarget(target)
	if err != nil {
		return s.Get(), "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.current.ManagementAllowlist) <= 1 {
		return cloneRuntimeSettings(s.current), "", errors.New("the final management allowlist entry cannot be removed")
	}
	next := cloneRuntimeSettings(s.current)
	found := false
	out := next.ManagementAllowlist[:0]
	for _, value := range next.ManagementAllowlist {
		if value == normalized {
			found = true
			continue
		}
		out = append(out, value)
	}
	if !found {
		return cloneRuntimeSettings(s.current), "", os.ErrNotExist
	}
	next.ManagementAllowlist = append([]string(nil), out...)
	next.Revision++
	next.UpdatedAt = time.Now().UTC()
	if err := s.persistLocked(next); err != nil {
		return cloneRuntimeSettings(s.current), "", err
	}
	return cloneRuntimeSettings(s.current), normalized, nil
}

// ApplySafeV6DefaultsOnEnforce enables the non-breaking V6 defense subsystems
// when GeDefense arms into enforce (unless previously applied or already configured):
// StyX moves to monitor (with flow telemetry for C2/beacon detection), Titan Exec
// moves to contain, and Parser Cells enables fail-closed admission. Both Emergency
// Lockdown (which can sever remote SSH/HTTP via XDP_DROP on a single trigger)
// and Witness remain explicit opt-in until configured by the operator.
func (s *SettingsStore) ApplySafeV6DefaultsOnEnforce() (RuntimeSettings, bool, error) {
	if s == nil {
		return RuntimeSettings{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current.V6AutoArmedApplied {
		return cloneRuntimeSettings(s.current), false, nil
	}
	next := cloneRuntimeSettings(s.current)
	activated := false

	styx := effectiveStyxFabricSettings(next)
	if !styx.Enabled && styx.Mode == StyxModeOff {
		styx.Enabled = true
		styx.Mode = StyxModeMonitor
		styx.LogFlows = true
		next.Styx = &styx
		activated = true
	}

	titan := effectiveTitanExecFabricSettings(next)
	if !titan.Enabled && titan.Mode == TitanExecModeOff {
		titan.Enabled = true
		titan.Mode = TitanExecModeContain
		next.TitanExec = &titan
		activated = true
	}

	parserCells := effectiveParserCellsSettings(next)
	if !parserCells.Enabled {
		parserCells.Enabled = true
		next.ParserCells = &parserCells
		activated = true
	}

	next.V6AutoArmedApplied = true
	next.FabricVersion = FabricSettingsVersion
	if err := validateRuntimeSettings(&next); err != nil {
		return cloneRuntimeSettings(s.current), false, err
	}
	next.Revision = s.current.Revision + 1
	next.UpdatedAt = time.Now().UTC()
	oldHistory := cloneRuntimeSettingsHistory(s.history)
	s.history = append(s.history, cloneRuntimeSettings(s.current))
	if len(s.history) > RuntimeSettingsHistoryLimit {
		s.history = append([]RuntimeSettings(nil), s.history[len(s.history)-RuntimeSettingsHistoryLimit:]...)
	}
	if err := s.persistLocked(next); err != nil {
		s.history = oldHistory
		return cloneRuntimeSettings(s.current), false, err
	}
	return cloneRuntimeSettings(s.current), activated, nil
}

const (
	TemporaryAllowlistStateSchema  = "vgt-gedefense-temporary-allowlist-v1"
	TemporaryAllowlistStatePurpose = "temporary-allowlist"
)

type PersistedTemporaryAllowlistEntry struct {
	Target     string    `json:"target"`
	AddedAt    time.Time `json:"added_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Reason     string    `json:"reason,omitempty"`
	Provenance string    `json:"provenance,omitempty"`
	Generation uint64    `json:"generation"`
}

type PersistedTemporaryAllowlistEnvelope struct {
	Schema  string                             `json:"schema"`
	Entries []PersistedTemporaryAllowlistEntry `json:"entries"`
	MAC     string                             `json:"mac"`
}

func (s *SettingsStore) temporaryAllowlistPath() string {
	return s.path + ".temporary-allowlist.json"
}

func canonicalTemporaryAllowlistEntries(entries []PersistedTemporaryAllowlistEntry) []PersistedTemporaryAllowlistEntry {
	out := make([]PersistedTemporaryAllowlistEntry, 0, len(entries))
	for _, entry := range entries {
		copy := entry
		copy.AddedAt = copy.AddedAt.UTC()
		copy.ExpiresAt = copy.ExpiresAt.UTC()
		out = append(out, copy)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Target < out[j].Target
	})
	return out
}

func (s *SettingsStore) macTemporaryAllowlist(entries []PersistedTemporaryAllowlistEntry) ([]byte, error) {
	canonical := canonicalTemporaryAllowlistEntries(entries)
	data, err := json.Marshal(canonical)
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, s.key)
	mac.Write([]byte(TemporaryAllowlistStateSchema))
	mac.Write([]byte{0})
	mac.Write(data)
	return mac.Sum(nil), nil
}

// LoadTemporaryAllowlist reads and authenticates persisted temporary allowlist entries.
func (s *SettingsStore) LoadTemporaryAllowlist() ([]PersistedTemporaryAllowlistEntry, error) {
	if s == nil {
		return nil, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	path := s.temporaryAllowlistPath()
	data, err := secguard.ReadBoundedPrivateFile(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if s.crypto != nil {
		plain, _, decryptErr := s.crypto.Decrypt(path, TemporaryAllowlistStatePurpose, data, nil)
		if decryptErr != nil {
			return nil, fmt.Errorf("temporary allowlist decrypt: %w", decryptErr)
		}
		data = plain
	}
	var env PersistedTemporaryAllowlistEnvelope
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, fmt.Errorf("temporary allowlist decode: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, errors.New("temporary allowlist state contains trailing data")
	}
	if env.Schema != TemporaryAllowlistStateSchema {
		return nil, errors.New("temporary allowlist schema mismatch")
	}
	expectedMAC, err := s.macTemporaryAllowlist(env.Entries)
	if err != nil {
		return nil, err
	}
	providedMAC, err := hex.DecodeString(env.MAC)
	if err != nil || !hmac.Equal(expectedMAC, providedMAC) {
		return nil, errors.New("temporary allowlist authentication failed")
	}
	out := make([]PersistedTemporaryAllowlistEntry, 0, len(env.Entries))
	for _, entry := range env.Entries {
		target, targetErr := temporaryAllowlistTarget(entry.Target)
		if targetErr != nil || entry.ExpiresAt.IsZero() || entry.Generation == 0 {
			return nil, errors.New("temporary allowlist entry is invalid")
		}
		entry.Target = target
		entry.AddedAt = entry.AddedAt.UTC()
		entry.ExpiresAt = entry.ExpiresAt.UTC()
		out = append(out, entry)
	}
	return out, nil
}

// SaveTemporaryAllowlist atomically persists authenticated temporary allowlist entries.
func (s *SettingsStore) SaveTemporaryAllowlist(entries []PersistedTemporaryAllowlistEntry) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	canonical := canonicalTemporaryAllowlistEntries(entries)
	mac, err := s.macTemporaryAllowlist(canonical)
	if err != nil {
		return err
	}
	env := PersistedTemporaryAllowlistEnvelope{
		Schema:  TemporaryAllowlistStateSchema,
		Entries: canonical,
		MAC:     hex.EncodeToString(mac),
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := s.temporaryAllowlistPath()
	if s.crypto != nil {
		data, err = s.crypto.Encrypt(path, TemporaryAllowlistStatePurpose, 0, data)
		if err != nil {
			return err
		}
		data = append(data, '\n')
	}
	return secguard.AtomicWriteFile(path, data, 0o600)
}
