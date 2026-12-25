// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	ImportPreviewTTL      = 10 * time.Minute
	ImportPreviewCapacity = 8
	DriftWatchFloor       = 60
)

// PendingImport is a reviewed but not yet applied import. Holding the decoded
// revision server-side means apply can never install a revision other than the
// one that was previewed, even if the client resends different bytes.
type PendingImport struct {
	Token      string
	Revision   uint64
	Candidate  RuntimeSettings
	Diff       []FabricSettingDiff
	Expires    time.Time
	ModuleList []string
}

type ImportPreviewStore struct {
	mu      sync.Mutex
	secret  []byte
	pending map[string]PendingImport
}

func newImportPreviewStore() (*ImportPreviewStore, error) {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("import preview secret: %w", err)
	}
	return &ImportPreviewStore{secret: secret, pending: make(map[string]PendingImport)}, nil
}

// remember stores a reviewed import and returns its token. Expired entries are
// dropped on every call, and the store is bounded, so a client cannot grow it by
// previewing repeatedly.
//
// The token is derived from the reviewed revision's exact content. Binding it to
// a descriptor instead would let two previews that happen to share a revision and
// a change count collide on one token, and the apply would then install the other
// review's configuration.
func (s *ImportPreviewStore) Remember(candidate RuntimeSettings, diff []FabricSettingDiff, revision uint64, now time.Time) (PendingImport, error) {
	entry := PendingImport{
		Revision: revision, Candidate: candidate, Diff: diff,
		Expires: now.Add(ImportPreviewTTL),
	}
	content, err := json.Marshal(candidate)
	if err != nil {
		return PendingImport{}, err
	}
	entry.Token = importNonce(s.secret, content, revision, entry.Expires)
	entry.ModuleList = changedModuleList(diff)

	s.mu.Lock()
	defer s.mu.Unlock()
	for token, existing := range s.pending {
		if now.After(existing.Expires) {
			delete(s.pending, token)
		}
	}
	for len(s.pending) >= ImportPreviewCapacity {
		oldest := ""
		var oldestExpiry time.Time
		for token, existing := range s.pending {
			if oldest == "" || existing.Expires.Before(oldestExpiry) {
				oldest, oldestExpiry = token, existing.Expires
			}
		}
		delete(s.pending, oldest)
	}
	s.pending[entry.Token] = entry
	return entry, nil
}

// claim consumes a reviewed import. A token is single-use: the entry is removed
// whether or not the apply succeeds, so a failed apply must be previewed again.
func (s *ImportPreviewStore) Claim(token string, revision uint64, now time.Time) (PendingImport, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, exists := s.pending[token]
	if !exists {
		return PendingImport{}, errors.New("import preview is unknown or already used")
	}
	delete(s.pending, token)
	if now.After(entry.Expires) {
		return PendingImport{}, errors.New("import preview expired; preview the bundle again")
	}
	if entry.Revision != revision {
		return PendingImport{}, fmt.Errorf("runtime settings changed since the preview (reviewed revision %d, current %d)", entry.Revision, revision)
	}
	return entry, nil
}

// changedModuleList names the modules a diff touches. The keys are prefixed with
// the module name by the diff builder, so they are recovered from the key.
func changedModuleList(diff []FabricSettingDiff) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 8)
	for _, change := range diff {
		module, _, found := cutFabricKey(change.Key)
		if !found || seen[module] {
			continue
		}
		seen[module] = true
		out = append(out, module)
	}
	sort.Strings(out)
	return out
}

func cutFabricKey(key string) (string, string, bool) {
	for index := 0; index < len(key); index++ {
		if key[index] == '.' {
			return key[:index], key[index+1:], true
		}
	}
	return "", "", false
}

type FabricSearchResponse struct {
	Query     string            `json:"query"`
	Hits      []FabricSearchHit `json:"hits"`
	Truncated bool              `json:"truncated"`
}

type FabricImportPreviewResponse struct {
	Valid        bool                `json:"valid"`
	Token        string              `json:"token"`
	ExpiresAt    time.Time           `json:"expires_at"`
	SourceNode   string              `json:"source_node"`
	SourceRev    uint64              `json:"source_revision"`
	CurrentRev   uint64              `json:"current_revision"`
	Signer       string              `json:"signer"`
	Modules      []string            `json:"modules"`
	Diff         []FabricSettingDiff `json:"diff"`
	DiffComplete bool                `json:"diff_complete"`
}

const SettingsImportTokenMaxBytes = 256

type FabricImportApplyRequest struct {
	Token            string `json:"token"`
	ExpectedRevision uint64 `json:"expected_revision"`
}

type FabricDriftResponse struct {
	Status   string               `json:"status"`
	Revision uint64               `json:"revision"`
	Findings []FabricDriftFinding `json:"findings"`
	Checked  time.Time            `json:"checked_at"`
}
