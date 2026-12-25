// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// Engine orchestrates honeypot decoys, canary validation and high-confidence
// deception telemetry. It depends only on the consumer-side ports defined in
// ports.go plus the Layer-2 canary DTOs/transport hooks.
type Engine struct {
	mu           sync.RWMutex
	hmacKey      []byte
	canaries     map[string]settings.CanaryToken // normalized path -> token
	canariesByID map[string]settings.CanaryToken // token ID -> token
	responses    ResponsePort
	correlator   CorrelatorPort
	incidentSink IncidentSink
	policy       deceptionPolicy
	// canaryDeployer/canaryRemover are set once by the privileged transport
	// wiring (AttachCanaryBroker). A nil hook means "local fallback only".
	canaryDeployer settings.CanaryDeployer
	canaryRemover  settings.CanaryRemover
}

func NewEngine(
	hmacKey []byte,
	responses ResponsePort,
	correlator CorrelatorPort,
	incidentSink IncidentSink,
) (*Engine, error) {
	if len(hmacKey) < 16 {
		return nil, NewSecurityException("deception master HMAC key too short (min 16 bytes)", nil)
	}
	keyCopy := make([]byte, len(hmacKey))
	copy(keyCopy, hmacKey)

	return &Engine{
		hmacKey:      keyCopy,
		canaries:     make(map[string]settings.CanaryToken),
		canariesByID: make(map[string]settings.CanaryToken),
		responses:    responses,
		correlator:   correlator,
		incidentSink: incidentSink,
		policy: deceptionPolicy{
			enabled: true, containment: settings.DeceptionContainmentContainAndBlock, correlateRemoteIP: true,
			unauthorizedScore: 200, systemAccessorScore: 160,
		},
	}, nil
}

// policySnapshot returns a consistent copy of the administrable response posture.
func (d *Engine) policySnapshot() deceptionPolicy {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.policy
}

// SetCanaryDeployer installs the privileged deployment transport. It must be
// called before the first ApplyPolicy() projection so no decoy is ever written
// with the unprivileged control identity.
func (d *Engine) SetCanaryDeployer(deployer settings.CanaryDeployer) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.canaryDeployer = deployer
	d.mu.Unlock()
}

// SetCanaryRemover installs the privileged removal transport.
func (d *Engine) SetCanaryRemover(remover settings.CanaryRemover) {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.canaryRemover = remover
	d.mu.Unlock()
}

func (d *Engine) canaryHooks() (settings.CanaryDeployer, settings.CanaryRemover) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.canaryDeployer, d.canaryRemover
}

// ListCanaries returns the enrolled canaries in deterministic path order.
func (d *Engine) ListCanaries() []settings.CanaryInventory {
	if d == nil {
		return nil
	}
	d.mu.RLock()
	out := make([]settings.CanaryInventory, 0, len(d.canaries))
	for _, token := range d.canaries {
		out = append(out, settings.CanaryInventory{
			Path: token.Path, Type: string(token.Type), TokenID: token.ID,
			CreatedAt: token.CreatedAt.UTC().Format(time.RFC3339), OwnerUID: token.OwnerUID, FileMode: token.FileMode,
		})
	}
	d.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// UnregisterCanary removes one decoy from the active grid. The decoy file on
// disk is deliberately left in place: removing it would destroy forensic
// evidence that a canary was ever deployed.
func (d *Engine) UnregisterCanary(path string) error {
	if d == nil {
		return nil
	}
	normPath := filepath.Clean(path)
	d.mu.Lock()
	defer d.mu.Unlock()
	token, exists := d.canaries[normPath]
	if !exists {
		return os.ErrNotExist
	}
	delete(d.canaries, normPath)
	delete(d.canariesByID, token.ID)
	return nil
}

// SignCanaryPayload generates a constant-time HMAC-SHA256 signature for decoy validation.
func (d *Engine) SignCanaryPayload(path string, canaryType settings.CanaryType, createdAt time.Time) string {
	mac := hmac.New(sha256.New, d.hmacKey)
	mac.Write([]byte(canaryTokenMACDomain))
	mac.Write([]byte(filepath.Clean(path) + "|"))
	mac.Write([]byte(string(canaryType) + "|"))
	mac.Write([]byte(fmt.Sprintf("%d", createdAt.UnixNano())))
	return hex.EncodeToString(mac.Sum(nil))
}

// RegisterCanary adds a designated decoy path to the active deception grid.
func (d *Engine) RegisterCanary(path string, canaryType settings.CanaryType, ownerUID uint32, mode uint32) (*settings.CanaryToken, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	normPath := filepath.Clean(path)
	if strings.TrimSpace(normPath) == "" || normPath == "." || normPath == "/" {
		return nil, NewValidationException("invalid empty or root canary path", nil)
	}

	now := time.Now().UTC()
	sig := d.SignCanaryPayload(normPath, canaryType, now)
	tokenID := sig[:24]

	token := settings.CanaryToken{
		ID:               tokenID,
		Path:             normPath,
		Type:             canaryType,
		CreatedAt:        now,
		PayloadSignature: sig,
		OwnerUID:         ownerUID,
		FileMode:         mode,
	}

	d.canaries[normPath] = token
	d.canariesByID[tokenID] = token
	return &token, nil
}

// IsCanaryPath checks if a path is actively monitored by the deception grid.
func (d *Engine) IsCanaryPath(path string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, found := d.canaries[filepath.Clean(path)]
	return found
}
