// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package integrity

import (
	"errors"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// ApplyPolicy republishes the administrable boot evidence requirements. The
// collector's TTL is live, so the next collection observes the new lifetime.
func (c *BootTrustCollector) ApplyPolicy(policy settings.BootTrustFabricSettings) error {
	if c == nil {
		return nil
	}
	if policy.TTLSeconds < settings.BootTrustTTLFloorSeconds {
		return errors.New("boot evidence cache lifetime is below the safe floor")
	}
	c.mu.Lock()
	c.ttl = time.Duration(policy.TTLSeconds) * time.Second
	c.settings = settings.CloneBootTrustFabricSettings(policy)
	// Force the next collection to re-probe rather than serving evidence that was
	// gathered under a different requirement set.
	c.expires = time.Time{}
	c.mu.Unlock()
	return nil
}

// Policy returns the active boot evidence requirements.
func (c *BootTrustCollector) Policy() settings.BootTrustFabricSettings {
	if c == nil {
		return settings.BootTrustFabricSettings{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return settings.CloneBootTrustFabricSettings(c.settings)
}

// formatPCRSelection keeps the attestation formatting call site local to the
// target package; the canonical implementation is settings.FormatPCRSelection.
func formatPCRSelection(pcrs []int) string {
	return settings.FormatPCRSelection(pcrs)
}
