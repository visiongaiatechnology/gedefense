// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package kinetic

// Welle 4 / K2 port pins: BlockCore prefers the additive containment command
// family and falls back to the legacy Add/Delete pair, preserving core errors.

import (
	"errors"
	"testing"
)

type legacyBlockCore struct {
	adds      []string
	deletes   []string
	addErr    error
	deleteErr error
}

func (c *legacyBlockCore) Add(target string) error {
	if c.addErr != nil {
		return c.addErr
	}
	c.adds = append(c.adds, target)
	return nil
}

func (c *legacyBlockCore) Delete(target string) error {
	if c.deleteErr != nil {
		return c.deleteErr
	}
	c.deletes = append(c.deletes, target)
	return nil
}

type additiveBlockCore struct {
	legacyBlockCore
	containAdds    []string
	containDeletes []string
}

func (c *additiveBlockCore) ContainAdd(target string) error {
	c.containAdds = append(c.containAdds, target)
	return nil
}

func (c *additiveBlockCore) ContainDelete(target string) error {
	c.containDeletes = append(c.containDeletes, target)
	return nil
}

func TestBlockCoreContainmentPrefersAdditiveAndFallsBack(t *testing.T) {
	t.Parallel()

	legacy := &legacyBlockCore{}
	if err := AddContainment(legacy, "203.0.113.10"); err != nil {
		t.Fatalf("legacy add: %v", err)
	}
	if err := DeleteContainment(legacy, "203.0.113.10"); err != nil {
		t.Fatalf("legacy delete: %v", err)
	}
	if len(legacy.adds) != 1 || legacy.adds[0] != "203.0.113.10" || len(legacy.deletes) != 1 || legacy.deletes[0] != "203.0.113.10" {
		t.Fatalf("legacy commands not used: adds=%v deletes=%v", legacy.adds, legacy.deletes)
	}

	additive := &additiveBlockCore{}
	if err := AddContainment(additive, "198.51.100.20"); err != nil {
		t.Fatalf("additive add: %v", err)
	}
	if err := DeleteContainment(additive, "198.51.100.20"); err != nil {
		t.Fatalf("additive delete: %v", err)
	}
	if len(additive.containAdds) != 1 || additive.containAdds[0] != "198.51.100.20" ||
		len(additive.containDeletes) != 1 || additive.containDeletes[0] != "198.51.100.20" {
		t.Fatalf("additive commands not used: adds=%v deletes=%v", additive.containAdds, additive.containDeletes)
	}
	if len(additive.adds) != 0 || len(additive.deletes) != 0 {
		t.Fatalf("additive core fell back to legacy commands: adds=%v deletes=%v", additive.adds, additive.deletes)
	}

	sentinel := errors.New("core transport unavailable")
	if err := AddContainment(&legacyBlockCore{addErr: sentinel}, "203.0.113.30"); !errors.Is(err, sentinel) {
		t.Fatalf("legacy add error = %v, want %v", err, sentinel)
	}
	if err := DeleteContainment(&legacyBlockCore{deleteErr: sentinel}, "203.0.113.30"); !errors.Is(err, sentinel) {
		t.Fatalf("legacy delete error = %v, want %v", err, sentinel)
	}
}
