// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// ApplyPolicy reconciles the enrolled grid with an administrable revision and
// publishes the response posture. A canary whose type, owner or mode changed is
// re-enrolled so its signed token matches the new definition.
func (d *Engine) ApplyPolicy(fabric settings.DeceptionFabricSettings) (int, int, error) {
	if d == nil {
		return 0, 0, nil
	}
	desired := make(map[string]settings.CanarySettings, len(fabric.Canaries))
	for _, canary := range fabric.Canaries {
		if !canary.Enabled {
			continue
		}
		desired[filepath.Clean(canary.Path)] = canary
	}

	type reEnroll struct{ need bool }
	actions := make(map[string]reEnroll, len(desired))
	d.mu.RLock()
	for path := range desired {
		token, exists := d.canaries[path]
		canary := desired[path]
		actions[path] = reEnroll{need: !exists || string(token.Type) != canary.Type || token.OwnerUID != canary.OwnerUID || token.FileMode != canary.FileMode}
	}
	removed := make([]string, 0, len(d.canaries))
	for path := range d.canaries {
		if _, keep := desired[path]; !keep {
			removed = append(removed, path)
		}
	}
	d.mu.RUnlock()

	deployer, remover := d.canaryHooks()
	registered := 0
	for path, action := range actions {
		if !action.need {
			continue
		}
		if err := d.UnregisterCanary(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return registered, 0, err
		}
		canary := desired[path]
		if _, err := d.RegisterCanary(path, settings.CanaryType(canary.Type), canary.OwnerUID, canary.FileMode); err != nil {
			return registered, 0, err
		}
		if deployer != nil {
			// The privileged broker creates root-owned decoys and only accepts
			// the shipped private modes. A wider mode is a configuration error,
			// not something to silently rewrite.
			if canary.FileMode != 0o600 && canary.FileMode != 0o640 {
				return registered, 0, NewValidationException(
					fmt.Sprintf("canary %s file mode must be 0600 or 0640 for the privileged transport", path), nil)
			}
			content := d.CanaryContent(path, settings.CanaryType(canary.Type))
			if deployErr := deployer.DeployCanary(path, settings.CanaryType(canary.Type), canary.OwnerUID, canary.FileMode, content); deployErr != nil {
				if errors.Is(deployErr, ErrCanaryOutsideRoot) {
					// A persisted definition from an older release pointed at a
					// host path the privileged broker must not write. Skip it,
					// keep the token out of the grid (no fake enrollment) and make
					// the migration visible instead of failing the whole apply.
					_ = d.UnregisterCanary(path)
					log.Printf("[VGT-DECEPTION] canary %s skipped: %v (move it under %s)", path, deployErr, CanaryRootPath)
					continue
				}
				return registered, 0, deployErr
			}
		} else if err := DeployCanaryFile(path, settings.CanaryType(canary.Type)); err != nil {
			return registered, 0, err
		}
		registered++
	}
	for _, path := range removed {
		if remover != nil {
			if err := remover.RemoveCanary(path); err != nil && !errors.Is(err, ErrCanaryOutsideRoot) {
				log.Printf("[VGT-DECEPTION] canary %s removal skipped: %v", path, err)
			}
		}
		if err := d.UnregisterCanary(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return registered, 0, err
		}
	}

	d.mu.Lock()
	d.policy = deceptionPolicy{
		enabled: fabric.Enabled, containment: fabric.ContainmentLevel,
		correlateRemoteIP: fabric.CorrelateRemoteIP,
		unauthorizedScore: fabric.UnauthorizedScore, systemAccessorScore: fabric.SystemAccessorScore,
	}
	d.mu.Unlock()
	return registered, len(removed), nil
}
