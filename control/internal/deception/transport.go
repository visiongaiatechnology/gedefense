// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

// CanaryRootPath is the shipped core canary root
// (`packaging/tmpfiles/vgt-gedefense.conf`, 0750 root:gedefense). It is the
// same default the core uses when no `--canary-root` is passed; changing one
// side without the other fails the deployment visibly instead of silently.
const CanaryRootPath = "/var/lib/vgt/gedefense/canaries"

var (
	// ErrCanaryOutsideRoot is returned by the privileged transport when a canary
	// definition points outside the one directory the core may write. ApplyPolicy
	// treats this as a migration problem: the definition is skipped, logged and
	// reported through the evidence ledger instead of blocking service start.
	ErrCanaryOutsideRoot = errors.New("canary path is outside the privileged canary root")
	// ErrCanaryCoreUnavailable means the privileged broker cannot be reached.
	ErrCanaryCoreUnavailable = errors.New("canary privileged transport is unavailable")
)

// ------------------------------------------------------------------ transport

// CoreCanaryDeployer is the production CanaryDeployer: it hands the bounded
// decoy to the privileged core and lets the core pick the fd-relative write.
type CoreCanaryDeployer struct {
	core *coreipc.Client
}

func (d CoreCanaryDeployer) DeployCanary(
	path string,
	canaryType settings.CanaryType,
	ownerUID uint32,
	mode uint32,
	content []byte,
) error {
	_ = ownerUID // the privileged broker always creates the decoy as root
	clean := filepath.Clean(path)
	if !pathUnderCanaryRoot(clean) {
		return fmt.Errorf("%w: %s", ErrCanaryOutsideRoot, clean)
	}
	if d.core == nil {
		return ErrCanaryCoreUnavailable
	}
	if err := d.core.CanaryDeploy(clean, string(canaryType), mode, content); err != nil {
		return fmt.Errorf("canary deploy %s: %w", clean, err)
	}
	return nil
}

// CoreCanaryRemover removes one decoy through the privileged core.
type CoreCanaryRemover struct {
	core *coreipc.Client
}

func (r CoreCanaryRemover) RemoveCanary(path string) error {
	clean := filepath.Clean(path)
	if !pathUnderCanaryRoot(clean) {
		return fmt.Errorf("%w: %s", ErrCanaryOutsideRoot, clean)
	}
	if r.core == nil {
		return ErrCanaryCoreUnavailable
	}
	if err := r.core.CanaryRemove(clean); err != nil {
		return fmt.Errorf("canary remove %s: %w", clean, err)
	}
	return nil
}

func pathUnderCanaryRoot(path string) bool {
	if !coreipc.ValidCanaryTargetPath(path) {
		return false
	}
	return strings.HasPrefix(path, CanaryRootPath+"/")
}

// AttachCanaryBroker wires the privileged deploy/remove transport into the
// deception engine. It must run before the first ApplyPolicy projection so the
// engine never falls back to writing decoy files with the unprivileged identity.
func AttachCanaryBroker(engine *Engine, core *coreipc.Client) {
	if engine == nil || core == nil {
		return
	}
	engine.SetCanaryDeployer(CoreCanaryDeployer{core: core})
	engine.SetCanaryRemover(CoreCanaryRemover{core: core})
}

// StartCanarySensor wires the transport and starts the event poll loop. This is
// the single call the XDR engine needs in its Run loop.
func StartCanarySensor(ctx context.Context, core *coreipc.Client, engine *Engine, events state.EventSink) {
	if core == nil || engine == nil {
		return
	}
	AttachCanaryBroker(engine, core)
	NewSensor(core, engine, events).Start(ctx)
}
