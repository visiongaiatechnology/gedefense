// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/coreipc"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func TestCanaryRootAndSentinels(t *testing.T) {
	if CanaryRootPath != "/var/lib/vgt/gedefense/canaries" {
		t.Fatalf("CanaryRootPath=%q", CanaryRootPath)
	}
	if got := ErrCanaryOutsideRoot.Error(); got != "canary path is outside the privileged canary root" {
		t.Fatalf("ErrCanaryOutsideRoot=%q", got)
	}
	if got := ErrCanaryCoreUnavailable.Error(); got != "canary privileged transport is unavailable" {
		t.Fatalf("ErrCanaryCoreUnavailable=%q", got)
	}
}

func TestPathUnderCanaryRoot(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{CanaryRootPath + "/x.env", true},
		{CanaryRootPath + "/sub/dir/x", true},
		{CanaryRootPath, false},
		{CanaryRootPath + "/", false},
		{CanaryRootPath + "/../etc/shadow.bak", false},
		{CanaryRootPath + "/sub/../x.env", false},
		{CanaryRootPath + "x/y", false},
		{CanaryRootPath + "-evil/x.env", false},
		{"/etc/shadow.bak", false},
		{"var/lib/vgt/gedefense/canaries/x.env", false},
		{"", false},
		{"/", false},
	}
	for _, tc := range cases {
		if got := pathUnderCanaryRoot(tc.path); got != tc.want {
			t.Errorf("pathUnderCanaryRoot(%q)=%v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestCoreCanaryTransportRejectsOutsideRootBeforeIPC(t *testing.T) {
	path := CanaryRootPath + "/x.env"
	outside := "/etc/shadow.bak"
	deployers := []CoreCanaryDeployer{{}, {core: &coreipc.Client{}}}
	for _, deployer := range deployers {
		err := deployer.DeployCanary(outside, settings.CanaryShadow, 0, 0o600, []byte("decoy"))
		if !errors.Is(err, ErrCanaryOutsideRoot) {
			t.Fatalf("outside-root deploy error=%v, want ErrCanaryOutsideRoot", err)
		}
		if !strings.Contains(err.Error(), outside) {
			t.Fatalf("outside-root deploy error lost path: %v", err)
		}
		for _, traversal := range []string{CanaryRootPath + "/../etc/shadow", CanaryRootPath + "-evil/x.env"} {
			if err := deployer.DeployCanary(traversal, settings.CanaryShadow, 0, 0o600, []byte("decoy")); !errors.Is(err, ErrCanaryOutsideRoot) {
				t.Fatalf("traversal/prefix path %q error=%v, want ErrCanaryOutsideRoot", traversal, err)
			}
		}
	}
	if err := (CoreCanaryDeployer{}).DeployCanary(path, settings.CanaryDotEnv, 0, 0o600, []byte("decoy")); !errors.Is(err, ErrCanaryCoreUnavailable) {
		t.Fatalf("missing core deploy error=%v, want ErrCanaryCoreUnavailable", err)
	}

	removers := []CoreCanaryRemover{{}, {core: &coreipc.Client{}}}
	for _, remover := range removers {
		err := remover.RemoveCanary(outside)
		if !errors.Is(err, ErrCanaryOutsideRoot) {
			t.Fatalf("outside-root remove error=%v, want ErrCanaryOutsideRoot", err)
		}
		if !strings.Contains(err.Error(), outside) {
			t.Fatalf("outside-root remove error lost path: %v", err)
		}
		if err := remover.RemoveCanary(CanaryRootPath + "/../etc/shadow"); !errors.Is(err, ErrCanaryOutsideRoot) {
			t.Fatalf("traversal remove error=%v, want ErrCanaryOutsideRoot", err)
		}
	}
	if err := (CoreCanaryRemover{}).RemoveCanary(path); !errors.Is(err, ErrCanaryCoreUnavailable) {
		t.Fatalf("missing core remove error=%v, want ErrCanaryCoreUnavailable", err)
	}
}

func TestAttachCanaryBrokerAndStartNilGuards(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	if deployer, remover := engine.canaryHooks(); deployer != nil || remover != nil {
		t.Fatalf("fresh engine has hooks: %v / %v", deployer, remover)
	}
	core := &coreipc.Client{}

	// nil engine / nil core are no-ops.
	AttachCanaryBroker(nil, core)
	AttachCanaryBroker(engine, nil)
	if deployer, remover := engine.canaryHooks(); deployer != nil || remover != nil {
		t.Fatalf("nil-guarded attach installed hooks: %v / %v", deployer, remover)
	}

	AttachCanaryBroker(engine, core)
	deployer, remover := engine.canaryHooks()
	if deployer == nil || remover == nil {
		t.Fatal("AttachCanaryBroker did not install both hooks")
	}
	if _, ok := deployer.(CoreCanaryDeployer); !ok {
		t.Fatalf("deployer type=%T, want CoreCanaryDeployer", deployer)
	}
	if _, ok := remover.(CoreCanaryRemover); !ok {
		t.Fatalf("remover type=%T, want CoreCanaryRemover", remover)
	}

	// StartCanarySensor preserves its nil guards (nil core or nil engine).
	ctx := context.Background()
	other := newTestEngine(t, nil, nil, nil)
	StartCanarySensor(ctx, nil, other, nil)
	if deployer, remover := other.canaryHooks(); deployer != nil || remover != nil {
		t.Fatalf("StartCanarySensor with nil core attached hooks: %v / %v", deployer, remover)
	}
	StartCanarySensor(ctx, core, nil, nil)
}
