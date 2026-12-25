// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package deception

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func hmacHex(key []byte, message string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestNewEngineKeyValidationAndKeyCopy(t *testing.T) {
	if _, err := NewEngine([]byte("0123456789abcde"), nil, nil, nil); err == nil {
		t.Fatal("15-byte key accepted")
	} else {
		var sec *SecurityException
		if !errors.As(err, &sec) {
			t.Fatalf("short key error is not *SecurityException: %T", err)
		}
		if sec.Message != "deception master HMAC key too short (min 16 bytes)" || sec.Err != nil {
			t.Fatalf("short key exception changed: %+v", sec)
		}
	}
	if _, err := NewEngine(make([]byte, 16), nil, nil, nil); err != nil {
		t.Fatalf("exactly 16-byte key rejected: %v", err)
	}

	key := []byte("0123456789abcdef-ORIGINAL-KEY")
	original := append([]byte(nil), key...)
	engineA, err := NewEngine(key, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	// Mutating the caller's slice after construction must not change the key.
	for i := range key {
		key[i] = 'X'
	}
	engineB, err := NewEngine(original, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEngine (reference): %v", err)
	}
	engineC, err := NewEngine(key, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewEngine (mutated): %v", err)
	}
	path := CanaryRootPath + "/.env"
	ts := time.Unix(1_700_000_000, 12345).UTC()
	if got, want := engineA.SignCanaryPayload(path, settings.CanaryDotEnv, ts), engineB.SignCanaryPayload(path, settings.CanaryDotEnv, ts); got != want {
		t.Fatalf("signature changed after caller key mutation: %s != %s", got, want)
	}
	if string(engineA.CanaryContent(path, settings.CanaryDotEnv)) != string(engineB.CanaryContent(path, settings.CanaryDotEnv)) {
		t.Fatal("canary content changed after caller key mutation")
	}
	if engineA.SignCanaryPayload(path, settings.CanaryDotEnv, ts) == engineC.SignCanaryPayload(path, settings.CanaryDotEnv, ts) {
		t.Fatal("key was not copied: signature matches the mutated key")
	}

	// Pin the V2 token MAC domain and payload serialization.
	wantSig := hmacHex(original, "VGT-CANARY-TOKEN-V2|"+filepath.Clean(path)+"|"+string(settings.CanaryDotEnv)+"|"+strconv.FormatInt(ts.UnixNano(), 10))
	if got := engineA.SignCanaryPayload(path, settings.CanaryDotEnv, ts); got != wantSig {
		t.Fatalf("token signature domain/format drifted: got %s want %s", got, wantSig)
	}
}

func TestEngineNilReceiverAndDefaults(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	wantPolicy := deceptionPolicy{
		enabled: true, containment: settings.DeceptionContainmentContainAndBlock, correlateRemoteIP: true,
		unauthorizedScore: 200, systemAccessorScore: 160,
	}
	if got := engine.policySnapshot(); got != wantPolicy {
		t.Fatalf("default policy=%+v, want %+v", got, wantPolicy)
	}

	transport := &fakeCanaryTransport{}
	var nilEngine *Engine
	nilEngine.SetCanaryDeployer(transport)
	nilEngine.SetCanaryRemover(transport)
	if nilEngine.ListCanaries() != nil {
		t.Fatal("nil engine ListCanaries must return nil")
	}
	if err := nilEngine.UnregisterCanary("/x"); err != nil {
		t.Fatalf("nil engine UnregisterCanary=%v, want nil", err)
	}
	if registered, removed, err := nilEngine.ApplyPolicy(settings.DeceptionFabricSettings{Enabled: true}); registered != 0 || removed != 0 || err != nil {
		t.Fatalf("nil engine ApplyPolicy=(%d,%d,%v), want (0,0,nil)", registered, removed, err)
	}

	engine.SetCanaryDeployer(transport)
	engine.SetCanaryRemover(transport)
	deployer, remover := engine.canaryHooks()
	if deployer != transport || remover != transport {
		t.Fatalf("canary hooks not installed: %v / %v", deployer, remover)
	}
}

func TestRegisterSignListUnregister(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	for _, invalid := range []string{"", "   ", ".", "/", "/.", "a/.."} {
		if _, err := engine.RegisterCanary(invalid, settings.CanaryCloudCred, 1000, 0o600); err == nil {
			t.Fatalf("invalid path %q accepted", invalid)
		} else {
			var validation *ValidationException
			if !errors.As(err, &validation) {
				t.Fatalf("invalid path %q error is not *ValidationException: %T", invalid, err)
			}
		}
	}

	unclean := CanaryRootPath + "/./.aws_credentials"
	norm := CanaryRootPath + "/.aws_credentials"
	token, err := engine.RegisterCanary(unclean, settings.CanaryCloudCred, 1000, 0o600)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if token.Path != norm || token.Type != settings.CanaryCloudCred || token.OwnerUID != 1000 || token.FileMode != 0o600 {
		t.Fatalf("token fields=%+v", token)
	}
	if token.ID != token.PayloadSignature[:24] {
		t.Fatalf("token ID=%q, want signature prefix %q", token.ID, token.PayloadSignature[:24])
	}
	if want := engine.SignCanaryPayload(norm, settings.CanaryCloudCred, token.CreatedAt); token.PayloadSignature != want {
		t.Fatal("token signature does not match SignCanaryPayload")
	}
	if token.CreatedAt.Location() != time.UTC || token.CreatedAt.IsZero() {
		t.Fatalf("CreatedAt not UTC: %v", token.CreatedAt)
	}
	if !engine.IsCanaryPath(unclean) || !engine.IsCanaryPath(norm) {
		t.Fatal("registered canary path not found")
	}
	if engine.IsCanaryPath("/tmp/not-a-canary") {
		t.Fatal("unregistered path reported as canary")
	}

	second, err := engine.RegisterCanary(CanaryRootPath+"/zzz.env", settings.CanaryDotEnv, 0, 0o640)
	if err != nil {
		t.Fatalf("register second: %v", err)
	}
	if _, err := engine.RegisterCanary(CanaryRootPath+"/aaa.env", settings.CanaryShadow, 0, 0o600); err != nil {
		t.Fatalf("register third: %v", err)
	}
	list := engine.ListCanaries()
	if len(list) != 3 {
		t.Fatalf("ListCanaries=%d entries, want 3", len(list))
	}
	paths := []string{list[0].Path, list[1].Path, list[2].Path}
	if paths[0] != CanaryRootPath+"/.aws_credentials" || paths[1] != CanaryRootPath+"/aaa.env" || paths[2] != CanaryRootPath+"/zzz.env" {
		t.Fatalf("ListCanaries not sorted by path: %v", paths)
	}
	for _, inventory := range list {
		if inventory.CreatedAt == "" {
			t.Fatalf("inventory for %s has empty CreatedAt", inventory.Path)
		}
	}
	var zzz settings.CanaryInventory
	for _, inventory := range list {
		if inventory.Path == second.Path {
			zzz = inventory
		}
	}
	if zzz.TokenID != second.ID || zzz.Type != string(settings.CanaryDotEnv) || zzz.OwnerUID != 0 || zzz.FileMode != 0o640 ||
		zzz.CreatedAt != second.CreatedAt.UTC().Format(time.RFC3339) {
		t.Fatalf("inventory mismatch: %+v token=%+v", zzz, second)
	}

	// Re-registering an enrolled path overwrites the path entry silently; the
	// historical canariesByID map only ever grows (pinned, not "fixed").
	oldID := token.ID
	replaced, err := engine.RegisterCanary(norm, settings.CanaryDotEnv, 1001, 0o640)
	if err != nil {
		t.Fatalf("re-register: %v", err)
	}
	if engine.canaries[norm].ID != replaced.ID || engine.canariesByID[replaced.ID].OwnerUID != 1001 {
		t.Fatal("re-register did not overwrite the path entry")
	}
	if _, stillThere := engine.canariesByID[oldID]; !stillThere {
		t.Fatal("historical canariesByID append semantics changed")
	}

	// Unregister removes both maps entries and never touches a file it does not own.
	if err := engine.UnregisterCanary(unclean); err != nil {
		t.Fatalf("unregister: %v", err)
	}
	if engine.IsCanaryPath(norm) {
		t.Fatal("unregistered canary still reported")
	}
	if _, exists := engine.canariesByID[replaced.ID]; exists {
		t.Fatal("unregister left token ID behind")
	}
	if err := engine.UnregisterCanary(norm); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unknown unregister error=%v, want os.ErrNotExist", err)
	}
	if got := len(engine.ListCanaries()); got != 2 {
		t.Fatalf("ListCanaries after unregister=%d, want 2", got)
	}
}

func TestCanaryMaterialDomainsAndShapes(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	key := []byte(testHMACKey)
	path := CanaryRootPath + "/.aws_credentials"

	// Pin the V2 content MAC domain and the material serialization.
	wantMaterial := hmacHex(key, "VGT-CANARY-CONTENT-V2|"+filepath.Clean(path)+"|"+string(settings.CanaryCloudCred)+"|key")
	if got := engine.canaryMaterial(path, settings.CanaryCloudCred, "key", 16); got != wantMaterial[:16] {
		t.Fatalf("canary material domain/format drifted: got %s want %s", got, wantMaterial[:16])
	}
	if got := engine.canaryMaterial(path, settings.CanaryCloudCred, "key", 0); len(got) != 1 {
		t.Fatalf("material length clamp low: %q", got)
	}
	if got := engine.canaryMaterial(path, settings.CanaryCloudCred, "key", 4096); len(got) != 64 {
		t.Fatalf("material length clamp high: len=%d", len(got))
	}

	shapes := []struct {
		canaryType settings.CanaryType
		markers    []string
	}{
		{settings.CanaryCloudCred, []string{"[default]", "aws_access_key_id = AKIA", "aws_secret_access_key", "VGT Nemesis Deception Grid"}},
		{settings.CanaryShadow, []string{"root:$6$vgt$", "backup-admin:$6$vgt$", "daemon:*:19700"}},
		{settings.CanarySSHKey, []string{"-----BEGIN OPENSSH " + "PRIVATE KEY-----", "-----END OPENSSH " + "PRIVATE KEY-----"}},
		{settings.CanaryDotEnv, []string{"# Production Environment Secrets", "DATABASE_URL=", "JWT_SECRET=", "STRIPE_API_KEY=\"sk_decoy_", "REDIS_PASSWORD="}},
		{settings.CanaryType("CUSTOM"), []string{"# Decoy canary token (CUSTOM)", "TOKEN=vgt_decoy_custom_"}},
	}
	for _, shape := range shapes {
		content := engine.CanaryContent(path, shape.canaryType)
		if len(content) == 0 {
			t.Fatalf("%s: empty canary content", shape.canaryType)
		}
		for _, marker := range shape.markers {
			if !strings.Contains(string(content), marker) {
				t.Fatalf("%s content missing %q: %q", shape.canaryType, marker, content)
			}
		}
		if again := engine.CanaryContent(path, shape.canaryType); string(again) != string(content) {
			t.Fatalf("%s content is not deterministic", shape.canaryType)
		}
	}

	if string(engine.CanaryContent(path, settings.CanaryCloudCred)) == string(engine.CanaryContent(path+".other", settings.CanaryCloudCred)) {
		t.Fatal("content is not path-bound")
	}
	otherKey, err := NewEngine([]byte("another-deception-master-key-0001"), nil, nil, nil)
	if err != nil {
		t.Fatalf("other engine: %v", err)
	}
	if string(engine.CanaryContent(path, settings.CanaryDotEnv)) == string(otherKey.CanaryContent(path, settings.CanaryDotEnv)) {
		t.Fatal("content is not key-bound")
	}
}

func TestRegisterCanarySignPayloadSensitivity(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	ts := time.Unix(1_700_000_000, 0).UTC()
	base := engine.SignCanaryPayload(CanaryRootPath+"/x.env", settings.CanaryDotEnv, ts)
	if base == "" {
		t.Fatal("empty signature")
	}
	if got := engine.SignCanaryPayload(CanaryRootPath+"/x.env", settings.CanaryDotEnv, ts); got != base {
		t.Fatal("SignCanaryPayload not deterministic")
	}
	if got := engine.SignCanaryPayload(CanaryRootPath+"/y.env", settings.CanaryDotEnv, ts); got == base {
		t.Fatal("signature ignores path")
	}
	if got := engine.SignCanaryPayload(CanaryRootPath+"/x.env", settings.CanaryCloudCred, ts); got == base {
		t.Fatal("signature ignores canary type")
	}
	if got := engine.SignCanaryPayload(CanaryRootPath+"/x.env", settings.CanaryDotEnv, ts.Add(time.Nanosecond)); got == base {
		t.Fatal("signature ignores createdAt")
	}
}

func TestEngineConcurrentRegistryAndPolicy(t *testing.T) {
	engine := newTestEngine(t, nil, nil, nil)
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				path := fmt.Sprintf("%s/concurrent-%d-%d.env", CanaryRootPath, worker, i)
				if _, err := engine.RegisterCanary(path, settings.CanaryDotEnv, uint32(worker), 0o600); err != nil {
					t.Errorf("register %s: %v", path, err)
					return
				}
				_ = engine.IsCanaryPath(path)
				_ = engine.ListCanaries()
				_ = engine.policySnapshot()
				_ = engine.SignCanaryPayload(path, settings.CanaryDotEnv, time.Unix(0, 0))
				if err := engine.UnregisterCanary(path); err != nil {
					t.Errorf("unregister %s: %v", path, err)
					return
				}
			}
		}(worker)
	}
	wg.Wait()
	if got := len(engine.ListCanaries()); got != 0 {
		t.Fatalf("concurrent registry left %d entries", got)
	}
}
