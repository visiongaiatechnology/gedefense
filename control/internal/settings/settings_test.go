package settings

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// Unit-test hooks mirror the four engine callbacks the root composition layer
// registers. They are deliberately deterministic so validation is testable in
// isolation; the real implementations are pinned by the root integration tests.
func TestMain(m *testing.M) {
	RegisterRuntimeHooks(RuntimeHooks{
		ValidateFeedSourceURL: func(raw string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			if u.Scheme != "https" || u.Host == "" {
				return errors.New("unit hook: https feed URL required")
			}
			return nil
		},
		ValidateExtraAdvisories: func(raw json.RawMessage) error {
			var items []json.RawMessage
			return json.Unmarshal(raw, &items)
		},
		BuiltinXDRRuleScores: func() map[string]int {
			return map[string]int{
				"KD.LINUX.LOG_TAMPER":            120,
				"KD.LINUX.CREDENTIAL_PATH_PROBE": 100,
				"KD.LINUX.TUNNEL_BINARY":         110,
				"KD.LINUX.PERSISTENCE_DROPIN":    90,
				"KD.LINUX.PIPE_SHELL":            85,
			}
		},
		XDRRuleOverrideAllowed: func(id string) bool {
			switch id {
			case "KD.LINUX.PIPE_SHELL", "KD.LINUX.LOG_TAMPER", "XDR.EXE_DELETED":
				return true
			}
			return false
		},
		DetectionSecurityRoots: func(configured []string, includeSecurityRoots bool, limit int) ([]string, []string) {
			out := append([]string(nil), configured...)
			if includeSecurityRoots {
				out = append(out, "/unit/security-root")
			}
			return out, []string{"/unit/security-root"}
		},
	})
	os.Exit(m.Run())
}

func testConfig() config.Config {
	cfg := config.DefaultConfig()
	cfg.Runtime.StorageKeyFile = ""
	cfg.Node.Name = "unit-node"
	return cfg
}

func writeTestKey(t *testing.T, dir string) string {
	t.Helper()
	keyPath := filepath.Join(dir, "runtime.key")
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		t.Fatal(err)
	}
	return keyPath
}

func newTestStore(t *testing.T) (*SettingsStore, string, string, config.Config) {
	t.Helper()
	dir := t.TempDir()
	keyPath := writeTestKey(t, dir)
	cfg := testConfig()
	path := filepath.Join(dir, "runtime.json")
	store, err := NewSettingsStore(path, keyPath, cfg)
	if err != nil {
		t.Fatalf("NewSettingsStore: %v", err)
	}
	return store, path, keyPath, cfg
}

func TestSettingsStoreLifecycle(t *testing.T) {
	store, path, keyPath, cfg := newTestStore(t)
	base := store.Get()
	if base.Revision != 1 || base.FabricVersion != FabricSettingsVersion {
		t.Fatalf("fresh store revision=%d fabric=%d", base.Revision, base.FabricVersion)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("fresh store was not persisted: %v", err)
	}

	next := cloneRuntimeSettings(base)
	next.Kinetic.VelocityLimit = 17
	updated, err := store.UpdateIfRevision(base.Revision, next)
	if err != nil {
		t.Fatalf("UpdateIfRevision: %v", err)
	}
	if updated.Revision != 2 || updated.Kinetic.VelocityLimit != 17 {
		t.Fatalf("update not applied: rev=%d velocity=%d", updated.Revision, updated.Kinetic.VelocityLimit)
	}
	if got := store.Get(); got.Revision != 2 {
		t.Fatalf("current revision = %d, want 2", got.Revision)
	}
	hist := store.History()
	if len(hist) == 0 || hist[len(hist)-1].Revision != 1 {
		t.Fatalf("history missing previous revision: %+v", hist)
	}
	if rev1, err := store.Revision(1); err != nil || rev1.Kinetic.VelocityLimit != base.Kinetic.VelocityLimit {
		t.Fatalf("Revision(1) = %+v, err=%v", rev1, err)
	}
	if _, err := store.Revision(999); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Revision(999) err = %v, want os.ErrNotExist", err)
	}
	if _, err := store.UpdateIfRevision(base.Revision, updated); err == nil {
		t.Fatal("stale expected_revision was accepted")
	}

	rolled, err := store.Rollback(1)
	if err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if rolled.Revision != 3 || rolled.Kinetic.VelocityLimit != base.Kinetic.VelocityLimit {
		t.Fatalf("rollback not applied: rev=%d velocity=%d", rolled.Revision, rolled.Kinetic.VelocityLimit)
	}
	if _, err := store.Rollback(999); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rollback(999) err = %v, want os.ErrNotExist", err)
	}

	// Persisted state must survive a restart of the store.
	reloaded, err := NewSettingsStore(path, keyPath, cfg)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := reloaded.Get(); got.Revision != 3 || got.Kinetic.VelocityLimit != base.Kinetic.VelocityLimit {
		t.Fatalf("reloaded state = rev %d velocity %d", got.Revision, got.Kinetic.VelocityLimit)
	}
}

func TestSettingsStoreAllowlistRules(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	if len(store.Get().ManagementAllowlist) == 0 {
		if _, _, err := store.AddAllowlist("198.51.100.7"); err != nil {
			t.Fatalf("AddAllowlist: %v", err)
		}
	}
	added, normalized, err := store.AddAllowlist("192.0.2.10")
	if err != nil {
		t.Fatalf("AddAllowlist: %v", err)
	}
	if _, _, err := net.ParseCIDR(normalized); err != nil || normalized == "" {
		t.Fatalf("allowlist target was not normalized: %q (settings revision %d)", normalized, added.Revision)
	}
	// Adding the same target again is idempotent.
	before := store.Get().Revision
	if _, _, err := store.AddAllowlist(normalized); err != nil || store.Get().Revision != before {
		t.Fatalf("duplicate allowlist target changed the store (err=%v)", err)
	}
	// The final remaining entry cannot be removed.
	for len(store.Get().ManagementAllowlist) > 1 {
		if _, _, err := store.RemoveAllowlist(store.Get().ManagementAllowlist[0]); err != nil {
			t.Fatalf("RemoveAllowlist: %v", err)
		}
	}
	if _, _, err := store.RemoveAllowlist(store.Get().ManagementAllowlist[0]); err == nil {
		t.Fatal("the final management allowlist entry was removed")
	}
	if _, _, err := store.RemoveAllowlist("203.0.113.0/24"); err == nil {
		t.Fatal("removing a target that is not in the allowlist succeeded")
	}
}

func TestSettingsStoreTamperDetection(t *testing.T) {
	store, path, keyPath, cfg := newTestStore(t)
	next := cloneRuntimeSettings(store.Get())
	next.Kinetic.VelocityLimit = 21
	if _, err := store.Update(next); err != nil {
		t.Fatalf("Update: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc RuntimeSettingsEnvelope
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.HistoryMAC == "" || len(doc.History) == 0 {
		t.Fatalf("persisted document lacks history MAC/history: %+v", doc)
	}
	write := func(d RuntimeSettingsEnvelope) {
		t.Helper()
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	tampered := doc
	tampered.Settings = cloneRuntimeSettings(doc.Settings)
	tampered.Settings.Kinetic.VelocityLimit++
	write(tampered)
	if _, err := NewSettingsStore(path, keyPath, cfg); err == nil {
		t.Fatal("tampered settings document was accepted")
	}

	missingHistoryMAC := doc
	missingHistoryMAC.HistoryMAC = ""
	write(missingHistoryMAC)
	if _, err := NewSettingsStore(path, keyPath, cfg); err == nil {
		t.Fatal("document without history MAC was accepted")
	}

	tamperedHistory := doc
	tamperedHistory.History = cloneRuntimeSettingsHistory(doc.History)
	tamperedHistory.History[0].Kinetic.VelocityLimit++
	write(tamperedHistory)
	if _, err := NewSettingsStore(path, keyPath, cfg); err == nil {
		t.Fatal("tampered rollback history was accepted")
	}

	wrongSchema := doc
	wrongSchema.Schema = "vgt-gedefense-runtime-settings-v0"
	write(wrongSchema)
	if _, err := NewSettingsStore(path, keyPath, cfg); err == nil {
		t.Fatal("document with a foreign schema was accepted")
	}

	write(doc)
	if _, err := NewSettingsStore(path, keyPath, cfg); err != nil {
		t.Fatalf("the untampered document no longer loads: %v", err)
	}
}

func TestTemporaryAllowlistRoundTripAndTamper(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	now := time.Now().UTC().Truncate(time.Second)
	entries := []PersistedTemporaryAllowlistEntry{{
		Target: "192.0.2.10/32", AddedAt: now, ExpiresAt: now.Add(time.Hour),
		Reason: "unit", Provenance: "unit-test", Generation: 1,
	}}
	if err := store.SaveTemporaryAllowlist(entries); err != nil {
		t.Fatalf("SaveTemporaryAllowlist: %v", err)
	}
	loaded, err := store.LoadTemporaryAllowlist()
	if err != nil {
		t.Fatalf("LoadTemporaryAllowlist: %v", err)
	}
	if len(loaded) != 1 || loaded[0].Target != entries[0].Target || loaded[0].Generation != 1 {
		t.Fatalf("temporary allowlist round trip = %+v", loaded)
	}
	path := store.temporaryAllowlistPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`"generation": 1`), []byte(`"generation": 2`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadTemporaryAllowlist(); err == nil {
		t.Fatal("tampered temporary allowlist was accepted")
	}

	for _, bad := range []string{"192.0.2.0/24", "2001:db8::/64", "not-an-ip"} {
		if _, err := temporaryAllowlistTarget(bad); err == nil {
			t.Fatalf("temporary allowlist target %q was accepted", bad)
		}
	}
	for _, good := range []string{"192.0.2.10", "2001:db8::10"} {
		if target, err := temporaryAllowlistTarget(good); err != nil || target == "" {
			t.Fatalf("temporary allowlist target %q rejected: %v", good, err)
		}
	}
}

func TestSettingsValidationRejectsUnsafeValues(t *testing.T) {
	cfg := testConfig()
	base := defaultRuntimeSettings(cfg)
	check := cloneRuntimeSettings(base)
	if err := validateRuntimeSettings(&check); err != nil {
		t.Fatalf("default runtime settings do not validate: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*RuntimeSettings)
	}{
		{"scan interval", func(s *RuntimeSettings) { s.ScanIntervalMillis = 50 }},
		{"network interval", func(s *RuntimeSettings) { s.NetworkIntervalSeconds = 0 }},
		{"score order", func(s *RuntimeSettings) { s.ContainScore = s.AlertScore }},
		{"custom rule id", func(s *RuntimeSettings) { s.CustomRules = []CustomRule{{ID: "BAD", Enabled: true}} }},
		{"custom rule regex", func(s *RuntimeSettings) {
			s.CustomRules = []CustomRule{{ID: "CUSTOM.X", Category: "exec", Summary: "bad regex", Pattern: "(", Score: 10}}
		}},
		{"kinetic threshold", func(s *RuntimeSettings) { s.Kinetic.IPThreshold = 0 }},
		{"kinetic mode", func(s *RuntimeSettings) { s.Kinetic.EnforcementMode = "bogus" }},
		{"xdr override id", func(s *RuntimeSettings) {
			s.XDRFabric.RuleOverrides = []XDRRuleOverride{{ID: "XDR.NOT.A.RULE", Enabled: true, Score: 10}}
		}},
		{"xdr override score", func(s *RuntimeSettings) {
			s.XDRFabric.RuleOverrides = []XDRRuleOverride{{ID: "KD.LINUX.PIPE_SHELL", Enabled: true, Score: 999}}
		}},
		{"l7 mode", func(s *RuntimeSettings) { s.L7.Mode = "bogus" }},
		{"hardening sysctl control", func(s *RuntimeSettings) {
			s.Hardening.Sysctl.Profiles[0].Controls = []string{"kernel.not-real"}
		}},
		{"hardening canary type", func(s *RuntimeSettings) { s.Hardening.Deception.Canaries[0].Type = "NOT_A_TYPE" }},
		{"integrity FIM interval", func(s *RuntimeSettings) { s.Integrity.FIM.IntervalSeconds = 5 }},
		{"integrity archive floor", func(s *RuntimeSettings) { s.Integrity.Evidence.ArchiveMaxCount = 1 }},
		{"forensics score", func(s *RuntimeSettings) { s.Forensics.Cases.MinimumIncidentScore = 0 }},
		{"forensics quarantine overlap", func(s *RuntimeSettings) {
			s.Forensics.Quarantine.AllowedRoots = []string{"/proc"}
		}},
		{"system burst", func(s *RuntimeSettings) {
			s.System.Dashboard.RateLimitBurst = s.System.Dashboard.RateLimitPerMinute + 1
		}},
		{"trust ttl", func(s *RuntimeSettings) { s.BootTrust.TTLSeconds = 1 }},
		{"policy trust interval", func(s *RuntimeSettings) { s.PolicyTrust.VerifyIntervalSeconds = 1 }},
		{"threat intel feed url", func(s *RuntimeSettings) {
			s.ThreatIntel.Feeds[0].URL = "http://feeds.example.test/list.txt"
		}},
		{"threat intel generation policy", func(s *RuntimeSettings) { s.ThreatIntel.Validation.GenerationPolicy = "bogus" }},
		{"styx mode", func(s *RuntimeSettings) { s.Styx.Mode = "bogus" }},
		{"styx allow cidr", func(s *RuntimeSettings) {
			s.Styx.Allowlist = []StyxAllowRule{{CgroupID: 42, CIDR: "not-a-cidr"}}
		}},
		{"titan exec path", func(s *RuntimeSettings) { s.TitanExec.AllowPaths = []string{"relative/path"} }},
		{"witness endpoint", func(s *RuntimeSettings) { s.Witness.Endpoint = "http://witness.example.test/checkpoints" }},
		{"witness azure wireserver", func(s *RuntimeSettings) { s.Witness.Endpoint = "https://168.63.129.16" }},
		{"witness oracle imds", func(s *RuntimeSettings) { s.Witness.Endpoint = "https://192.0.0.192" }},
		{"witness mapped azure imds", func(s *RuntimeSettings) { s.Witness.Endpoint = "https://[::ffff:168.63.129.16]" }},
		{"witness mapped oracle imds", func(s *RuntimeSettings) { s.Witness.Endpoint = "https://[::ffff:192.0.0.192]" }},
		{"parser cells ttl", func(s *RuntimeSettings) { s.ParserCells.TTLSeconds = 0 }},
		{"lockdown reason", func(s *RuntimeSettings) { s.Lockdown.RequireSources = 0 }},
		{"web exposure advisories", func(s *RuntimeSettings) {
			s.WebExposure.ExtraAdvisoriesJSON = json.RawMessage(`{"not":"a-list"}`)
		}},
		{"worker guard strict", func(s *RuntimeSettings) { s.WorkerGuard.StrictExec = true; s.WorkerGuard.Enabled = false }},
		{"tls sensor ports", func(s *RuntimeSettings) { s.TLSSensor.Ports = nil }},
		{"lpe guard profile", func(s *RuntimeSettings) { s.LPEGuard.StyxProfile = true; s.LPEGuard.Enabled = false }},
		{"edge proxy listener", func(s *RuntimeSettings) { s.EdgeProxy.Listen = "0.0.0.0:8443" }},
		{"boot fields", func(s *RuntimeSettings) { s.Kinetic.ServicePortsWeb = []uint16{0} }},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			next := cloneRuntimeSettings(base)
			tc.mutate(&next)
			if err := validateRuntimeSettings(&next); err == nil {
				t.Fatalf("unsafe %s value was accepted", tc.name)
			}
		})
	}
	// Detection credential paths are validated by the namespace validator and
	// normalisation helper (the runtime document validator does not own Detection).
	if _, err := normalizeDetectionCredentialPaths([]string{"relative/cred"}); err == nil {
		t.Fatal("relative detection credential path was accepted")
	}
	normalizedCreds, err := normalizeDetectionCredentialPaths([]string{"/etc/vgt/gedefense/secrets", "/etc/vgt/gedefense/secrets"})
	if err != nil || len(normalizedCreds) != 1 {
		t.Fatalf("detection credential path normalisation = %v, err=%v", normalizedCreds, err)
	}
	if err := validateDetectionFabricSettings(&DetectionFabricSettings{CredentialPaths: []string{"relative/cred"}}); err == nil {
		t.Fatal("DetectionFabricSettings accepted a relative credential path")
	}

	// A supported XDR override is accepted and canonicalised.
	next := cloneRuntimeSettings(base)
	next.XDRFabric.RuleOverrides = []XDRRuleOverride{{ID: " kd.linux.pipe_shell ", Enabled: false, Score: 80}}
	if err := validateRuntimeSettings(&next); err != nil {
		t.Fatalf("valid XDR override rejected: %v", err)
	}
	if next.XDRFabric.RuleOverrides[0].ID != "KD.LINUX.PIPE_SHELL" {
		t.Fatalf("override id not canonicalised: %q", next.XDRFabric.RuleOverrides[0].ID)
	}
}

func TestRestorePermissionsCannotWiden(t *testing.T) {
	store, _, _, _ := newTestStore(t)
	narrow := store.Get()
	narrow.Forensics.Quarantine.RestoreFileMode = 0o400
	if _, err := store.Update(narrow); err != nil {
		t.Fatalf("tightening restore mode failed: %v", err)
	}
	wider := store.Get()
	wider.Forensics.Quarantine.RestoreFileMode = 0o600
	if _, err := store.Update(wider); err == nil {
		t.Fatal("restore permissions were widened after tightening")
	}
	if _, err := store.Rollback(1); err == nil {
		t.Fatal("rollback widened the restore permissions")
	}
}

func TestRuntimeHooksFailClosed(t *testing.T) {
	saved := currentRuntimeHooks()
	defer RegisterRuntimeHooks(saved)
	RegisterRuntimeHooks(RuntimeHooks{})

	if xdrRuleOverrideAllowed("KD.LINUX.PIPE_SHELL") {
		t.Fatal("missing XDR override hook allowed an override")
	}
	if err := validateFeedSourceURL("https://feeds.example.test/list.txt"); err == nil {
		t.Fatal("missing feed URL hook accepted a feed source")
	}
	if err := validateExtraAdvisories(json.RawMessage(`[]`)); err != nil {
		t.Fatalf("empty default advisory list should not need the parser: %v", err)
	}
	if err := validateExtraAdvisories(json.RawMessage(`[{"id":"x"}]`)); err == nil {
		t.Fatal("missing advisory hook accepted an advisory document")
	}

	base := defaultRuntimeSettings(testConfig())
	next := cloneRuntimeSettings(base)
	next.XDRFabric.RuleOverrides = []XDRRuleOverride{{ID: "KD.LINUX.PIPE_SHELL", Enabled: true, Score: 80}}
	if err := validateRuntimeSettings(&next); err == nil {
		t.Fatal("a revision with rule overrides validated without the XDR hook")
	}
	next = cloneRuntimeSettings(base)
	next.ThreatIntel.Feeds[0].URL = "https://feeds.example.test/list.txt"
	if err := validateRuntimeSettings(&next); err == nil {
		t.Fatal("a revision with feed sources validated without the feed URL hook")
	}
	if got := builtinXDRRuleScoresSnapshot(); got != nil {
		t.Fatalf("builtin rule scores without hook = %v", got)
	}
}

func TestDetectionApplyUsesInjectedCatalogues(t *testing.T) {
	base := defaultRuntimeSettings(testConfig())
	next := cloneRuntimeSettings(base)
	if err := applyDetectionSettings(&next, defaultDetectionFabricSettings()); err != nil {
		t.Fatalf("applyDetectionSettings: %v", err)
	}
	got := map[string]XDRRuleOverride{}
	for _, o := range next.XDRFabric.RuleOverrides {
		got[o.ID] = o
	}
	if o, ok := got["KD.LINUX.LOG_TAMPER"]; !ok || !o.Enabled || o.Score != 120 {
		t.Fatalf("detection override missing/incorrect: %+v", got)
	}
	foundOperatorRule := false
	for _, rule := range next.CustomRules {
		if rule.ID == DetectionCredentialRuleID {
			foundOperatorRule = true
		}
	}
	if !foundOperatorRule {
		t.Fatal("detection credential operator rule was not generated")
	}
	if !slicesContains(next.XDRFabric.ProtectedPaths, "/unit/security-root") {
		t.Fatalf("injected protection root missing from %v", next.XDRFabric.ProtectedPaths)
	}
}

func slicesContains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func TestFabricSchemaRegistryAndDiff(t *testing.T) {
	if len(FabricSettingDefinitions) < 100 || len(FabricSettingIndex) != len(FabricSettingDefinitions) {
		t.Fatalf("schema registry incomplete: defs=%d index=%d", len(FabricSettingDefinitions), len(FabricSettingIndex))
	}
	seen := map[string]bool{}
	for _, def := range FabricSettingDefinitions {
		key := fabricSettingKey(def.module, def.key)
		if seen[key] {
			t.Fatalf("duplicate schema key %q", key)
		}
		seen[key] = true
		if def.module == "" || def.key == "" || def.label == "" || def.class == "" || def.risk == "" || def.desc == "" {
			t.Fatalf("incomplete schema definition: %+v", def)
		}
	}
	if _, ok := fabricSettingFor("kinetic", "velocity_limit"); !ok {
		t.Fatal("fabricSettingFor did not resolve kinetic.velocity_limit")
	}
	if _, ok := fabricSettingFor("kinetic", "not_a_setting"); ok {
		t.Fatal("fabricSettingFor resolved an unknown key")
	}
	if got := fabricModuleSettings("l7"); len(got) == 0 {
		t.Fatal("l7 module schema is empty")
	}
	if !slicesContains(fabricModuleRestartClass("l7"), "max_concurrent") {
		t.Fatal("l7 restart class does not list max_concurrent")
	}
	old := map[string]any{"a": map[string]any{"b": 1}}
	newValue := map[string]any{"a": map[string]any{"b": 2}}
	diffs, highest, restart, err := moduleDiff("kinetic", old, newValue)
	if err != nil || len(diffs) != 1 || diffs[0].Key != "a.b" || diffs[0].OldValue != float64(1) || diffs[0].NewValue != float64(2) {
		t.Fatalf("moduleDiff = %+v highest=%s restart=%v err=%v", diffs, highest, restart, err)
	}
	flat := map[string]any{}
	flattenSettingsValue("", map[string]any{"x": map[string]any{"y": 3}}, flat)
	if flat["x.y"] != 3 {
		t.Fatalf("flattenSettingsValue = %v", flat)
	}
	base := defaultRuntimeSettings(testConfig())
	snapshot, err := fabricModuleSnapshot(base, "kinetic")
	if err != nil || snapshot == nil {
		t.Fatalf("fabricModuleSnapshot(kinetic) = %v, %v", snapshot, err)
	}
	for _, module := range FabricModuleSnapshotOrder {
		if _, ok := FabricModuleGroups[module]; !ok {
			t.Fatalf("snapshot order references unregistered module %q", module)
		}
		if _, err := fabricModuleSnapshot(base, module); err != nil {
			t.Fatalf("fabricModuleSnapshot(%s): %v", module, err)
		}
	}
	if _, err := fabricModuleSnapshot(base, "nope"); err == nil {
		t.Fatal("fabricModuleSnapshot accepted an unknown module")
	}
	hits := searchFabricSettings("velocity", map[string]map[string]any{
		"kinetic": {"velocity_limit": 42},
	})
	if len(hits) == 0 || hits[0].Module != "kinetic" {
		t.Fatalf("searchFabricSettings = %+v", hits)
	}
}

func TestSettingsBundleSignVerifyDecode(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := func(payload []byte) ([]byte, string, error) {
		return ed25519.Sign(priv, payload), "unit-signer", nil
	}
	base := defaultRuntimeSettings(testConfig())
	if err := validateRuntimeSettings(&base); err != nil {
		t.Fatalf("validating the bundle base revision: %v", err)
	}
	base.Revision = 7
	at := time.Unix(1760000000, 0).UTC()
	bundle, err := BuildSettingsBundle("node-a", base, signer, at)
	if err != nil {
		t.Fatalf("BuildSettingsBundle: %v", err)
	}
	if bundle.Signature == "" || bundle.Signer != "unit-signer" || bundle.Digest == "" {
		t.Fatalf("unsigned bundle: %+v", bundle)
	}
	raw, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifySettingsBundle(raw, pub)
	if err != nil {
		t.Fatalf("verifySettingsBundle: %v", err)
	}
	if verified.Revision != 7 {
		t.Fatalf("verified revision = %d", verified.Revision)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := verifySettingsBundle(raw, otherPub); err == nil {
		t.Fatal("bundle verified under the wrong key")
	}
	tampered := bundle
	tampered.Modules = map[string]json.RawMessage{}
	for k, v := range bundle.Modules {
		tampered.Modules[k] = v
	}
	tampered.Modules["kinetic"] = bytes.Replace(tampered.Modules["kinetic"], []byte(`"velocity_limit":`), []byte(`"velocity_limit":1`), 1)
	tamperedRaw, _ := json.Marshal(tampered)
	if _, err := verifySettingsBundle(tamperedRaw, pub); err == nil {
		t.Fatal("tampered bundle verified")
	}

	candidate, diff, err := decodeSettingsBundle(verified, base)
	if err != nil {
		t.Fatalf("decodeSettingsBundle: %v", err)
	}
	if candidate.Revision != base.Revision || len(diff) != 0 {
		t.Fatalf("unchanged bundle produced revision %d / diff %d", candidate.Revision, len(diff))
	}

	// Change kinetic.velocity_limit, re-sign and decode: the diff must name the key.
	kinetic := KineticRuntimeSettings{}
	if err := json.Unmarshal(bundle.Modules["kinetic"], &kinetic); err != nil {
		t.Fatal(err)
	}
	kinetic.VelocityLimit = 23
	modRaw, _ := json.Marshal(kinetic)
	edited := bundle
	edited.Modules = map[string]json.RawMessage{}
	for k, v := range bundle.Modules {
		edited.Modules[k] = v
	}
	edited.Modules["kinetic"] = modRaw
	payload, err := settingsBundlePayload(edited)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	edited.Digest = hexBytes(digest[:])
	edited.Signature = ""
	edited.Signer = ""
	sig, _, err := signer(payload)
	if err != nil {
		t.Fatal(err)
	}
	edited.Signature = base64Raw(sig)
	editedRaw, _ := json.Marshal(edited)
	verifiedEdited, err := verifySettingsBundle(editedRaw, pub)
	if err != nil {
		t.Fatalf("re-signed bundle rejected: %v", err)
	}
	candidate, diff, err = decodeSettingsBundle(verifiedEdited, base)
	if err != nil {
		t.Fatalf("decodeSettingsBundle(edited): %v", err)
	}
	found := false
	for _, d := range diff {
		if d.Key == "velocity_limit" && d.NewValue == float64(23) {
			found = true
		}
	}
	if !found {
		t.Fatalf("edited bundle diff = %+v", diff)
	}
	if candidate.Kinetic.VelocityLimit != 23 {
		t.Fatalf("decoded candidate velocity = %d", candidate.Kinetic.VelocityLimit)
	}
}

func hexBytes(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(b)*2)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0x0f])
	}
	return string(out)
}

func base64Raw(b []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	var out strings.Builder
	for i := 0; i < len(b); i += 3 {
		var chunk [3]byte
		n := copy(chunk[:], b[i:])
		out.WriteByte(alphabet[chunk[0]>>2])
		out.WriteByte(alphabet[((chunk[0]&0x03)<<4)|(chunk[1]>>4)])
		if n > 1 {
			out.WriteByte(alphabet[((chunk[1]&0x0f)<<2)|(chunk[2]>>6)])
		}
		if n > 2 {
			out.WriteByte(alphabet[chunk[2]&0x3f])
		}
	}
	return out.String()
}

func TestImportPreviewStoreBoundaries(t *testing.T) {
	store, err := NewImportPreviewStore()
	if err != nil {
		t.Fatalf("NewImportPreviewStore: %v", err)
	}
	now := time.Unix(1760000000, 0).UTC()
	base := defaultRuntimeSettings(testConfig())
	base.Revision = 4
	candidate := cloneRuntimeSettings(base)
	candidate.Kinetic.VelocityLimit = 31
	diff := []FabricSettingDiff{{Key: "kinetic.velocity_limit", Risk: "high", ApplyClass: "HOT"}}
	entry, err := store.Remember(candidate, diff, base.Revision, now)
	if err != nil {
		t.Fatalf("Remember: %v", err)
	}
	if !strings.HasPrefix(entry.Token, SettingsImportNonceV2Prefix) || entry.Token == "" {
		t.Fatalf("preview token = %q", entry.Token)
	}
	if got := ChangedModuleList(diff); len(got) != 1 || got[0] != "kinetic" {
		t.Fatalf("ChangedModuleList = %v", got)
	}
	if _, err := store.Claim(entry.Token, base.Revision+1, now); err == nil {
		t.Fatal("claim accepted a mismatched revision")
	}
	entry, err = store.Remember(candidate, diff, base.Revision, now)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := store.Claim(entry.Token, base.Revision, now.Add(time.Minute))
	if err != nil {
		t.Fatalf("Claim: %v", err)
	}
	if claimed.Candidate.Kinetic.VelocityLimit != 31 {
		t.Fatalf("claimed candidate = %d", claimed.Candidate.Kinetic.VelocityLimit)
	}
	if _, err := store.Claim(entry.Token, base.Revision, now.Add(2*time.Minute)); err == nil {
		t.Fatal("preview token was claimable twice")
	}
	expiring, err := store.Remember(candidate, diff, base.Revision, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Claim(expiring.Token, base.Revision, now.Add(ImportPreviewTTL+time.Minute)); err == nil {
		t.Fatal("expired preview token was accepted")
	}
}

func TestModuleValidatorsCanonicalise(t *testing.T) {
	// StyX allow rule canonicalisation and cell normalisation.
	styx := defaultStyxFabricSettings()
	styx.Enabled = true
	styx.Mode = StyxModeMonitor
	styx.Allowlist = []StyxAllowRule{{CgroupID: 42, CIDR: "192.0.2.0/24", PortLo: 0, PortHi: 0}}
	if err := validateStyxFabricSettings(&styx); err != nil {
		t.Fatalf("validateStyxFabricSettings: %v", err)
	}
	if styx.Allowlist[0].CIDR != "192.0.2.0/24" {
		t.Fatalf("styX CIDR not canonicalised: %+v", styx.Allowlist)
	}
	if styx.Allowlist[0].PortHi != 65535 {
		t.Fatalf("styX wildcard port not normalised: %+v", styx.Allowlist)
	}
	// A non-canonical CIDR is rejected (reject-not-repair).
	nonCanonical := defaultStyxFabricSettings()
	nonCanonical.Enabled = true
	nonCanonical.Mode = StyxModeMonitor
	nonCanonical.Allowlist = []StyxAllowRule{{CgroupID: 42, CIDR: "192.0.2.5/24"}}
	if err := validateStyxFabricSettings(&nonCanonical); err == nil {
		t.Fatal("non-canonical styX CIDR was accepted")
	}

	// Titan exec allow-paths are sorted and must already be canonical
	// (reject-not-repair; a non-canonical path is never silently rewritten).
	titan := defaultTitanExecFabricSettings()
	titan.Enabled = true
	titan.Mode = TitanExecModeObserve
	titan.AllowPaths = []string{"/usr/bin/tool", "/opt/tool"}
	if err := validateTitanExecFabricSettings(&titan); err != nil {
		t.Fatalf("validateTitanExecFabricSettings: %v", err)
	}
	if len(titan.AllowPaths) != 2 || titan.AllowPaths[0] != "/opt/tool" || titan.AllowPaths[1] != "/usr/bin/tool" {
		t.Fatalf("titan paths not sorted: %v", titan.AllowPaths)
	}
	nonCanonicalTitan := defaultTitanExecFabricSettings()
	nonCanonicalTitan.Enabled = true
	nonCanonicalTitan.Mode = TitanExecModeObserve
	nonCanonicalTitan.AllowPaths = []string{"/usr/local/bin/../bin/tool"}
	if err := validateTitanExecFabricSettings(&nonCanonicalTitan); err == nil {
		t.Fatal("non-canonical titan allow_path was accepted")
	}

	// L7 rules are sorted and TLS unknown-fingerprint is bounded.
	l7 := defaultL7FabricSettings(config.DefaultConfig().L7)
	l7.Rules = []L7RuleOverride{{ID: "L7.SQLI.UNION_SELECT", Enabled: true, Score: 80, Confidence: 90}}
	if err := validateL7FabricSettings(&l7); err != nil {
		t.Fatalf("validateL7FabricSettings: %v", err)
	}
	if l7.Rules[0].ID != "L7.SQLI.UNION_SELECT" {
		t.Fatalf("l7 rules = %+v", l7.Rules)
	}
	if err := validateL7FabricSettings(&l7); err != nil {
		t.Fatalf("second validation failed: %v", err)
	}

	// Threat-intel feed ids and host lists are normalised.
	ti := defaultThreatIntelFabricSettings(config.DefaultConfig().Feeds, config.DefaultThreatFeedSources)
	ti.Transport.AllowedHosts = []string{"Feeds.Example.Test."}
	if err := validateThreatIntelFabricSettings(&ti); err != nil {
		t.Fatalf("validateThreatIntelFabricSettings: %v", err)
	}
	if len(ti.Transport.AllowedHosts) != 1 || ti.Transport.AllowedHosts[0] != "feeds.example.test" {
		t.Fatalf("threat-intel hosts = %v", ti.Transport.AllowedHosts)
	}

	// Forensic quarantine roots are normalised and sorted.
	fx := defaultForensicsFabricSettings()
	fx.Quarantine.AllowedRoots = []string{"/var/tmp", "/var/tmp", "/srv/data"}
	if err := validateForensicsFabricSettings(&fx); err != nil {
		t.Fatalf("validateForensicsFabricSettings: %v", err)
	}
	if got := fx.Quarantine.AllowedRoots; len(got) != 2 || got[0] != "/srv/data" || got[1] != "/var/tmp" {
		t.Fatalf("forensics roots = %v", got)
	}
	unclean := defaultForensicsFabricSettings()
	unclean.Quarantine.AllowedRoots = []string{"/var/tmp/"}
	if err := validateForensicsFabricSettings(&unclean); err == nil {
		t.Fatal("non-clean quarantine root was accepted")
	}

	// Boot trust PCR selection is de-duplicated and sorted.
	bt := defaultBootTrustFabricSettings()
	bt.RequiredPCRSelection = []int{11, 0, 11, 7}
	if err := validateBootTrustFabricSettings(&bt); err != nil {
		t.Fatalf("validateBootTrustFabricSettings: %v", err)
	}
	if got := bt.RequiredPCRSelection; len(got) != 3 || got[0] != 0 || got[2] != 11 {
		t.Fatalf("boot trust PCRs = %v", got)
	}
}

func TestBootstrapFloorMirror(t *testing.T) {
	if got := BootstrapPolicyGenerationFloor(); got != 1 {
		t.Fatalf("settings bootstrap floor mirror = %d, want 1", got)
	}
}

func TestCanaryTypes(t *testing.T) {
	for _, c := range []CanaryType{CanarySSHKey, CanaryCloudCred, CanaryShadow, CanaryDotEnv} {
		if c == "" {
			t.Fatal("empty canary type")
		}
	}
}

func TestWitnessEndpointAllowsRFC1918AndBlocksMetadata(t *testing.T) {
	for _, allowed := range []string{"https://192.168.1.50", "https://10.10.0.5", "https://witness.example.test"} {
		if err := validateWitnessEndpoint(allowed); err != nil {
			t.Fatalf("expected witness endpoint %q to remain allowed, got %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"https://169.254.169.254",
		"https://100.100.100.200",
		"https://168.63.129.16",
		"https://192.0.0.192",
		"https://[fd00:ec2::254]",
		"https://[::ffff:168.63.129.16]",
		"https://[::ffff:192.0.0.192]",
	} {
		if err := validateWitnessEndpoint(blocked); err == nil {
			t.Fatalf("expected witness metadata endpoint %q to be blocked", blocked)
		}
	}
}
