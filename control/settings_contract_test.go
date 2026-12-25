// Welle 2B contract tests for the internal/settings extraction.
//
// These pin the two properties the layer extraction must never lose:
//   - internal/settings imports only Layer 1 + Layer 2a (+ stdlib): no
//     internal/policy peer, no state, no Layer 3, no package main, no third-party
//     module;
//   - the root package still observes the exact same type identity and the same
//     behaviour through the compatibility facade (hooks registered, validation
//     active, bootstrap floor mirrored).
package main

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
	"github.com/visiongaiatechnology/gedefense/control/internal/testmode"
)

// TestSettingsLayerImportsAllowedList enforces the Layer-2b import contract from
// the Welle-2B task: only stdlib plus Layer 1 (config, secguard, contracts,
// pqc) and Layer 2a (testmode, evidence, coreipc) may be imported. The
// architecture guard checks the package graph; this test additionally names the
// forbidden targets explicitly so a regression is self-explanatory.
func TestSettingsLayerImportsAllowedList(t *testing.T) {
	t.Parallel()
	const modulePrefix = "github.com/visiongaiatechnology/gedefense/control/"
	allowedInternal := map[string]bool{
		"internal/config":    true,
		"internal/secguard":  true,
		"internal/contracts": true,
		"internal/coreipc":   true,
		"internal/evidence":  true,
		"internal/testmode":  true,
		"pqc":                true,
		"pqc/slhdsa":         true,
	}
	forbidden := []string{
		"internal/policy",
		"internal/state",
		"internal/httpapi",
		"cmd/gedefense-control",
	}

	entries, err := os.ReadDir("internal/settings")
	if err != nil {
		t.Fatalf("read internal/settings: %v", err)
	}
	fset := token.NewFileSet()
	files := 0
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		files++
		file, err := parser.ParseFile(fset, filepath.Join("internal/settings", name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, imp := range file.Imports {
			pkg := strings.Trim(imp.Path.Value, `"`)
			seen[pkg] = true
			for _, bad := range forbidden {
				if pkg == modulePrefix+bad || strings.HasPrefix(pkg, modulePrefix+bad+"/") {
					t.Errorf("%s imports forbidden Layer-2b target %q", name, pkg)
				}
			}
			if pkg == modulePrefix || strings.HasPrefix(pkg, modulePrefix) {
				rel := strings.TrimPrefix(pkg, modulePrefix)
				if rel == "" || strings.HasPrefix(rel, "internal/") && !allowedInternal[rel] {
					t.Errorf("%s imports non-Layer-1/2a package %q", name, pkg)
				}
				if rel != "" && !strings.HasPrefix(rel, "internal/") && !allowedInternal[rel] {
					t.Errorf("%s imports unexpected module package %q", name, pkg)
				}
				continue
			}
			// Any non-stdlib import has a dot in its first path element.
			if strings.Contains(strings.Split(pkg, "/")[0], ".") {
				t.Errorf("%s imports third-party package %q (0 external modules allowed)", name, pkg)
			}
		}
	}
	if files == 0 {
		t.Fatal("no production Go files found in internal/settings")
	}
	for _, required := range []string{
		modulePrefix + "internal/config",
		modulePrefix + "internal/secguard",
		modulePrefix + "internal/testmode",
	} {
		if !seen[required] {
			t.Errorf("internal/settings never imports expected Layer-1/2a package %q", required)
		}
	}
	for _, forbiddenPkg := range []string{modulePrefix + "internal/policy", modulePrefix + "internal/state"} {
		if seen[forbiddenPkg] {
			t.Errorf("internal/settings imports forbidden package %q", forbiddenPkg)
		}
	}
	if len(seen) == 0 {
		t.Fatal("import scan found no imports (vacuous)")
	}
}

// TestSettingsCompatibilityTypeIdentity pins that the root facade uses real
// aliases (same type identity), not copied structs, for the settings document
// and the store.
func TestSettingsCompatibilityTypeIdentity(t *testing.T) {
	t.Parallel()
	var _ settings.RuntimeSettings = RuntimeSettings{}
	var _ RuntimeSettings = settings.RuntimeSettings{}
	var _ *settings.SettingsStore = (*SettingsStore)(nil)
	var _ *SettingsStore = (*settings.SettingsStore)(nil)
	var _ settings.StyxFabricSettings = StyxFabricSettings{}
	var _ testmode.Settings = TestModeSettings{}
	var _ settings.CasePolicy = CasePolicy{}
	var _ settings.FabricSettingDiff = FabricSettingDiff{}
}

// TestSettingsBootstrapFloorMirror pins the settings-side mirror of the
// policy anti-rollback floor. settings is a Layer-2b peer of policy and must not
// import it, so the value is mirrored in the settings package and checked here.
func TestSettingsBootstrapFloorMirror(t *testing.T) {
	t.Parallel()
	if got := settingsBootstrapPolicyGenerationFloor(); got != bootstrapPolicyGenerationFloor {
		t.Fatalf("settings bootstrap floor mirror = %d, policy floor = %d", got, bootstrapPolicyGenerationFloor)
	}
	if bootstrapPolicyGenerationFloor == 0 {
		t.Fatal("bootstrap policy generation floor must be non-zero")
	}
}

// TestSettingsRootHooksAreWired proves the callbacks registered by
// settings_adapter.go's init() are live: a normal revision validates, while an
// unsafe feed URL is rejected by the root feed validator and detection apply
// picks up the compiled-in XDR rule scores plus the host protection roots.
func TestSettingsRootHooksAreWired(t *testing.T) {
	t.Parallel()
	base := defaultRuntimeSettings(defaultConfig())
	if err := validateRuntimeSettings(&base); err != nil {
		t.Fatalf("default settings do not validate through the root facade: %v", err)
	}
	badURL := cloneRuntimeSettings(base)
	if len(badURL.ThreatIntel.Feeds) == 0 {
		t.Fatal("default settings carry no threat feed to exercise the feed URL hook")
	}
	badURL.ThreatIntel.Feeds[0].URL = "http://insecure.example.test/list.txt"
	if err := validateRuntimeSettings(&badURL); err == nil {
		t.Fatal("root facade accepted an http feed URL: feed validator hook not wired")
	}

	next := cloneRuntimeSettings(base)
	if err := applyDetectionSettings(&next, defaultDetectionFabricSettings()); err != nil {
		t.Fatalf("applyDetectionSettings through the facade: %v", err)
	}
	if len(next.XDRFabric.RuleOverrides) == 0 {
		t.Fatal("detection apply produced no rule overrides: XDR score hook not wired")
	}
	found := false
	for _, rule := range next.CustomRules {
		if rule.ID == detectionCredentialRuleID {
			found = true
		}
	}
	if !found {
		t.Fatal("detection apply produced no credential operator rule")
	}
}
