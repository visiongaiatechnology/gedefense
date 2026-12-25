package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestConfigCompatFacadeDefaultAndLoad pins the package-main compatibility
// contract: defaultConfig/loadConfig keep the historical defaults, the
// test-isolated dashboard token path and the exact parse/validate behaviour
// while the implementation lives in internal/config.
func TestConfigCompatFacadeDefaultAndLoad(t *testing.T) {
	cfg := defaultConfig()
	if cfg.Node.Name != "VGT-Beta-Node" || cfg.Node.Interface != "auto" || cfg.Node.Mode != "standalone" {
		t.Fatalf("unexpected node defaults: %+v", cfg.Node)
	}
	if cfg.Dashboard.Listen != canonicalDashboardInternalListen {
		t.Fatalf("dashboard listen = %q, want %q", cfg.Dashboard.Listen, canonicalDashboardInternalListen)
	}
	if cfg.Dashboard.TokenFile != defaultDashboardTokenFile {
		t.Fatalf("dashboard token file = %q, want test-isolated %q", cfg.Dashboard.TokenFile, defaultDashboardTokenFile)
	}
	if cfg.Defense.Enforcement != "observe" || cfg.XDR.Mode != "observe" || cfg.Release.Channel != "beta" {
		t.Fatalf("unexpected mode defaults: defense=%q xdr=%q release=%q", cfg.Defense.Enforcement, cfg.XDR.Mode, cfg.Release.Channel)
	}
	if cfg.Cells.AutoConfineAction != cellActionRevokeNetwork {
		t.Fatalf("cells auto-confine action = %q, want %q", cfg.Cells.AutoConfineAction, cellActionRevokeNetwork)
	}
	if cfg.Titan.Mode != "observe" {
		t.Fatalf("titan mode = %q, want observe (canonicalized to OBSERVE by validation)", cfg.Titan.Mode)
	}
	if len(cfg.Feeds.Sources) != len(DefaultThreatFeeds) || len(DefaultThreatFeeds) != 9 {
		t.Fatalf("feed defaults = %d sources / %d legacy URLs, want 9", len(cfg.Feeds.Sources), len(DefaultThreatFeeds))
	}
	if err := validateConfig(&cfg); err != nil {
		t.Fatalf("shipped defaults rejected by facade validateConfig: %v", err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "gedefense.toml")

	if err := os.WriteFile(path, []byte("[node]\nname = \"compat-node\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig valid overlay: %v", err)
	}
	if loaded.Node.Name != "compat-node" || loaded.Dashboard.TokenFile != defaultDashboardTokenFile {
		t.Fatalf("loaded node=%q token=%q, want compat-node and test-isolated token", loaded.Node.Name, loaded.Dashboard.TokenFile)
	}

	if err := os.WriteFile(path, []byte("[dashboard]\ntoken_file = \"/tmp/compat-explicit.token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err = loadConfig(path)
	if err != nil {
		t.Fatalf("loadConfig explicit token overlay: %v", err)
	}
	if loaded.Dashboard.TokenFile != "/tmp/compat-explicit.token" {
		t.Fatalf("explicit token_file was overwritten: %q", loaded.Dashboard.TokenFile)
	}

	if err := os.WriteFile(path, []byte("[node]\nmagic = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil {
		t.Fatal("unknown config key was accepted through the facade")
	}
}
