package updater

// V6.4.0 FIND-001 regression tests: production hybrid-PQC policy for A/B
// bundles. The tests use throwaway keys only and never touch real release keys.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

func hybridRegistryTestDocument(mlPublic, slhPublic []byte, state string) []byte {
	document := map[string]any{
		"schema": hybridRegistrySchema,
		"keys": []map[string]string{{
			"key_id":                               hybridKeyID(mlPublic, slhPublic),
			"state":                                state,
			"ml_dsa_87_public_key_base64":          base64.StdEncoding.EncodeToString(mlPublic),
			"slh_dsa_shake_256s_public_key_base64": base64.StdEncoding.EncodeToString(slhPublic),
		}},
	}
	encoded, _ := json.Marshal(document)
	return encoded
}

func writeHybridRegistry(t *testing.T, mlPublic, slhPublic []byte, state string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "root-keys.json")
	if err := os.WriteFile(path, hybridRegistryTestDocument(mlPublic, slhPublic, state), 0o600); err != nil {
		t.Fatalf("write registry: %v", err)
	}
	return path
}

func TestParseHybridRootKeysStrictness(t *testing.T) {
	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("ML-DSA-87 key: %v", err)
	}
	_ = mlPrivate
	slhPublic := bytes.Repeat([]byte{0x42}, pqc.SLHDSASHAKE256sPublicKeySize)
	valid := hybridRegistryTestDocument(mlPublic.Encode(), slhPublic, "active")

	mutate := func(change func(document map[string]any)) []byte {
		var document map[string]any
		if err := json.Unmarshal(valid, &document); err != nil {
			t.Fatalf("decode valid registry: %v", err)
		}
		change(document)
		encoded, _ := json.Marshal(document)
		return encoded
	}
	keyEntry := func(document map[string]any) map[string]any {
		return document["keys"].([]any)[0].(map[string]any)
	}

	cases := map[string][]byte{
		"trailing data": append(append([]byte(nil), valid...), []byte("{}")...),
		"unknown field": mutate(func(d map[string]any) { d["extra"] = true }),
		"bad schema":    mutate(func(d map[string]any) { d["schema"] = "other" }),
		"no keys":       mutate(func(d map[string]any) { d["keys"] = []any{} }),
		"bad state":     mutate(func(d map[string]any) { keyEntry(d)["state"] = "valid" }),
		"retired only":  mutate(func(d map[string]any) { keyEntry(d)["state"] = "retired" }),
		"wrong key id":  mutate(func(d map[string]any) { keyEntry(d)["key_id"] = strings.Repeat("0", 64) }),
		"short ml key": mutate(func(d map[string]any) {
			keyEntry(d)["ml_dsa_87_public_key_base64"] = base64.StdEncoding.EncodeToString([]byte("short"))
		}),
		"noncanonical base64": mutate(func(d map[string]any) {
			keyEntry(d)["slh_dsa_shake_256s_public_key_base64"] = base64.StdEncoding.EncodeToString(slhPublic) + "\n"
		}),
	}
	for name, raw := range cases {
		if _, err := ParseHybridRootKeys(raw); err == nil {
			t.Fatalf("%s: registry accepted", name)
		}
	}
	keys, err := ParseHybridRootKeys(valid)
	if err != nil || len(keys) != 1 || keys[0].KeyID == "" || !keys[0].Usable() {
		t.Fatalf("valid registry: keys=%d err=%v", len(keys), err)
	}
}

func TestLoadHybridRootKeysFileHygiene(t *testing.T) {
	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("ML-DSA-87 key: %v", err)
	}
	_ = mlPrivate
	slhPublic := bytes.Repeat([]byte{0x42}, pqc.SLHDSASHAKE256sPublicKeySize)
	valid := writeHybridRegistry(t, mlPublic.Encode(), slhPublic, "active")

	if _, err := LoadHybridRootKeysFile("relative/root-keys.json"); err == nil {
		t.Fatal("relative registry path accepted")
	}
	worldWritable := filepath.Join(t.TempDir(), "world-keys.json")
	if err := os.WriteFile(worldWritable, hybridRegistryTestDocument(mlPublic.Encode(), slhPublic, "active"), 0o600); err != nil {
		t.Fatalf("write world-writable registry: %v", err)
	}
	if err := os.Chmod(worldWritable, 0o666); err != nil {
		t.Fatalf("chmod world-writable registry: %v", err)
	}
	if _, err := LoadHybridRootKeysFile(worldWritable); err == nil {
		t.Fatal("group/world-writable registry accepted")
	}
	linkPath := filepath.Join(t.TempDir(), "linked-keys.json")
	if err := os.Symlink(valid, linkPath); err != nil {
		t.Fatalf("symlink registry: %v", err)
	}
	if _, err := LoadHybridRootKeysFile(linkPath); err == nil {
		t.Fatal("symlinked registry accepted")
	}
	if _, err := LoadHybridRootKeysFile(valid); err != nil {
		t.Fatalf("valid registry rejected: %v", err)
	}
}

func TestConfigFromEnvironmentPolicy(t *testing.T) {
	mlPrivate, mlPublic, err := pqc.GenerateKey()
	if err != nil {
		t.Fatalf("ML-DSA-87 key: %v", err)
	}
	_ = mlPrivate
	slhPublic := bytes.Repeat([]byte{0x42}, pqc.SLHDSASHAKE256sPublicKeySize)
	base := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: make([]byte, 32), Now: testFixedTime}

	t.Setenv(HybridRootKeysEnv, "")
	t.Setenv(LegacyVerifyEnv, "1")
	open, err := ConfigFromEnvironment(base)
	if err != nil || open.RequireHybrid || len(open.HybridKeys) != 0 {
		t.Fatalf("open window without registry: require=%v keys=%d err=%v", open.RequireHybrid, len(open.HybridKeys), err)
	}

	t.Setenv(LegacyVerifyEnv, "0")
	if _, err := ConfigFromEnvironment(base); !errors.Is(err, ErrHybridRegistryRequired) {
		t.Fatalf("closed window without registry: got %v, want ErrHybridRegistryRequired", err)
	}

	registry := writeHybridRegistry(t, mlPublic.Encode(), slhPublic, "active")
	t.Setenv(HybridRootKeysEnv, registry)
	t.Setenv(LegacyVerifyEnv, "0")
	hybrid, err := ConfigFromEnvironment(base)
	if err != nil {
		t.Fatalf("closed window with registry: %v", err)
	}
	if !hybrid.RequireHybrid || len(hybrid.HybridKeys) != 1 || hybrid.HybridVerifier == nil {
		t.Fatalf("hybrid config incomplete: require=%v keys=%d verifier=%v", hybrid.RequireHybrid, len(hybrid.HybridKeys), hybrid.HybridVerifier != nil)
	}

	t.Setenv(HybridRootKeysEnv, filepath.Join(t.TempDir(), "missing.json"))
	if _, err := ConfigFromEnvironment(base); err == nil {
		t.Fatal("invalid registry path accepted")
	}
}

// newHybridPolicyUpdater builds an updater from the production environment
// policy while keeping the test's pinned Ed25519 anchor and fake SLH verifier.
func newHybridPolicyUpdater(t *testing.T, material *bundleMaterial, signer *testSigner) (*Updater, *testSLHVerifier) {
	t.Helper()
	base := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}
	verifier := attachHybrid(t, material, &base)
	mlPublic := base.HybridMLDSAPublicKey.Encode()
	t.Setenv(HybridRootKeysEnv, writeHybridRegistry(t, mlPublic, base.HybridSLHDSAPublicKey, "active"))
	t.Setenv(LegacyVerifyEnv, "1")
	config, err := ConfigFromEnvironment(base)
	if err != nil {
		t.Fatalf("ConfigFromEnvironment: %v", err)
	}
	instance, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return instance, verifier
}

func TestHybridPolicyAcceptsEnvelopeAndRejectsLegacy(t *testing.T) {
	signer := newTestSigner(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	instance, _ := newHybridPolicyUpdater(t, material, signer)
	verified, err := stageAndVerify(t, instance, material, VerifyOptions{})
	if err != nil {
		t.Fatalf("hybrid bundle rejected: %v", err)
	}
	if !verified.HybridVerified {
		t.Fatal("hybrid bundle not reported as hybrid-verified")
	}

	legacy := buildBundleMaterial(t, signer, "6.4.1")
	if _, err := stageAndVerify(t, instance, legacy, VerifyOptions{}); !errors.Is(err, ErrHybridRequired) {
		t.Fatalf("legacy bundle with required hybrid: got %v, want ErrHybridRequired", err)
	}

	// A configured window with no registry still accepts legacy bundles ...
	t.Setenv(HybridRootKeysEnv, "")
	t.Setenv(LegacyVerifyEnv, "1")
	legacyConfig, err := ConfigFromEnvironment(Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime})
	if err != nil || legacyConfig.RequireHybrid {
		t.Fatalf("legacy window config: require=%v err=%v", legacyConfig.RequireHybrid, err)
	}
	legacyUpdater, err := New(legacyConfig)
	if err != nil {
		t.Fatalf("New legacy updater: %v", err)
	}
	if _, err := stageAndVerify(t, legacyUpdater, legacy, VerifyOptions{}); err != nil {
		t.Fatalf("legacy bundle rejected inside the open window: %v", err)
	}
	// ... but a bundle that carries an envelope cannot be verified without keys,
	// and never falls back to the legacy signature.
	enveloped := buildBundleMaterial(t, signer, "6.4.2")
	envelopedConfig := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime}
	attachHybrid(t, enveloped, &envelopedConfig)
	envelopedConfig.HybridMLDSAPublicKey = nil
	envelopedConfig.HybridSLHDSAPublicKey = nil
	envelopedConfig.HybridVerifier = nil
	envelopedUpdater, err := New(envelopedConfig)
	if err != nil {
		t.Fatalf("New enveloped updater: %v", err)
	}
	if _, err := stageAndVerify(t, envelopedUpdater, enveloped, VerifyOptions{}); err == nil {
		t.Fatal("envelope without hybrid keys was accepted (silent legacy fallback)")
	}
}

func TestHybridJSONWrapperSchema(t *testing.T) {
	signer := newTestSigner(t)
	material := buildBundleMaterial(t, signer, "6.4.0")
	config := Config{RootDir: t.TempDir(), PinnedReleasePublicKey: signer.publicKey(), Now: testFixedTime, RequireHybrid: true}
	attachHybrid(t, material, &config)
	envelopeDocument := material.files[HybridEnvelopeFileName]
	delete(material.files, HybridEnvelopeFileName)
	good := map[string]string{
		"schema":          hybridEnvelopeWrapperSchema,
		"envelope_base64": base64.StdEncoding.EncodeToString(envelopeDocument),
	}
	encoded, _ := json.Marshal(good)
	material.files[HybridEnvelopeJSONFileName] = encoded
	instance, err := New(config)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := stageAndVerify(t, instance, material, VerifyOptions{}); err != nil {
		t.Fatalf("canonical JSON wrapper rejected: %v", err)
	}

	bad := map[string]string{
		"schema":          "vgt-gedefense-pqc-root-envelope-v2",
		"envelope_base64": base64.StdEncoding.EncodeToString(envelopeDocument),
	}
	encoded, _ = json.Marshal(bad)
	material.files[HybridEnvelopeJSONFileName] = encoded
	if _, err := stageAndVerify(t, instance, material, VerifyOptions{}); err == nil {
		t.Fatal("hybrid JSON wrapper with a foreign schema accepted")
	}
}

func TestShippedPQCRootKeysRegistryValid(t *testing.T) {
	shipped, err := filepath.Abs(filepath.Join("..", "..", "..", "release", "pqc-root-keys.json"))
	if err != nil {
		t.Fatalf("resolve shipped registry path: %v", err)
	}
	keys, err := LoadHybridRootKeysFile(shipped)
	if err != nil {
		t.Fatalf("load shipped pqc-root-keys.json: %v", err)
	}
	if len(keys) == 0 || !keys[0].Usable() || keys[0].KeyID == "" {
		t.Fatalf("shipped registry has no usable active key: %+v", keys)
	}
	t.Setenv(HybridRootKeysEnv, shipped)
	t.Setenv(LegacyVerifyEnv, "0")
	cfg, err := ConfigFromEnvironment(Config{RootDir: t.TempDir(), PinnedReleasePublicKey: make([]byte, 32), Now: testFixedTime})
	if err != nil {
		t.Fatalf("ConfigFromEnvironment with shipped registry: %v", err)
	}
	if !cfg.RequireHybrid || len(cfg.HybridKeys) == 0 || cfg.HybridVerifier == nil {
		t.Fatalf("expected strict RequireHybrid config with shipped registry: %+v", cfg)
	}
}
