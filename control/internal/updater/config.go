package updater

// V6.4.0 FIND-001 fix: the updater Config lives in its own file so the bundle
// and verification units stay reviewable (<500 lines each). The production
// hybrid-PQC wiring is applied by ConfigFromEnvironment in hybridenv.go.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// Config configures an Updater. RootDir is required; everything else has safe
// production defaults.
type Config struct {
	// RootDir is the release base directory (default DefaultRootDir).
	RootDir string
	// PinnedReleasePublicKey is the release trust anchor. Defaults to the
	// production release key from docs/security/RELEASE-KEYS.md; the updater never accepts a
	// caller-chosen key per verification call.
	PinnedReleasePublicKey ed25519.PublicKey
	// PinnedReleaseOverlapPublicKey is the optional rotation overlap anchor. It is
	// populated only by ProductionConfig() from the compile-time build pin; explicit
	// test configs that set only PinnedReleasePublicKey stay single-key.
	PinnedReleaseOverlapPublicKey ed25519.PublicKey
	// RequireHybrid makes the post-quantum hybrid envelope mandatory. With
	// false (default during the dual-verify window) a bundle without a hybrid
	// envelope is verified with the pinned Ed25519 anchor only; a bundle that
	// DOES contain a hybrid envelope is always verified fully.
	RequireHybrid bool
	// HybridMLDSAPublicKey is the ML-DSA-87 public key for the hybrid envelope.
	HybridMLDSAPublicKey *pqc.PublicKey
	// HybridSLHDSAPublicKey is the SLH-DSA-SHAKE-256s public key for the hybrid
	// envelope.
	HybridSLHDSAPublicKey []byte
	// HybridKeys is the production form of the pinned hybrid root keys: one or
	// more active/overlap registry entries loaded via ConfigFromEnvironment. The
	// verifier tries every usable key, so a rotation overlap window works without
	// weakening trust (both signatures must still verify under one key).
	HybridKeys []HybridRootKey
	// HybridVerifier verifies the SLH-DSA part of the hybrid envelope. When a
	// hybrid envelope is present or required, a nil verifier is an error (never
	// a silent Ed25519-only fallback).
	HybridVerifier pqc.SLHDSAVerifier
	// UpdateWindow is the optional XDR self-guard/FIM update window marker
	// managed around a commit. Nil disables the window integration.
	UpdateWindow *UpdateWindow
	// Preflight is an optional pre-commit hook invoked by Install after
	// signature/checksum verification and before any slot/window mutation. A
	// returned error aborts the install fail-closed.
	Preflight PreflightHook
	// Now is the clock used for manifest freshness checks (default time.Now).
	Now func() time.Time
}

// Updater is the A/B updater security core bound to one root directory.
type Updater struct {
	config       Config
	rootDir      string
	releasesDir  string
	currentLink  string
	previousLink string
}

// ProductionConfig returns the production configuration with the compile-time
// pinned release anchors (active + optional rotation overlap). Unlike
// DefaultConfig it reports an invalid build pin as an error, so production
// callers fail closed instead of panicking inside a library.
func ProductionConfig() (Config, error) {
	active, overlap, err := pinnedReleasePublicKeysFromBuild()
	if err != nil {
		return Config{}, err
	}
	return Config{
		RootDir:                       DefaultRootDir,
		PinnedReleasePublicKey:        active,
		PinnedReleaseOverlapPublicKey: overlap,
		Now:                           time.Now,
	}, nil
}

// DefaultConfig is the legacy/test convenience wrapper around ProductionConfig.
// New production code must call ProductionConfig and handle the error; this
// helper keeps older callers and tests working and deliberately panics on an
// invalid build pin instead of silently using a fallback anchor.
//
// Deprecated: use ProductionConfig for production and Config with an explicit
// test key for tests.
func DefaultConfig() Config {
	config, err := ProductionConfig()
	if err != nil {
		panic("updater: pinned release public key build pin is invalid: " + err.Error())
	}
	return config
}

// pinnedReleasePublicKeysFromBuild parses and validates the compile-time pins.
// An invalid active or overlap hex value is always ErrConfig (never ignored);
// the overlap must differ from the active key.
func pinnedReleasePublicKeysFromBuild() (ed25519.PublicKey, ed25519.PublicKey, error) {
	active, err := pinnedReleasePublicKeyFromHex(PinnedReleasePublicKeyHex)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid compile-time active release pin: %v", ErrConfig, err)
	}
	overlapValue := strings.TrimSpace(PinnedReleaseOverlapPublicKeyHex)
	if overlapValue == "" {
		return active, nil, nil
	}
	overlap, err := pinnedReleasePublicKeyFromHex(overlapValue)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: invalid compile-time overlap release pin: %v", ErrConfig, err)
	}
	if bytes.Equal(active, overlap) {
		return nil, nil, fmt.Errorf("%w: overlap release pin equals the active release pin", ErrConfig)
	}
	return active, overlap, nil
}

// PinnedReleaseKeyDiagnostics returns one stable, secret-free line describing the
// compile-time release pins. Only SHA-256 fingerprints are emitted (the public
// keys themselves are public metadata, but the fingerprint form is the stable
// dist-gate contract):
//
//	release-key-pinned active=<sha256> overlap=<sha256|none> fingerprint=<sha256(active||overlap)>
func PinnedReleaseKeyDiagnostics() (string, error) {
	active, overlap, err := pinnedReleasePublicKeysFromBuild()
	if err != nil {
		return "", err
	}
	fingerprint := sha256.New()
	_, _ = fingerprint.Write(active)
	activeFingerprint := sha256.Sum256(active)
	overlapText := "none"
	if len(overlap) > 0 {
		overlapDigest := sha256.Sum256(overlap)
		overlapText = hex.EncodeToString(overlapDigest[:])
		_, _ = fingerprint.Write(overlap)
	}
	return fmt.Sprintf("release-key-pinned active=%s overlap=%s fingerprint=%s",
		hex.EncodeToString(activeFingerprint[:]), overlapText, hex.EncodeToString(fingerprint.Sum(nil))), nil
}

// New validates the configuration and prepares the managed root directory.
func New(config Config) (*Updater, error) {
	normalized, err := normalizeConfig(config)
	if err != nil {
		return nil, err
	}
	updater := &Updater{
		config:       normalized,
		rootDir:      normalized.RootDir,
		releasesDir:  filepath.Join(normalized.RootDir, "releases"),
		currentLink:  filepath.Join(normalized.RootDir, "current"),
		previousLink: filepath.Join(normalized.RootDir, "previous"),
	}
	if err := updater.prepareRoot(); err != nil {
		return nil, err
	}
	return updater, nil
}

func normalizeConfig(config Config) (Config, error) {
	if config.RootDir == "" {
		config.RootDir = DefaultRootDir
	}
	if !filepath.IsAbs(config.RootDir) {
		return Config{}, fmt.Errorf("%w: RootDir must be absolute", ErrConfig)
	}
	config.RootDir = filepath.Clean(config.RootDir)
	if config.RootDir == string(filepath.Separator) {
		return Config{}, fmt.Errorf("%w: RootDir must not be the filesystem root", ErrConfig)
	}
	if len(config.PinnedReleasePublicKey) != ed25519.PublicKeySize {
		return Config{}, fmt.Errorf("%w: pinned release public key must be %d bytes", ErrConfig, ed25519.PublicKeySize)
	}
	if len(config.PinnedReleaseOverlapPublicKey) != 0 {
		if len(config.PinnedReleaseOverlapPublicKey) != ed25519.PublicKeySize {
			return Config{}, fmt.Errorf("%w: pinned overlap release public key must be %d bytes", ErrConfig, ed25519.PublicKeySize)
		}
		if bytes.Equal(config.PinnedReleaseOverlapPublicKey, config.PinnedReleasePublicKey) {
			return Config{}, fmt.Errorf("%w: pinned overlap release public key equals the active key", ErrConfig)
		}
	}
	if len(config.HybridKeys) > 0 {
		for index, key := range config.HybridKeys {
			if key.ML == nil {
				return Config{}, fmt.Errorf("%w: hybrid key %d has no ML-DSA-87 public key", ErrConfig, index)
			}
			if len(key.SLH) != pqc.SLHDSASHAKE256sPublicKeySize {
				return Config{}, fmt.Errorf("%w: hybrid key %d has an invalid SLH-DSA public key", ErrConfig, index)
			}
		}
		if config.HybridVerifier == nil {
			return Config{}, fmt.Errorf("%w: HybridKeys needs an SLH-DSA verifier", ErrConfig)
		}
	}
	if config.RequireHybrid && len(config.HybridKeys) == 0 {
		if config.HybridMLDSAPublicKey == nil {
			return Config{}, fmt.Errorf("%w: RequireHybrid needs an ML-DSA-87 public key", ErrConfig)
		}
		if len(config.HybridSLHDSAPublicKey) == 0 {
			return Config{}, fmt.Errorf("%w: RequireHybrid needs an SLH-DSA public key", ErrConfig)
		}
		if config.HybridVerifier == nil {
			return Config{}, fmt.Errorf("%w: RequireHybrid needs an SLH-DSA verifier", ErrConfig)
		}
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return config, nil
}
