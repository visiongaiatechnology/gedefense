// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME

package main

// derive-release-key: deterministic offline release-root key derivation.
//
// One high-entropy master seed (or passphrase) + a key index deterministically
// produce the Ed25519, ML-DSA-87 and SLH-DSA-SHAKE-256s release keys. The KDF is
// implemented in control/internal/releasekey and is byte-identical to
// scripts/release-tool.py. Only public values are ever printed; private material
// is written solely when --out-private is given explicitly (0600, atomic, no
// overwrite without --force).

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/visiongaiatechnology/gedefense/control/internal/releasekey"
)

const (
	derivedSchema = "vgt.gedefense.release-key-derivation.v1"
	// File names are the documented, signer-compatible contract:
	//   ed25519-private.key  raw 64-byte Ed25519 private key (seed||public)
	//   ed25519-public.key   raw 32-byte Ed25519 public key
	//   mldsa87.seed         raw 32-byte FIPS 204 seed (pqc.MLDSA87SeedSize)
	//   slhdsa.sk            raw 128-byte FIPS 205 private key
	//   mldsa87.pub          raw 2592-byte ML-DSA-87 public key
	//   slhdsa.pub           raw 64-byte SLH-DSA public key
	//   root-keys.json       pinned hybrid root-key registry (public)
	derivedEd25519Private = "ed25519-private.key"
	derivedEd25519Public  = "ed25519-public.key"
	derivedMLDSASeed      = "mldsa87.seed"
	derivedSLHDSAKey      = "slhdsa.sk"
	derivedMLDSAPublic    = "mldsa87.pub"
	derivedSLHDSAPublic   = "slhdsa.pub"
	derivedRegistry       = "root-keys.json"
	maxPassphraseBytes    = 4096
)

func runDeriveReleaseKey(args []string) int {
	set := newFlagSet("derive-release-key")
	seedFile := set.String("master-seed-file", "", "absolute 0600 file with a raw/hex/base64 32-byte master seed")
	passphraseStdin := set.Bool("passphrase-stdin", false, "read the master passphrase from stdin (preferred; no argv leak)")
	keyIndex := set.Uint64("key-index", 0, "uint32 derivation index (rotation/overlap)")
	outPrivate := set.String("out-private", "", "absolute directory to write 0600 private key files")
	outPublic := set.String("out-public", "", "absolute directory to write public keys and the root-keys registry")
	force := set.Bool("force", false, "overwrite existing output files")
	emitPin := set.Bool("emit-pin", false, "print only RELEASE_SIGNING_PUBLIC_KEY=<64-hex> (self-build pin)")
	_ = set.Bool("json", true, "JSON output on stdout (default)")
	if ok, code := parseFlags(set, args); !ok {
		return code
	}
	if *keyIndex > math.MaxUint32 {
		return failf("derive-release-key: --key-index exceeds uint32")
	}
	if *emitPin && (*outPrivate != "" || *outPublic != "") {
		return failf("derive-release-key: --emit-pin cannot be combined with output directories")
	}
	master, code := readDeriveMaster(*seedFile, *passphraseStdin)
	if code != 0 {
		return code
	}
	defer clear(master)
	material, err := releasekey.Derive(master, uint32(*keyIndex))
	if err != nil {
		return failf("derive-release-key: %v", err)
	}
	defer material.Clear()
	if *emitPin {
		fmt.Printf("RELEASE_SIGNING_PUBLIC_KEY=%s\n", hex.EncodeToString(material.Ed25519Public))
		return 0
	}
	if *outPrivate != "" || *outPublic != "" {
		if !filepath.IsAbs(*outPrivate) && *outPrivate != "" {
			return failf("derive-release-key: --out-private must be absolute")
		}
		if !filepath.IsAbs(*outPublic) && *outPublic != "" {
			return failf("derive-release-key: --out-public must be absolute")
		}
	}
	privateFiles, publicFiles, filesErr := writeDerivedFiles(material, *outPrivate, *outPublic, *force)
	if filesErr != nil {
		return failf("derive-release-key: %v", filesErr)
	}
	document := map[string]any{
		"schema": derivedSchema,
		"index":  material.Index,
		"kdf": map[string]any{
			"algorithm": "scrypt+hkdf-sha512",
			"domain":    releasekey.Domain,
			"scrypt": map[string]any{
				"n": releasekey.ScryptN, "r": releasekey.ScryptR, "p": releasekey.ScryptP, "dklen": releasekey.ScryptKeyLen,
			},
			"purposes": []string{releasekey.PurposeEd25519, releasekey.PurposeMLDSA87, releasekey.PurposeSLHDSA},
		},
		"ed25519": map[string]any{
			"public_key_hex":   hex.EncodeToString(material.Ed25519Public),
			"key_id":           releasekey.Ed25519KeyID(material.Ed25519Public),
			"legacy_signer_id": "ed25519:" + hex.EncodeToString(material.Ed25519Public[:8]),
			"sha256":           releasekey.PublicSHA256(material.Ed25519Public),
		},
		"mldsa87": map[string]any{
			"public_key_base64": base64.StdEncoding.EncodeToString(material.MLDSAPublic),
			"public_key_sha256": releasekey.PublicSHA256(material.MLDSAPublic),
			"hybrid_key_id":     deriveKeyID(material.MLDSAPublic, material.SLHDSAPublic),
		},
		"slhdsa": map[string]any{
			"public_key_base64": base64.StdEncoding.EncodeToString(material.SLHDSAPublic),
			"public_key_sha256": releasekey.PublicSHA256(material.SLHDSAPublic),
		},
		"private_files": privateFiles,
		"public_files":  publicFiles,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return failf("derive-release-key: output: %v", err)
	}
	return 0
}

// readDeriveMaster resolves exactly one master-input source. stdin is preferred
// for a human passphrase (no argv leak); --master-seed-file is preferred for a
// high-entropy seed. The environment value is the explicit fallback.
func readDeriveMaster(seedFile string, passphraseStdin bool) ([]byte, int) {
	envPassphrase := os.Getenv("VGT_RELEASE_MASTER_PASSPHRASE")
	sources := 0
	if seedFile != "" {
		sources++
	}
	if passphraseStdin {
		sources++
	}
	if envPassphrase != "" {
		sources++
	}
	if sources == 0 {
		failf("derive-release-key: provide --master-seed-file, --passphrase-stdin or VGT_RELEASE_MASTER_PASSPHRASE")
		return nil, 2
	}
	if sources > 1 {
		failf("derive-release-key: provide exactly one master-input source")
		return nil, 2
	}
	switch {
	case seedFile != "":
		master, err := releasekey.ParseMasterSeedFile(seedFile)
		if err != nil {
			failf("derive-release-key: %v", err)
			return nil, 1
		}
		return master, 0
	case passphraseStdin:
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxPassphraseBytes+1))
		if err != nil {
			failf("derive-release-key: stdin: %v", err)
			return nil, 1
		}
		if len(raw) > maxPassphraseBytes {
			failf("derive-release-key: passphrase exceeds the %d-byte bound", maxPassphraseBytes)
			return nil, 1
		}
		master, err := releasekey.ParsePassphrase(raw)
		if err != nil {
			failf("derive-release-key: %v", err)
			return nil, 1
		}
		return master, 0
	default:
		master, err := releasekey.ParsePassphrase([]byte(envPassphrase))
		if err != nil {
			failf("derive-release-key: %v", err)
			return nil, 1
		}
		return master, 0
	}
}

// writeDerivedFiles writes the explicit private/public material. It returns the
// bounded lists of file names (never contents) for the JSON document.
func writeDerivedFiles(material *releasekey.Material, privateDir, publicDir string, force bool) ([]string, []string, error) {
	privateFiles := make([]string, 0, 3)
	publicFiles := make([]string, 0, 4)
	if privateDir != "" {
		if err := os.MkdirAll(privateDir, 0o700); err != nil {
			return nil, nil, err
		}
		if err := writeSecretFile(filepath.Join(privateDir, derivedEd25519Private), material.Ed25519Private, force); err != nil {
			return nil, nil, err
		}
		if err := writeSecretFile(filepath.Join(privateDir, derivedMLDSASeed), material.MLDSASeed, force); err != nil {
			return nil, nil, err
		}
		slhPrivate := material.SLHDSAPrivate.MarshalBinary()
		if err := writeSecretFile(filepath.Join(privateDir, derivedSLHDSAKey), slhPrivate, force); err != nil {
			clear(slhPrivate)
			return nil, nil, err
		}
		clear(slhPrivate)
		privateFiles = []string{derivedEd25519Private, derivedMLDSASeed, derivedSLHDSAKey}
	}
	if publicDir != "" {
		if err := os.MkdirAll(publicDir, 0o755); err != nil {
			return nil, nil, err
		}
		if err := writePublicFile(filepath.Join(publicDir, derivedEd25519Public), material.Ed25519Public, force); err != nil {
			return nil, nil, err
		}
		if err := writePublicFile(filepath.Join(publicDir, derivedMLDSAPublic), material.MLDSAPublic, force); err != nil {
			return nil, nil, err
		}
		if err := writePublicFile(filepath.Join(publicDir, derivedSLHDSAPublic), material.SLHDSAPublic, force); err != nil {
			return nil, nil, err
		}
		registry := registryDocument{
			Schema: registrySchema,
			Keys: []registryKey{{
				KeyID:                          deriveKeyID(material.MLDSAPublic, material.SLHDSAPublic),
				State:                          "active",
				MLDSA87PublicKeyBase64:         base64.StdEncoding.EncodeToString(material.MLDSAPublic),
				SLHDSASHAKE256sPublicKeyBase64: base64.StdEncoding.EncodeToString(material.SLHDSAPublic),
			}},
		}
		raw, err := json.MarshalIndent(registry, "", "  ")
		if err != nil {
			return nil, nil, err
		}
		raw = append(raw, '\n')
		if err := writePublicFile(filepath.Join(publicDir, derivedRegistry), raw, force); err != nil {
			return nil, nil, err
		}
		publicFiles = []string{derivedEd25519Public, derivedMLDSAPublic, derivedSLHDSAPublic, derivedRegistry}
	}
	return privateFiles, publicFiles, nil
}
