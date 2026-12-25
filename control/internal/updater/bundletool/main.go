// Command bundletool assembles and signs GeDefense A/B offline update bundles.
//
// It is release tooling, not part of the privileged updater worker. It builds
// exactly the bundle layout/documented trust contract from docs/UPDATER.md:
// release-tree-relative artifact paths, VERSION, SHA256SUMS and a
// legacy-Ed25519-signed release manifest, packed deterministically as tar.gz.
//
// Usage:
//
//	bundletool keygen --out <dir>
//	bundletool build --release-dir <dir> --out-dir <dir> \
//	    --private-key <raw-64> --public-key <raw-32> \
//	    [--version X.Y.Z] [--created-at <unix-seconds>]
//
// Build determinism: --created-at or SOURCE_DATE_EPOCH is required; tar/gzip
// metadata is pinned to that epoch, entries are sorted and owner/group are 0.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
	"github.com/visiongaiatechnology/gedefense/control/pqc"
	"github.com/visiongaiatechnology/gedefense/control/pqc/slhdsa"
)

const (
	exitOK    = 0
	exitUsage = 2
	exitBuild = 1
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "build":
		return runBuild(args[1:], stdout, stderr)
	case "-h", "--help", "help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "bundletool: unknown command %q\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(writer io.Writer) {
	fmt.Fprintln(writer, `GeDefense A/B bundle tool (release tooling)
  bundletool keygen --out <dir>
  bundletool build --release-dir <dir> --out-dir <dir> --private-key <file> --public-key <file> [--version X.Y.Z] [--created-at <unix-seconds>]`)
}

// runKeygen generates a throwaway raw Ed25519 key pair for local testing. Real
// release keys remain offline per docs/security/RELEASE-KEYS.md.
func runKeygen(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("keygen", flag.ContinueOnError)
	flags.SetOutput(stderr)
	outDir := flags.String("out", "", "output directory for release-private.key/release-public.key")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *outDir == "" {
		fmt.Fprintln(stderr, "bundletool keygen: --out is required")
		return exitUsage
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		fmt.Fprintf(stderr, "bundletool keygen: %v\n", err)
		return exitBuild
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "bundletool keygen: %v\n", err)
		return exitBuild
	}
	privatePath := filepath.Join(*outDir, "release-private.key")
	publicPath := filepath.Join(*outDir, "release-public.key")
	if err := writeNewFile(privatePath, privateKey, 0o600); err != nil {
		fmt.Fprintf(stderr, "bundletool keygen: %v\n", err)
		return exitBuild
	}
	if err := writeNewFile(publicPath, publicKey, 0o644); err != nil {
		fmt.Fprintf(stderr, "bundletool keygen: %v\n", err)
		return exitBuild
	}
	summary := map[string]string{
		"private_key": privatePath,
		"public_key":  publicPath,
		"signer":      "ed25519:" + hex.EncodeToString(publicKey[:8]),
	}
	encodeSummary(stdout, summary)
	return exitOK
}

// runBuild assembles the signed bundle directory and its deterministic tar.gz.
func runBuild(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	flags.SetOutput(stderr)
	releaseDir := flags.String("release-dir", "", "release tree (bin/, libexec/, lib/gedefense/, share/VERSION)")
	outDir := flags.String("out-dir", "dist/offline-update", "output directory")
	privateKeyPath := flags.String("private-key", "", "raw Ed25519 release private key (64 bytes or 32-byte seed)")
	publicKeyPath := flags.String("public-key", "", "raw Ed25519 release public key (32 bytes)")
	versionText := flags.String("version", "", "override release version (default: release tree VERSION)")
	createdAt := flags.Int64("created-at", 0, "manifest creation time as Unix seconds (default: SOURCE_DATE_EPOCH)")
	hybridMLSeed := flags.String("hybrid-mldsa87-seed", "", "raw 32-byte ML-DSA-87 seed file for hybrid signing (optional)")
	hybridSLHKey := flags.String("hybrid-slhdsa-key", "", "raw 128-byte SLH-DSA-SHAKE-256s private key file for hybrid signing (optional)")
	if err := flags.Parse(args); err != nil {
		return exitUsage
	}
	if *releaseDir == "" || *privateKeyPath == "" || *publicKeyPath == "" {
		fmt.Fprintln(stderr, "bundletool build: --release-dir, --private-key and --public-key are required")
		return exitUsage
	}
	epochSeconds := *createdAt
	if epochSeconds == 0 {
		raw := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH"))
		if raw == "" {
			fmt.Fprintln(stderr, "bundletool build: --created-at or SOURCE_DATE_EPOCH is required for a deterministic bundle")
			return exitUsage
		}
		parsed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || parsed <= 0 {
			fmt.Fprintln(stderr, "bundletool build: SOURCE_DATE_EPOCH must be a positive Unix timestamp")
			return exitUsage
		}
		epochSeconds = parsed
	}
	epoch := time.Unix(epochSeconds, 0).UTC()
	privateKey, publicKey, err := loadReleaseKeys(*privateKeyPath, *publicKeyPath)
	if err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	version, err := resolveBundleVersion(*releaseDir, *versionText)
	if err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	bundleName := fmt.Sprintf("VGT_GeDefense_V6_%s_AB-Update", version.String())
	bundleDir := filepath.Join(*outDir, bundleName)
	tarPath := bundleDir + ".tar.gz"
	// Rebuilds replace only this tool's own managed output paths.
	if err := os.RemoveAll(bundleDir); err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	if err := os.Remove(tarPath); err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	hybridSigner, hybridConfigured, err := loadHybridSigner(*hybridMLSeed, *hybridSLHKey)
	if err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	if hybridConfigured {
		if err := updater.WriteABBundleDirectoryWithHybrid(*releaseDir, bundleDir, version, epoch, privateKey, hybridSigner); err != nil {
			fmt.Fprintf(stderr, "bundletool build: %v\n", err)
			return exitBuild
		}
	} else if err := updater.WriteABBundleDirectory(*releaseDir, bundleDir, version, epoch, privateKey); err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	if err := writeDeterministicTarGz(bundleDir, tarPath, epoch); err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	digest, err := sha256File(tarPath)
	if err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	checksumPath := tarPath + ".sha256"
	checksumLine := fmt.Sprintf("%s  %s\n", digest, filepath.Base(tarPath))
	if err := os.WriteFile(checksumPath, []byte(checksumLine), 0o644); err != nil {
		fmt.Fprintf(stderr, "bundletool build: %v\n", err)
		return exitBuild
	}
	signer := "ed25519:" + hex.EncodeToString(publicKey[:8])
	encodeSummary(stdout, map[string]string{
		"version":     version.String(),
		"bundle_dir":  bundleDir,
		"tar_gz":      tarPath,
		"sha256":      digest,
		"sha256_file": checksumPath,
		"signer":      signer,
		"hybrid":      fmt.Sprintf("%t", hybridConfigured),
		"created_at":  epoch.Format(time.RFC3339),
	})
	return exitOK
}

// loadHybridSigner loads the optional hybrid key files. Partial configuration is
// rejected: a half-hybrid bundle must never be produced.
func loadHybridSigner(mlSeedPath, slhKeyPath string) (*updater.HybridReleaseSigner, bool, error) {
	mlSeedPath = strings.TrimSpace(mlSeedPath)
	slhKeyPath = strings.TrimSpace(slhKeyPath)
	if mlSeedPath == "" && slhKeyPath == "" {
		return nil, false, nil
	}
	if mlSeedPath == "" || slhKeyPath == "" {
		return nil, false, fmt.Errorf("hybrid signing requires both --hybrid-mldsa87-seed and --hybrid-slhdsa-key")
	}
	mlSeed, err := readBoundedKeyFile(mlSeedPath, pqc.MLDSA87SeedSize, true)
	if err != nil {
		return nil, false, fmt.Errorf("hybrid ML-DSA-87 seed: %w", err)
	}
	slhKey, err := readBoundedKeyFile(slhKeyPath, slhdsa.PrivateKeySize, true)
	if err != nil {
		return nil, false, fmt.Errorf("hybrid SLH-DSA key: %w", err)
	}
	signer, err := updater.NewHybridReleaseSigner(mlSeed, slhKey)
	if err != nil {
		return nil, false, err
	}
	return signer, true, nil
}

func readBoundedKeyFile(path string, want int, secret bool) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("path must be absolute")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("must be a regular non-symlink file")
	}
	if info.Size() != int64(want) {
		return nil, fmt.Errorf("has %d bytes, want %d", info.Size(), want)
	}
	if secret && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("secret key file must not be group/world accessible")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != want {
		return nil, fmt.Errorf("has %d bytes, want %d", len(raw), want)
	}
	return raw, nil
}

// resolveBundleVersion determines the bundle version from the flag or the
// release tree VERSION file (slot layout: share/VERSION; bundle layout:
// VERSION at the tree root).
func resolveBundleVersion(releaseDir, override string) (updater.Version, error) {
	if override != "" {
		return updater.ParseVersion(override)
	}
	for _, candidate := range []string{
		filepath.Join(releaseDir, "VERSION"),
		filepath.Join(releaseDir, "share", "VERSION"),
	} {
		raw, err := os.ReadFile(candidate)
		if err != nil {
			continue
		}
		value := strings.TrimSpace(strings.TrimSuffix(string(raw), "\r"))
		return updater.ParseVersion(value)
	}
	return updater.Version{}, fmt.Errorf("release tree VERSION file is missing")
}

// loadReleaseKeys strictly loads the raw offline release key pair.
func loadReleaseKeys(privatePath, publicPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privateRaw, err := readKeyFile(privatePath, 0o077)
	if err != nil {
		return nil, nil, fmt.Errorf("release private key: %v", err)
	}
	publicRaw, err := readKeyFile(publicPath, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("release public key: %v", err)
	}
	var privateKey ed25519.PrivateKey
	switch len(privateRaw) {
	case ed25519.PrivateKeySize:
		privateKey = ed25519.PrivateKey(privateRaw)
	case ed25519.SeedSize:
		privateKey = ed25519.NewKeyFromSeed(privateRaw)
	default:
		return nil, nil, fmt.Errorf("release private key must be %d bytes (or a %d-byte seed)", ed25519.PrivateKeySize, ed25519.SeedSize)
	}
	if len(publicRaw) != ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("release public key must be %d bytes", ed25519.PublicKeySize)
	}
	publicKey := ed25519.PublicKey(publicRaw)
	if !publicKey.Equal(privateKey.Public()) {
		return nil, nil, fmt.Errorf("release private and public keys do not match")
	}
	return privateKey, publicKey, nil
}

// readKeyFile reads a regular non-symlink key file and enforces that a private
// key carries no group/world permission bits.
func readKeyFile(path string, forbiddenPermissions os.FileMode) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("key must be a regular non-symlink file")
	}
	if forbiddenPermissions != 0 && info.Mode().Perm()&forbiddenPermissions != 0 {
		return nil, fmt.Errorf("private key must not be group/world accessible")
	}
	return os.ReadFile(path)
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	handle, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := handle.Write(data); err != nil {
		_ = handle.Close()
		return err
	}
	if err := handle.Chmod(mode); err != nil {
		_ = handle.Close()
		return err
	}
	return handle.Close()
}

func sha256File(path string) (string, error) {
	handle, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer handle.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, handle); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func encodeSummary(writer io.Writer, values map[string]string) {
	encoded, err := json.Marshal(values)
	if err != nil {
		fmt.Fprintf(writer, "%v\n", err)
		return
	}
	fmt.Fprintln(writer, string(encoded))
}
