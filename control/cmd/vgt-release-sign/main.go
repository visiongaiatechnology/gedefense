// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME / V6.4.0 AP-5 (B2b)
package main

// vgt-release-sign is the offline root-of-trust signing tool for GeDefense
// release and sidecar artifacts (AP 5 / B2b).
//
//   - keygen creates an ML-DSA-87 (FIPS 204) seed/public pair and an
//     SLH-DSA-SHAKE-256s (FIPS 205) key pair plus the public pinned-key
//     registry consumed by the control plane. Secrets are written with 0600,
//     public material with 0644, and nothing is overwritten without --force.
//   - sign produces the hybrid ML-DSA-87 + SLH-DSA envelope over the exact bytes
//     of one artifact for a pinned V2 domain, and optionally a parallel legacy
//     Ed25519 signature for the dual-verify window.
//   - verify checks a hybrid envelope against the pinned registry and the real
//     SLH-DSA implementation (same verifier as the control plane).
//
// The tool uses only the Go standard library and the in-repo PQC packages; it
// never implements a cryptographic primitive and never touches the network.
// See docs/PQC-MIGRATION.md for the per-artifact domain and key inventory.

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
)

const usage = `usage: vgt-release-sign <command> [flags]

commands:
  keygen   create an offline ML-DSA-87 + SLH-DSA root key pair and the public registry
  sign     sign one artifact as a hybrid dual-signature envelope
  verify   verify one hybrid envelope against the pinned key registry
  derive-release-key  deterministically derive the offline release-root keys from one master seed

Run "vgt-release-sign <command> -h" for the command flags.`

func main() {
	os.Exit(run(os.Args[1:]))
}

// run executes one CLI invocation and returns the process exit code:
// 0 = success, 1 = operational failure, 2 = usage error.
func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "keygen":
		return runKeygen(args[1:])
	case "sign":
		return runSign(args[1:])
	case "verify":
		return runVerify(args[1:])
	case "derive-release-key":
		return runDeriveReleaseKey(args[1:])
	case "-h", "--help", "help":
		fmt.Println(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s\n", args[0], usage)
		return 2
	}
}

// newFlagSet returns a flag set that reports its own usage and does not exit on
// errors, so run() keeps full control of the exit code.
func newFlagSet(name string) *flag.FlagSet {
	set := flag.NewFlagSet(name, flag.ContinueOnError)
	set.SetOutput(os.Stderr)
	return set
}

// parseFlags parses args and returns false when the caller must stop.
func parseFlags(set *flag.FlagSet, args []string) (bool, int) {
	if err := set.Parse(args); err != nil {
		if errorsIsHelp(err) {
			return false, 0
		}
		return false, 2
	}
	if set.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "%s: unexpected positional arguments: %v\n", set.Name(), set.Args())
		return false, 2
	}
	return true, 0
}

// errorsIsHelp reports flag.ErrHelp without importing errors in every command
// file; flag returns exactly flag.ErrHelp for -h/--help.
func errorsIsHelp(err error) bool {
	return err == flag.ErrHelp
}

// failf prints one bounded error line and returns the operational exit code.
func failf(format string, values ...any) int {
	fmt.Fprintf(os.Stderr, "vgt-release-sign: "+format+"\n", values...)
	return 1
}

// requireExplicitLegacyDomain maps the documented alias to the release-manifest
// V1 domain. Any other value is used literally, so a site without a legacy
// context signs the raw artifact bytes.
func legacySignedBytes(domainFlag string, message, privateKey []byte) ([]byte, []byte, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, nil, fmt.Errorf("legacy Ed25519 private key must be %d raw bytes", ed25519.PrivateKeySize)
	}
	signed := message
	switch domainFlag {
	case "":
		// Site legacy schemes that sign the raw canonical bytes (TUF, GeoIP).
	case "release-manifest":
		signed = append([]byte("VGT-GEDEFENSE-RELEASE-MANIFEST-V1\n"), message...)
	default:
		signed = append([]byte(domainFlag), message...)
	}
	return signed, ed25519.Sign(ed25519.PrivateKey(privateKey), signed), nil
}
