// Command gedefense-updater is the privileged worker of the native A/B offline
// updater. It applies exactly one verified offline update job at a time,
// runs the pre-commit preflight suite, evaluates the post-swap health gate and
// performs an automatic rollback when the new slot does not become healthy.
//
// The worker never talks to a network beyond the loopback control-plane status
// endpoint, never starts a shell and never bypasses the signed-bundle
// verification performed by control/internal/updater.
//
// Exit codes:
//
//	0  success (update applied and healthy, or status/rollback/cleanup done)
//	2  usage / invalid arguments / no or ambiguous staged job
//	3  bundle rejected (structure, signature, checksum, anti-rollback)
//	4  pre-commit preflight failed (slot B discarded, slot A untouched)
//	5  commit/apply failed (slot/window/promotion error)
//	6  health gate timeout/degraded: automatic rollback performed (or attempted)
//	7  state/IO error reading or mutating the managed layout
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

var version = "6.4.2"

const (
	exitOK             = 0
	exitUsage          = 2
	exitVerify         = 3
	exitPreflight      = 4
	exitApply          = 5
	exitHealthRollback = 6
	exitState          = 7
	// exitWindow means the verified signed update window could not be opened,
	// finalized or closed. The release may already be healthy; the FIM/Titan
	// rebaseline is incomplete, so the operator must act instead of retrying blind.
	exitWindow = 8
)

// commandRunner executes one external program without a shell and returns its
// exit code and bounded combined output.
type commandRunner func(timeout time.Duration, name string, args ...string) (int, []byte, error)

// options are the worker CLI defaults; every path is configurable for staged
// tests but the production defaults are fixed.
type options struct {
	rootDir          string
	stagedDir        string
	rejectedDir      string
	runDir           string
	tokenFile        string
	statusURL        string
	controlConfig    string
	healthWindow     time.Duration
	healthPoll       time.Duration
	allowDowngrade   bool
	controlURL       string
	preflightTimeout time.Duration
	ebpfLiveProbe    bool
	bpftoolPath      string
	// strictExecValidation makes the preflight validate every external program
	// path before execution (production hook sets it unconditionally). The pure
	// suite tests keep the legacy behaviour by constructing options directly.
	strictExecValidation bool
}

func defaultOptions() options {
	return options{
		rootDir:          updater.DefaultRootDir,
		stagedDir:        "/var/lib/vgt/gedefense/updates/staged",
		rejectedDir:      "/var/lib/vgt/gedefense/updates/rejected",
		runDir:           updater.DefaultRunDir,
		tokenFile:        "/var/lib/vgt/gedefense-access/dashboard.token",
		statusURL:        "http://127.0.0.1:9844/api/v1/status",
		controlConfig:    "/etc/vgt/gedefense/gedefense.toml",
		healthWindow:     60 * time.Second,
		healthPoll:       2 * time.Second,
		allowDowngrade:   false,
		controlURL:       "http://127.0.0.1:9844",
		preflightTimeout: 30 * time.Second,
		ebpfLiveProbe:    false,
		bpftoolPath:      "",
	}
}

// dependencies makes the privileged worker testable without a real control
// plane: tests inject a throwaway pinned key, a fake health poller and a fake
// preflight hook.
type dependencies struct {
	stdout, stderr io.Writer
	now            func() time.Time
	defaultConfig  func() updater.Config
	// productionConfig builds the production config from the compile-time build
	// pins (active + optional overlap) and reports invalid pins as errors. Tests
	// keep injecting defaultConfig and leave this nil.
	productionConfig func() (updater.Config, error)
	// configFromEnvironment applies the production hybrid-PQC policy (pinned
	// root-key registry + dual-verify window) to the base config. Tests leave it
	// nil to keep their explicit config injections unchanged.
	configFromEnvironment func(updater.Config) (updater.Config, error)
	newUpdater            func(updater.Config) (*updater.Updater, error)
	readToken             func(string) (string, error)
	newHealthPoller       func(string, string) (updater.StatusPoller, error)
	preflightFactory      func(options) (updater.PreflightHook, error)
	newWindowClient       func(string, string) (windowCoordinator, error)
	healthClock           updater.Clock
	runner                commandRunner
	euid                  func() int
	bpfAvailable          func() bool
}

// productionDependencies wires the real privileged implementations.
func productionDependencies() *dependencies {
	return &dependencies{
		stdout:                os.Stdout,
		stderr:                os.Stderr,
		now:                   time.Now,
		defaultConfig:         updater.DefaultConfig,
		productionConfig:      updater.ProductionConfig,
		configFromEnvironment: productionUpdaterConfig,
		newUpdater:            updater.New,
		readToken:             readOperatorToken,
		newHealthPoller:       newLoopbackStatusPoller,
		newWindowClient:       newLoopbackWindowClient,
		preflightFactory: func(opts options) (updater.PreflightHook, error) {
			return productionPreflightHook(opts)
		},
		healthClock:  updater.RealClock{},
		runner:       execCommandRunner,
		euid:         os.Geteuid,
		bpfAvailable: bpffsMounted,
	}
}

func main() {
	os.Exit(run(os.Args[1:], productionDependencies()))
}

// run is the testable command dispatcher.
func run(args []string, deps *dependencies) int {
	if deps == nil {
		deps = productionDependencies()
	}
	if deps.stdout == nil {
		deps.stdout = io.Discard
	}
	if deps.stderr == nil {
		deps.stderr = io.Discard
	}
	if len(args) == 0 {
		usage(deps.stderr)
		return exitUsage
	}
	common := defaultOptions()
	switch args[0] {
	case "--apply":
		flags := newFlagSet("apply", &common, deps.stderr)
		if err := flags.Parse(args[1:]); err != nil {
			return exitUsage
		}
		if flags.NArg() > 1 {
			fmt.Fprintln(deps.stderr, "gedefense-updater: --apply accepts at most one bundle/job path")
			return exitUsage
		}
		bundlePath := ""
		if flags.NArg() == 1 {
			bundlePath = flags.Arg(0)
		}
		return runApply(common, bundlePath, deps)
	case "--status":
		flags := newFlagSet("status", &common, deps.stderr)
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return exitUsage
		}
		return runStatus(common, deps)
	case "--rollback":
		flags := newFlagSet("rollback", &common, deps.stderr)
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return exitUsage
		}
		return runRollback(common, deps)
	case "--cleanup-staging":
		flags := newFlagSet("cleanup-staging", &common, deps.stderr)
		if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
			return exitUsage
		}
		return runCleanupStaging(common, deps)
	case "--release-key-fingerprint":
		if len(args) != 1 {
			fmt.Fprintln(deps.stderr, "gedefense-updater: --release-key-fingerprint takes no arguments")
			return exitUsage
		}
		return runReleaseKeyFingerprint(deps)
	case "--verify-bundle":
		if len(args) != 2 {
			fmt.Fprintln(deps.stderr, "gedefense-updater: --verify-bundle requires exactly one directory or tar.gz path")
			return exitUsage
		}
		return runVerifyBundle(deps, args[1])
	case "--version":
		fmt.Fprintf(deps.stdout, "gedefense-updater %s\n", version)
		return exitOK
	case "-h", "--help", "help":
		usage(deps.stdout)
		return exitOK
	default:
		fmt.Fprintf(deps.stderr, "gedefense-updater: unknown command %q\n", args[0])
		usage(deps.stderr)
		return exitUsage
	}
}

// newFlagSet builds the common flags for one subcommand.
func newFlagSet(name string, opts *options, stderr io.Writer) *flag.FlagSet {
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.rootDir, "root", opts.rootDir, "release root directory")
	flags.StringVar(&opts.stagedDir, "staged-dir", opts.stagedDir, "staged update job/bundle directory")
	flags.StringVar(&opts.rejectedDir, "rejected-dir", opts.rejectedDir, "rejected job directory")
	flags.StringVar(&opts.runDir, "run-dir", opts.runDir, "runtime directory for the update window marker")
	flags.StringVar(&opts.tokenFile, "token-file", opts.tokenFile, "local operator token file")
	flags.StringVar(&opts.statusURL, "status-url", opts.statusURL, "loopback control-plane status URL")
	flags.StringVar(&opts.controlConfig, "control-config", opts.controlConfig, "control-plane configuration for the candidate preflight")
	flags.DurationVar(&opts.healthWindow, "health-window", opts.healthWindow, "post-swap health gate window (45s-60s)")
	flags.DurationVar(&opts.healthPoll, "health-poll-interval", opts.healthPoll, "health poll interval (max 5s)")
	flags.BoolVar(&opts.allowDowngrade, "allow-downgrade", false, "explicit recovery downgrade (requires the audited path)")
	flags.StringVar(&opts.controlURL, "control-url", opts.controlURL, "loopback control-plane URL for update-window coordination")
	flags.DurationVar(&opts.preflightTimeout, "preflight-timeout", opts.preflightTimeout, "candidate preflight timeout")
	flags.BoolVar(&opts.ebpfLiveProbe, "ebpf-live-probe", false, "opt-in live eBPF load probe during preflight (requires CAP_BPF; otherwise SKIP)")
	flags.StringVar(&opts.bpftoolPath, "bpftool", opts.bpftoolPath, "optional bpftool path for the live eBPF probe")
	return flags
}

func usage(writer io.Writer) {
	fmt.Fprintln(writer, `gedefense-updater — native A/B offline updater worker
  gedefense-updater --apply [bundle-or-job]   apply a staged .vgtupdate job / bundle (default: single staged job)
  gedefense-updater --status                  print current/previous slot, update window and staged jobs
  gedefense-updater --rollback                atomically switch current back to previous
  gedefense-updater --cleanup-staging         remove stale staging directories
  gedefense-updater --release-key-fingerprint  print compile-time release-pin fingerprints (no secrets)
  gedefense-updater --verify-bundle PATH       verify one directory/tar.gz bundle read-only
  gedefense-updater --version
Exit codes: 0 ok, 2 usage, 3 bundle rejected, 4 preflight failed, 5 apply failed, 6 health rollback, 7 state error, 8 update-window/finalize error.`)
}

// runReleaseKeyFingerprint prints the stable, secret-free description of the
// compile-time release anchors. It never prints key bodies, only fingerprints.
func runReleaseKeyFingerprint(deps *dependencies) int {
	line, err := updater.PinnedReleaseKeyDiagnostics()
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: release-key pins: %v\n", err)
		return exitState
	}
	fmt.Fprintln(deps.stdout, line)
	return exitOK
}

// runVerifyBundle verifies one bundle read-only (no slot/window/queue mutation).
func runVerifyBundle(deps *dependencies, bundlePath string) int {
	report, err := updater.VerifyBundleReadOnly(bundlePath)
	if err != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: verify-bundle: %v\n", err)
		if verifyTrustError(err) {
			return exitVerify
		}
		return exitState
	}
	encoded, marshalErr := json.Marshal(report)
	if marshalErr != nil {
		fmt.Fprintf(deps.stderr, "gedefense-updater: verify-bundle report: %v\n", marshalErr)
		return exitState
	}
	fmt.Fprintln(deps.stdout, string(encoded))
	return exitOK
}

// verifyTrustError classifies bundle/trust rejections as exit code 3, keeping
// IO/state failures distinct (exit 7).
func verifyTrustError(err error) bool {
	for _, marker := range []error{
		updater.ErrConfig, updater.ErrSignatureInvalid, updater.ErrManifestInvalid,
		updater.ErrManifestVersion, updater.ErrManifestChannel, updater.ErrManifestToolchain,
		updater.ErrManifestArtifact, updater.ErrChecksumsInvalid, updater.ErrArtifactHashMismatch,
		updater.ErrDowngradeRejected, updater.ErrHybridRequired, updater.ErrHybridVerifierMissing,
		updater.ErrHybridInvalid, updater.ErrUnsafeBundle, updater.ErrBundleEntryRejected,
		updater.ErrBundleLimit, updater.ErrMissingBundleFile, updater.ErrUnexpectedBundleFile,
		updater.ErrBundleSource,
	} {
		if errors.Is(err, marker) {
			return true
		}
	}
	return false
}

// mapApplyError maps updater errors onto the documented exit codes.
func mapApplyError(err error) (int, string) {
	switch {
	case err == nil:
		return exitOK, ""
	case errors.Is(err, errWindowCoordination):
		return exitWindow, "window"
	case errors.Is(err, updater.ErrPreflight):
		return exitPreflight, "preflight"
	case errors.Is(err, updater.ErrSignatureInvalid),
		errors.Is(err, updater.ErrArtifactHashMismatch),
		errors.Is(err, updater.ErrManifestInvalid),
		errors.Is(err, updater.ErrManifestVersion),
		errors.Is(err, updater.ErrManifestChannel),
		errors.Is(err, updater.ErrManifestToolchain),
		errors.Is(err, updater.ErrManifestArtifact),
		errors.Is(err, updater.ErrChecksumsInvalid),
		errors.Is(err, updater.ErrDowngradeRejected),
		errors.Is(err, updater.ErrHybridRequired),
		errors.Is(err, updater.ErrHybridVerifierMissing),
		errors.Is(err, updater.ErrHybridInvalid),
		errors.Is(err, updater.ErrUnsafeBundle),
		errors.Is(err, updater.ErrBundleEntryRejected),
		errors.Is(err, updater.ErrBundleLimit),
		errors.Is(err, updater.ErrMissingBundleFile),
		errors.Is(err, updater.ErrUnexpectedBundleFile):
		return exitVerify, "verification"
	case errors.Is(err, updater.ErrSlot), errors.Is(err, updater.ErrUnsafeSlotPath),
		errors.Is(err, updater.ErrSlotExists), errors.Is(err, updater.ErrUpdateWindow),
		errors.Is(err, updater.ErrUpdateWindowConflict), errors.Is(err, updater.ErrStaging):
		return exitApply, "apply"
	default:
		return exitState, "state"
	}
}
