package updater

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrPreflight reports a failed preflight suite that must prevent a slot commit.
var ErrPreflight = errors.New("updater: preflight failed")

// PreflightHook runs the pre-commit preflight suite against a verified release
// that is still in its staging directory. A non-nil error aborts Install
// fail-closed: the staging slot is discarded and the current release is never
// touched.
type PreflightHook func(*VerifiedRelease) error

// PreflightStatus classifies one preflight check.
type PreflightStatus string

const (
	// PreflightPass marks a successful check.
	PreflightPass PreflightStatus = "PASS"
	// PreflightFail marks a critical failed check; the commit must not proceed.
	PreflightFail PreflightStatus = "FAIL"
	// PreflightSkip marks a check that could not be evaluated in this
	// environment (for example a live eBPF load without CAP_BPF). Skips are
	// allowed for non-critical checks only; see docs/UPDATER.md.
	PreflightSkip PreflightStatus = "SKIP"
)

// PreflightCheck is one structured preflight result. Detail never contains
// secrets (filenames, library names and reasons only).
type PreflightCheck struct {
	Name   string
	Status PreflightStatus
	Detail string
}

// PreflightReport is the complete structured preflight result.
type PreflightReport struct {
	Checks []PreflightCheck
}

// Add appends one check.
func (report *PreflightReport) Add(name string, status PreflightStatus, detail string) {
	report.Checks = append(report.Checks, PreflightCheck{Name: name, Status: status, Detail: detail})
}

// Passed reports whether no critical check failed. Skips are accepted for the
// documented non-critical checks.
func (report PreflightReport) Passed() bool {
	for _, check := range report.Checks {
		if check.Status == PreflightFail {
			return false
		}
	}
	return true
}

// CriticalFailures returns the failed checks.
func (report PreflightReport) CriticalFailures() []PreflightCheck {
	failed := make([]PreflightCheck, 0, len(report.Checks))
	for _, check := range report.Checks {
		if check.Status == PreflightFail {
			failed = append(failed, check)
		}
	}
	return failed
}

// Error returns a compact ErrPreflight error if a critical check failed.
func (report PreflightReport) Error() error {
	failed := report.CriticalFailures()
	if len(failed) == 0 {
		return nil
	}
	parts := make([]string, 0, len(failed))
	for _, check := range failed {
		parts = append(parts, check.Name+": "+check.Detail)
	}
	return fmt.Errorf("%w: %s", ErrPreflight, strings.Join(parts, "; "))
}

// libSearchDirs are the distribution-standard shared-library search
// directories used by the pure-Go ABI preflight. RPATH/RUNPATH and
// LD_LIBRARY_PATH are deliberately not trusted for release artifacts.
var libSearchDirs = []string{
	"/lib/x86_64-linux-gnu",
	"/usr/lib/x86_64-linux-gnu",
	"/lib64",
	"/usr/lib64",
	"/lib",
	"/usr/lib",
}

// maxELFHeadersBytes bounds the ELF metadata read for one artifact.
const maxELFHeadersBytes = 64 << 20

// StaticPreflight runs the pure-Go preflight checks against a staged Slot B
// release tree: ELF class/machine, dynamic NEEDED resolution, static-core
// policy, and eBPF object section contract. It performs no external command
// execution and no kernel operations; the worker adds the candidate
// `gedefense-control --preflight` run and the optional live eBPF probe.
func StaticPreflight(releaseTree string) PreflightReport {
	report := PreflightReport{}
	for _, relative := range payloadArtifactPaths {
		if relative == "lib/gedefense/gedefense-ebpf" {
			// The eBPF object is ELF64 EM_BPF (validated below), never x86_64 userspace.
			continue
		}
		artifactPath := filepath.Join(releaseTree, filepath.FromSlash(relative))
		check := preflightELFFile(relative, artifactPath)
		report.Checks = append(report.Checks, check)
	}
	report.Checks = append(report.Checks, preflightEBPFObject(filepath.Join(releaseTree, "lib", "gedefense", "gedefense-ebpf")))
	return report
}

// preflightELFFile validates one payload binary.
func preflightELFFile(name, path string) PreflightCheck {
	info, err := os.Lstat(path)
	if err != nil {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "artifact missing or unreadable"}
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "artifact is not a regular file"}
	}
	if info.Size() <= 0 || info.Size() > maxELFHeadersBytes {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "artifact size outside the preflight boundary"}
	}
	file, err := elf.Open(path)
	if err != nil {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "not a valid ELF object"}
	}
	defer file.Close()
	if file.Class != elf.ELFCLASS64 {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "artifact is not ELF64"}
	}
	if file.Machine != elf.EM_X86_64 {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "artifact is not an x86_64 ELF object"}
	}
	needed, err := file.ImportedLibraries()
	if err != nil {
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "cannot read dynamic dependencies"}
	}
	if len(needed) == 0 {
		// The Rust core is shipped as a static musl binary; a static executable
		// or static-PIE is the expected, safer form.
		return PreflightCheck{Name: name, Status: PreflightPass, Detail: "static executable (no dynamic NEEDED entries)"}
	}
	missing := make([]string, 0)
	for _, library := range needed {
		if _, ok := resolveSharedLibrary(library); !ok {
			missing = append(missing, library)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return PreflightCheck{Name: name, Status: PreflightFail, Detail: "unresolved shared libraries: " + strings.Join(missing, ", ")}
	}
	return PreflightCheck{Name: name, Status: PreflightPass, Detail: fmt.Sprintf("%d dynamic dependencies resolvable", len(needed))}
}

// resolveSharedLibrary finds a NEEDED library name in the standard library
// directories. Name may contain a versioned suffix (for example
// libargon2.so.1), which is looked up literally.
func resolveSharedLibrary(name string) (string, bool) {
	cleaned := filepath.Base(name)
	if cleaned == "" || cleaned != name || strings.ContainsAny(cleaned, "/\\") {
		return "", false
	}
	for _, directory := range libSearchDirs {
		candidate := filepath.Join(directory, cleaned)
		// Shared-library names are commonly symlinks (libargon2.so.1 ->
		// libargon2.so.1.0.2); resolve them like ldd does, but only accept a
		// regular file target below a standard library directory.
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			return candidate, true
		}
	}
	return "", false
}

// preflightEBPFObject checks the static eBPF release object contract without
// loading it into the kernel. A failing check is critical: an eBPF object that
// does not carry the reviewed program sections must never be promoted.
func preflightEBPFObject(path string) PreflightCheck {
	info, err := os.Lstat(path)
	if err != nil {
		return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "eBPF object missing"}
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "eBPF object is not a regular file"}
	}
	file, err := elf.Open(path)
	if err != nil {
		return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "eBPF object is not a valid ELF object"}
	}
	defer file.Close()
	// The eBPF target is ELF64 EM_BPF (or EM_NONE on older clang/linker); the
	// machine check and section contract together form the release gate.
	if file.Class != elf.ELFCLASS64 || (file.Machine != elf.EM_BPF && file.Machine != elf.EM_NONE) {
		return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "eBPF object must be ELF64 Linux BPF"}
	}
	sections := make(map[string]bool, len(file.Sections))
	for _, section := range file.Sections {
		sections[section.Name] = true
	}
	required := []string{"classifier", "lsm/socket_create"}
	for _, name := range required {
		if !sectionNameContains(sections, name) {
			return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "required program section missing: " + name}
		}
	}
	if !sections[".text"] {
		return PreflightCheck{Name: "ebpf-object", Status: PreflightFail, Detail: "required .text section missing"}
	}
	return PreflightCheck{Name: "ebpf-object", Status: PreflightPass, Detail: "reviewed program sections present"}
}

func sectionNameContains(sections map[string]bool, needle string) bool {
	for name := range sections {
		if name == needle || strings.Contains(name, needle) {
			return true
		}
	}
	return false
}
