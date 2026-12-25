// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"fmt"
	"sort"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/evidence"
)

type FIMFabricSettings struct {
	Enabled          bool     `json:"enabled"`
	Roots            []string `json:"roots"`
	IntervalSeconds  int      `json:"interval_seconds"`
	MaxFiles         int      `json:"max_files"`
	MaxFileBytes     int64    `json:"max_file_bytes"`
	MaxTotalBytes    int64    `json:"max_total_bytes"`
	MaxBaselineBytes int64    `json:"max_baseline_bytes"`
	MaxFindings      int      `json:"max_findings"`
}

// Chronos runs on the shared integrity cadence (FIM.IntervalSeconds), so the two
// integrity passes can never be scheduled against contradictory intervals.
type ChronosFabricSettings struct {
	Enabled       bool     `json:"enabled"`
	Roots         []string `json:"roots"`
	BatchSize     int      `json:"batch_size"`
	YieldMillis   int      `json:"yield_millis"`
	MaxFiles      int      `json:"max_files"`
	MaxTotalBytes int64    `json:"max_total_bytes"`
}

// Package integrity administers *when* verification runs. The bounded walk
// limits remain compiled-in hard safety invariants (plan section 43): they are
// what keeps a hostile or corrupt package database from exhausting the host.
type PackageFabricSettings struct {
	Enabled       bool `json:"enabled"`
	AutoScan      bool `json:"auto_scan"`
	IntervalHours int  `json:"interval_hours"`
}

type EvidenceFabricSettings struct {
	MaxBytes              int64 `json:"max_bytes"`
	VerifyIntervalSeconds int   `json:"verify_interval_seconds"`
	APIRecentDefault      int   `json:"api_recent_default"`
	APIRecentMax          int   `json:"api_recent_max"`
	// V6.4.1 AP E3: administrable archive hygiene. 0/unset means the documented
	// default (30 days / 2 GiB / 24 archives); values below the safe floor are
	// rejected by validation.
	ArchiveMaxAgeDays int   `json:"archive_max_age_days,omitempty"`
	ArchiveMaxBytes   int64 `json:"archive_max_bytes,omitempty"`
	ArchiveMaxCount   int   `json:"archive_max_count,omitempty"`
}

type IntegrityFabricSettings struct {
	FIM      FIMFabricSettings      `json:"fim"`
	Chronos  ChronosFabricSettings  `json:"chronos"`
	Packages PackageFabricSettings  `json:"packages"`
	Evidence EvidenceFabricSettings `json:"evidence"`
}

const (
	IntegrityFIMRootLimit     = 256
	IntegrityChronosRootLimit = 64
	IntegrityFIMIntervalFloor = 30
)

// defaultIntegrityFabricSettings derives the first Fabric revision from the
// compiled-in behaviour of every integrity engine, so an existing deployment
// keeps exactly its previous posture after migration.
func defaultIntegrityFabricSettings(cfg config.Config) IntegrityFabricSettings {
	roots := append([]string(nil), cfg.XDR.ProtectedPaths...)
	if len(roots) == 0 {
		roots = []string{"/etc", "/usr/bin", "/usr/sbin"}
	}
	interval := cfg.XDR.IntegrityIntervalSeconds
	if interval < IntegrityFIMIntervalFloor {
		interval = IntegrityFIMIntervalFloor
	}
	return IntegrityFabricSettings{
		FIM: FIMFabricSettings{
			Enabled: true, Roots: roots, IntervalSeconds: interval,
			MaxFiles: 8192, MaxFileBytes: 64 << 20, MaxTotalBytes: 512 << 20,
			MaxBaselineBytes: 16 << 20, MaxFindings: 500,
		},
		Chronos: ChronosFabricSettings{
			Enabled: true, Roots: []string{"/usr/bin", "/etc"},
			BatchSize: 100, YieldMillis: 1,
			MaxFiles: 200000, MaxTotalBytes: 64 << 30,
		},
		Packages: PackageFabricSettings{Enabled: true, AutoScan: false, IntervalHours: 24},
		Evidence: EvidenceFabricSettings{
			MaxBytes: 64 << 20, VerifyIntervalSeconds: 900,
			APIRecentDefault: 100, APIRecentMax: 500,
			ArchiveMaxAgeDays: evidence.DefaultArchiveMaxAgeDays,
			ArchiveMaxBytes:   evidence.DefaultArchiveMaxBytes,
			ArchiveMaxCount:   evidence.DefaultArchiveMaxCount,
		},
	}
}

func cloneIntegrityFabricSettings(in IntegrityFabricSettings) IntegrityFabricSettings {
	out := in
	out.FIM.Roots = append([]string(nil), in.FIM.Roots...)
	out.Chronos.Roots = append([]string(nil), in.Chronos.Roots...)
	return out
}

// validateIntegrityFabricSettings normalizes and bounds the namespace.
func validateIntegrityFabricSettings(settings *IntegrityFabricSettings) error {
	// ---------------------------------------------------------------- FIM
	if err := validateIntegrityRoots("FIM", settings.FIM.Roots, IntegrityFIMRootLimit); err != nil {
		return err
	}
	if settings.FIM.Enabled && len(settings.FIM.Roots) == 0 {
		return fmt.Errorf("file integrity monitoring requires at least one protected root while enabled")
	}
	if settings.FIM.IntervalSeconds < IntegrityFIMIntervalFloor || settings.FIM.IntervalSeconds > 86400 {
		return fmt.Errorf("FIM scan interval must be between %d and 86400 seconds", IntegrityFIMIntervalFloor)
	}
	if settings.FIM.MaxFiles < 16 || settings.FIM.MaxFiles > 1000000 {
		return fmt.Errorf("FIM file budget must be between 16 and 1000000")
	}
	if settings.FIM.MaxFileBytes < 1<<10 || settings.FIM.MaxFileBytes > 4<<30 {
		return fmt.Errorf("FIM per-file size boundary must be between 1 KiB and 4 GiB")
	}
	if settings.FIM.MaxTotalBytes < 1<<20 || settings.FIM.MaxTotalBytes > 64<<30 {
		return fmt.Errorf("FIM aggregate size boundary must be between 1 MiB and 64 GiB")
	}
	if settings.FIM.MaxTotalBytes < settings.FIM.MaxFileBytes {
		return fmt.Errorf("FIM aggregate size boundary must be at least the per-file boundary")
	}
	if settings.FIM.MaxBaselineBytes < 64<<10 || settings.FIM.MaxBaselineBytes > 256<<20 {
		return fmt.Errorf("FIM baseline boundary must be between 64 KiB and 256 MiB")
	}
	if settings.FIM.MaxFindings < 10 || settings.FIM.MaxFindings > 100000 {
		return fmt.Errorf("FIM finding budget must be between 10 and 100000")
	}

	// ------------------------------------------------------------ Chronos
	if err := validateIntegrityRoots("Chronos", settings.Chronos.Roots, IntegrityChronosRootLimit); err != nil {
		return err
	}
	if settings.Chronos.Enabled && len(settings.Chronos.Roots) == 0 {
		return fmt.Errorf("Chronos checkpointing requires at least one root while enabled")
	}

	if settings.Chronos.BatchSize < 1 || settings.Chronos.BatchSize > 100000 {
		return fmt.Errorf("Chronos batch size must be between 1 and 100000")
	}
	if settings.Chronos.YieldMillis < 0 || settings.Chronos.YieldMillis > 1000 {
		return fmt.Errorf("Chronos yield must be between 0 and 1000 milliseconds")
	}
	if settings.Chronos.MaxFiles < 16 || settings.Chronos.MaxFiles > 5000000 {
		return fmt.Errorf("Chronos file budget must be between 16 and 5000000")
	}
	if settings.Chronos.MaxTotalBytes < 1<<20 || settings.Chronos.MaxTotalBytes > 1<<40 {
		return fmt.Errorf("Chronos byte budget must be between 1 MiB and 1 TiB")
	}

	// ----------------------------------------------------------- Packages
	if settings.Packages.IntervalHours < 1 || settings.Packages.IntervalHours > 720 {
		return fmt.Errorf("package scan interval must be between 1 and 720 hours")
	}

	// ----------------------------------------------------------- Evidence
	// V6.4.1 AP E3: archive hygiene floors. 0/unset means the documented default;
	// a configured value below the safe floor is rejected instead of silently clamped.
	if settings.Evidence.ArchiveMaxAgeDays < 0 || (settings.Evidence.ArchiveMaxAgeDays > 0 && settings.Evidence.ArchiveMaxAgeDays < evidence.MinArchiveMaxAgeDays) {
		return fmt.Errorf("archive_max_age_days must be 0 or at least %d", evidence.MinArchiveMaxAgeDays)
	}
	if settings.Evidence.ArchiveMaxBytes < 0 || (settings.Evidence.ArchiveMaxBytes > 0 && settings.Evidence.ArchiveMaxBytes < evidence.MinArchiveMaxBytes) {
		return fmt.Errorf("archive_max_bytes must be 0 or at least %d", evidence.MinArchiveMaxBytes)
	}
	if settings.Evidence.ArchiveMaxCount < 0 || (settings.Evidence.ArchiveMaxCount > 0 && settings.Evidence.ArchiveMaxCount < evidence.MinArchiveMaxCount) {
		return fmt.Errorf("archive_max_count must be 0 or at least %d", evidence.MinArchiveMaxCount)
	}
	archivePolicy := evidence.NormalizeArchiveRetentionPolicy(evidence.ArchiveRetentionPolicy{
		MaxAgeDays: settings.Evidence.ArchiveMaxAgeDays,
		MaxBytes:   settings.Evidence.ArchiveMaxBytes,
		MaxCount:   settings.Evidence.ArchiveMaxCount,
	})
	settings.Evidence.ArchiveMaxAgeDays = archivePolicy.MaxAgeDays
	settings.Evidence.ArchiveMaxBytes = archivePolicy.MaxBytes
	settings.Evidence.ArchiveMaxCount = archivePolicy.MaxCount
	if settings.Evidence.MaxBytes < 1<<20 || settings.Evidence.MaxBytes > 64<<30 {
		return fmt.Errorf("evidence ledger budget must be between 1 MiB and 64 GiB")
	}
	if settings.Evidence.VerifyIntervalSeconds < 30 || settings.Evidence.VerifyIntervalSeconds > 86400 {
		return fmt.Errorf("evidence verification interval must be between 30 and 86400 seconds")
	}
	if settings.Evidence.APIRecentDefault < 1 || settings.Evidence.APIRecentDefault > 500 {
		return fmt.Errorf("evidence page default must be between 1 and 500")
	}
	if settings.Evidence.APIRecentMax < settings.Evidence.APIRecentDefault || settings.Evidence.APIRecentMax > 4096 {
		return fmt.Errorf("evidence page ceiling must be at least the default and at most 4096")
	}
	return nil
}

// validateIntegrityRoots normalizes an absolute, clean, duplicate-free root list.
func validateIntegrityRoots(label string, roots []string, limit int) error {
	if len(roots) > limit {
		return fmt.Errorf("%s root list exceeds %d entries", label, limit)
	}
	seen := make(map[string]struct{}, len(roots))
	out := make([]string, 0, len(roots))
	for _, raw := range roots {
		root := strings.TrimSpace(raw)
		if err := validateAbsoluteCleanPath(label+" root", root); err != nil {
			return err
		}
		if root == "/" {
			return fmt.Errorf("%s root must not be the filesystem root", label)
		}
		if _, exists := seen[root]; exists {
			continue
		}
		seen[root] = struct{}{}
		out = append(out, root)
	}
	sort.Strings(out)
	copy(roots, out)
	return nil
}

// effectiveIntegritySettings returns the persisted Integrity namespace.
func effectiveIntegritySettings(settings RuntimeSettings) IntegrityFabricSettings {
	if settings.Integrity != nil {
		return cloneIntegrityFabricSettings(*settings.Integrity)
	}
	return defaultIntegrityFabricSettings(config.Config{})
}

type FIMPolicy struct {
	Enabled          bool
	IntervalSeconds  int
	MaxFiles         int
	MaxFileBytes     int64
	MaxTotalBytes    int64
	MaxBaselineBytes int64
	MaxFindings      int
}

func (s FIMFabricSettings) Policy() FIMPolicy {
	return FIMPolicy{
		Enabled: s.Enabled, IntervalSeconds: s.IntervalSeconds,
		MaxFiles: s.MaxFiles, MaxFileBytes: s.MaxFileBytes, MaxTotalBytes: s.MaxTotalBytes,
		MaxBaselineBytes: s.MaxBaselineBytes, MaxFindings: s.MaxFindings,
	}
}

type ChronosPolicy struct {
	Enabled       bool
	BatchSize     int
	YieldMillis   int
	MaxFiles      int
	MaxTotalBytes int64
}

func (s ChronosFabricSettings) Policy() ChronosPolicy {
	return ChronosPolicy{
		Enabled: s.Enabled, BatchSize: s.BatchSize,
		YieldMillis: s.YieldMillis, MaxFiles: s.MaxFiles, MaxTotalBytes: s.MaxTotalBytes,
	}
}

type PackagePolicy struct {
	Enabled     bool
	AutoScan    bool
	IntervalHrs int
}

func (s PackageFabricSettings) Policy() PackagePolicy {
	return PackagePolicy{Enabled: s.Enabled, AutoScan: s.AutoScan, IntervalHrs: s.IntervalHours}
}
