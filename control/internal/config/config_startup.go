package config

// StartupSupervisorConfig is the operator-facing shape of the settings.
type StartupSupervisorConfig struct {
	Enabled           bool
	Rounds            int
	RoundGapSeconds   int
	ArmIntervalSec    int
	HealAttempts      int
	QualificationFile string
}

const (
	StartupDefaultRounds             = 12
	StartupDefaultRoundGapSeconds    = 5
	StartupDefaultArmIntervalSeconds = 300
	StartupDefaultHealAttempts       = 3
)

// DefaultStartupSupervisorConfig returns the shipped startup-supervisor
// settings. The qualification file is the release-qualification marker that
// the supervisor watches.
func DefaultStartupSupervisorConfig() StartupSupervisorConfig {
	return StartupSupervisorConfig{
		Enabled:           true,
		Rounds:            StartupDefaultRounds,
		RoundGapSeconds:   StartupDefaultRoundGapSeconds,
		ArmIntervalSec:    StartupDefaultArmIntervalSeconds,
		HealAttempts:      StartupDefaultHealAttempts,
		QualificationFile: "/var/lib/vgt/gedefense/release-qualification.json",
	}
}
