package config

// The advisory engine has exactly two modes, and both are honest about their effect.
//
//	report - measure, score and publish exposure; never change a release decision.
//	strict - additionally veto a promotion when the exposure score crosses the configured limit.
//
// There is deliberately no "auto-mitigate" mode yet: the mitigations in the catalogue cost a real
// capability (rootless containers, VPNs, DNS for confined workloads) and are not something a
// monitoring plane should switch on by itself. The operator applies them; the platform proves
// whether they are in place and rescoring shows the difference.
const (
	AdvisoryModeReport = "report"
	AdvisoryModeStrict = "strict"
)

type AdvisoryConfig struct {
	Enabled bool
	Mode    string
	// MaxExposure is the score at or above which strict mode vetoes a promotion.
	MaxExposure int
	// AutoMitigate allows the guard to close a reachable entry point by itself. It is off by default
	// because the switch costs a real capability; the platform measures that cost with a bounded
	// probation window and reverts on a regression.
	AutoMitigate bool
	// MitigationWatchSeconds is the probation window, MitigationIntervalSeconds the assertion cadence
	// and MitigationFailures how many consecutive failed probes trigger the automatic revert.
	MitigationWatchSeconds    int
	MitigationIntervalSeconds int
	MitigationFailures        int
}

// DefaultAdvisoryConfig returns the shipped kernel-advisory configuration.
func DefaultAdvisoryConfig() AdvisoryConfig {
	return AdvisoryConfig{
		Enabled: true, Mode: AdvisoryModeReport, MaxExposure: 80,
		AutoMitigate: false, MitigationWatchSeconds: 120, MitigationIntervalSeconds: 10, MitigationFailures: 2,
	}
}
