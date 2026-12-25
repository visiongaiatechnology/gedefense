package config

// Canonical shipped port topology (G-RUST-06 / CHAIN-005):
//   - public access listener: 0.0.0.0:9843 (gedefense-access in packaging/ and
//     the AstraeaOS drop-in bind 127.0.0.1:9843),
//   - internal control backend: loopback 9844, reached by the access unit.
//
// The control-plane default must be the internal 9844 address; 9843 belongs to
// the public access front end.
const (
	CanonicalDashboardInternalListen = "127.0.0.1:9844"
	CanonicalAccessPublicPort        = "9843"
	CanonicalAccessBackendTarget     = "http://127.0.0.1:9844"
)

// DefaultTitanConfig returns the shipped Titan integrity/exec configuration.
func DefaultTitanConfig() TitanConfig {
	return TitanConfig{
		Enabled: true, Mode: "observe", Armed: false, AutoContain: false,
		PolicyFile: "/var/lib/vgt/gedefense/titan-policy.json", JournalFile: "/var/lib/vgt/gedefense/titan-journal.json",
		MaxFileBytes: 16 << 20, MaxEvents: 500, JournalMaxBytes: 4 << 20,
	}
}

// DefaultDashboardTokenFile is the packaged dashboard credential path used by
// DefaultConfig and LoadConfig. The package-main compatibility facade keeps its
// legacy variable and builds its own base config from this value, so the test
// isolation init in control/test_isolation_test.go still redirects default
// configs away from the live host credential without mutating this package.
var DefaultDashboardTokenFile = "/var/lib/vgt/gedefense/dashboard.token"
