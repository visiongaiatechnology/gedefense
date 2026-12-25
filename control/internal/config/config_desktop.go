package config

// DesktopConfig configures the read-only status socket for desktop indicators.
//
// The default is deliberately the narrow one: mode 0660 with a dedicated group. A socket every local
// user may read would widen access to incident summaries that the dashboard protects with a token -
// so the group exists, the packaging adds the desktop user to it, and a missing group is an error
// the operator sees in the journal instead of a silent permission downgrade.
type DesktopConfig struct {
	Enabled               bool
	SocketPath            string
	SocketMode            string
	SocketGroup           string
	AlertWindowSeconds    int
	MaxConnectionsPerUser int
	RateLimitPerMinute    int
	RateLimitBurst        int
}

// Defaults for the read-only desktop status socket. They are exported because the
// package-main desktop status server and its existing tests consume the same
// bounds through the compatibility facade.
const (
	DesktopDefaultSocketPath            = "/run/gedefense/gedefense.sock"
	DesktopDefaultSocketMode            = "0660"
	DesktopDefaultSocketGroup           = "gedefense-desktop"
	DesktopDefaultAlertWindowSeconds    = 600
	DesktopDefaultMaxConnectionsPerUser = 2
	DesktopDefaultRateLimitPerMinute    = 60
	DesktopDefaultRateLimitBurst        = 10
)

// DefaultDesktopConfig returns the shipped desktop status socket configuration.
func DefaultDesktopConfig() DesktopConfig {
	return DesktopConfig{
		Enabled:               true,
		SocketPath:            DesktopDefaultSocketPath,
		SocketMode:            DesktopDefaultSocketMode,
		SocketGroup:           DesktopDefaultSocketGroup,
		AlertWindowSeconds:    DesktopDefaultAlertWindowSeconds,
		MaxConnectionsPerUser: DesktopDefaultMaxConnectionsPerUser,
		RateLimitPerMinute:    DesktopDefaultRateLimitPerMinute,
		RateLimitBurst:        DesktopDefaultRateLimitBurst,
	}
}
