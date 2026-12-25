package config

import "strings"

// InlineHealthyOrConfigured reports whether the inline listener should be probed. It
// deliberately does not require a healthy listener: an unhealthy one is exactly what
// the self-test should reveal, and skipping the probe would hide it.
func (c L7Config) InlineHealthyOrConfigured() bool {
	return c.InlineEnabled && strings.TrimSpace(c.InlineSocket) != ""
}
