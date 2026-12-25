// Code extracted from control package main (Welle 2B: internal/settings).
package settings

import (
	"fmt"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

type SystemDashboardSettings struct {
	RateLimitPerMinute int  `json:"rate_limit_per_minute"`
	RateLimitBurst     int  `json:"rate_limit_burst"`
	MaxSSEClients      int  `json:"max_sse_clients"`
	MetricsEnabled     bool `json:"metrics_enabled"`
}

type SystemEventSettings struct {
	MaxEventCache int   `json:"max_event_cache"`
	MaxAPIPayload int64 `json:"max_api_payload_bytes"`
}

type SystemCoreSettings struct {
	RequestTimeoutMillis int `json:"request_timeout_millis"`
}

type SystemFabricSettings struct {
	Dashboard SystemDashboardSettings `json:"dashboard"`
	Events    SystemEventSettings     `json:"events"`
	Core      SystemCoreSettings      `json:"core"`
}

func defaultSystemFabricSettings(cfg config.Config) SystemFabricSettings {
	rateLimit := cfg.Dashboard.RateLimitPerMinute
	if rateLimit <= 0 {
		rateLimit = 240
	}
	burst := cfg.Dashboard.RateLimitBurst
	if burst <= 0 {
		burst = 40
	}
	sseClients := cfg.Dashboard.MaxSSEClients
	if sseClients <= 0 {
		sseClients = 16
	}
	coreTimeout := cfg.Core.RequestTimeoutMillis
	if coreTimeout <= 0 {
		coreTimeout = 2000
	}
	return SystemFabricSettings{
		Dashboard: SystemDashboardSettings{
			RateLimitPerMinute: rateLimit, RateLimitBurst: burst,
			MaxSSEClients: sseClients, MetricsEnabled: true,
		},
		Events: SystemEventSettings{MaxEventCache: 250, MaxAPIPayload: 1 << 20},
		Core:   SystemCoreSettings{RequestTimeoutMillis: coreTimeout},
	}
}

func validateSystemFabricSettings(settings *SystemFabricSettings) error {
	if settings.Dashboard.RateLimitPerMinute < 1 || settings.Dashboard.RateLimitPerMinute > 60000 {
		return fmt.Errorf("API rate limit must be between 1 and 60000 requests per minute")
	}
	if settings.Dashboard.RateLimitBurst < 1 || settings.Dashboard.RateLimitBurst > 10000 {
		return fmt.Errorf("API burst allowance must be between 1 and 10000")
	}
	if settings.Dashboard.RateLimitBurst > settings.Dashboard.RateLimitPerMinute {
		// A burst larger than the per-minute allowance would let a caller exceed the
		// stated rate for the whole first minute, which makes the limit meaningless.
		return fmt.Errorf("API burst allowance must not exceed the per-minute rate limit")
	}
	if settings.Dashboard.MaxSSEClients < 1 || settings.Dashboard.MaxSSEClients > 512 {
		return fmt.Errorf("stream client ceiling must be between 1 and 512")
	}
	if settings.Events.MaxEventCache < 16 || settings.Events.MaxEventCache > 100000 {
		return fmt.Errorf("event cache budget must be between 16 and 100000")
	}
	if settings.Events.MaxAPIPayload < 64<<10 || settings.Events.MaxAPIPayload > 64<<20 {
		return fmt.Errorf("API payload ceiling must be between 64 KiB and 64 MiB")
	}
	if settings.Core.RequestTimeoutMillis < 100 || settings.Core.RequestTimeoutMillis > 60000 {
		return fmt.Errorf("core request timeout must be between 100 and 60000 milliseconds")
	}
	return nil
}

func effectiveSystemSettings(settings RuntimeSettings) SystemFabricSettings {
	if settings.System != nil {
		return *settings.System
	}
	return defaultSystemFabricSettings(config.Config{})
}
