// Small pure helpers used by the settings core. Everything here either wraps a
// Layer-1 config helper or is a self-contained validator that the settings
// document has always owned (temporary allowlist target, L7 request host).
package settings

import (
	"errors"
	"fmt"
	"net"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

// Layer-1 configuration type aliases used by the original signatures.
type (
	Config           = config.Config
	L7Config         = config.L7Config
	FeedConfig       = config.FeedConfig
	ThreatFeedSource = config.ThreatFeedSource
	FeedAction       = config.FeedAction
)

// config-compat aliases: the Layer-1 configuration package owns these bounds.
const (
	l7RuleOverrideLimit          = config.L7RuleOverrideLimit
	parserCellsMaxProfiles       = config.ParserCellsMaxProfiles
	parserCellsMaxProfileIDBytes = config.ParserCellsMaxProfileIDBytes
)

func l7RuleOverrideIDAllowed(id string) bool { return config.L7RuleOverrideIDAllowed(id) }
func isL7RuleFamily(id string) bool          { return config.IsL7RuleFamily(id) }

// bootstrapPolicyGenerationFloor mirrors policy.BootstrapPolicyGenerationFloor
// (Layer 2b peer, must not be imported). The root compatibility contract test
// pins the two values together.
const bootstrapPolicyGenerationFloor uint64 = 1

// ErrL7InvalidRequest is the shared request-validation sentinel for the L7
// settings normaliser. The root facade aliases this exact value so
// errors.Is(err, ErrL7InvalidRequest) keeps holding across the extraction.
var ErrL7InvalidRequest = errors.New("l7 request validation failed")

// temporaryAllowlistTarget validates and normalizes an exact host target (/32
// for IPv4, /128 for IPv6). Wider CIDRs such as /24 are rejected fail-closed.
func temporaryAllowlistTarget(raw string) (string, error) {
	normalized, err := config.NormalizeTarget(raw)
	if err != nil {
		return "", err
	}
	ip, ipNet, err := net.ParseCIDR(normalized)
	if err != nil || ip == nil || ipNet == nil {
		return "", fmt.Errorf("invalid temporary allowlist target")
	}
	ones, bits := ipNet.Mask.Size()
	if bits == 0 || ones != bits {
		return "", fmt.Errorf("temporary allowlist requires an exact host IP (/32 or /128)")
	}
	return normalized, nil
}
