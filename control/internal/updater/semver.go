package updater

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// ErrInvalidVersion reports a version string outside the strict release version
// grammar (X.Y.Z with an optional -prerelease suffix; no build metadata, no
// leading zeros, no whitespace, no v-prefix).
var ErrInvalidVersion = errors.New("updater: invalid release version")

// Version is a strict semantic version used for release directories and the
// anti-rollback comparison. Only the subset needed by GeDefense releases is
// accepted: "MAJOR.MINOR.PATCH" plus an optional "-prerelease" (for example
// "6.4.0-beta.1"). Build metadata ("+...") is rejected so two different strings
// can never compare equal.
type Version struct {
	Major      uint64
	Minor      uint64
	Patch      uint64
	Prerelease []string
	raw        string
}

// ParseVersion parses and validates a release version.
func ParseVersion(value string) (Version, error) {
	if value == "" || value != strings.TrimSpace(value) {
		return Version{}, fmt.Errorf("%w: empty or padded version", ErrInvalidVersion)
	}
	if len(value) > 128 {
		return Version{}, fmt.Errorf("%w: version exceeds 128 bytes", ErrInvalidVersion)
	}
	if strings.ContainsAny(value, "+/\\\x00") {
		return Version{}, fmt.Errorf("%w: forbidden character in %q", ErrInvalidVersion, value)
	}
	core := value
	var prerelease []string
	if dash := strings.IndexByte(value, '-'); dash >= 0 {
		core = value[:dash]
		prereleasePart := value[dash+1:]
		if prereleasePart == "" {
			return Version{}, fmt.Errorf("%w: empty prerelease in %q", ErrInvalidVersion, value)
		}
		prerelease = strings.Split(prereleasePart, ".")
		for _, identifier := range prerelease {
			if err := validatePrereleaseIdentifier(identifier); err != nil {
				return Version{}, fmt.Errorf("%w: %v", ErrInvalidVersion, err)
			}
		}
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, fmt.Errorf("%w: %q must have exactly three numeric components", ErrInvalidVersion, value)
	}
	numbers := make([]uint64, 3)
	for index, part := range parts {
		parsed, err := parseNumericIdentifier(part)
		if err != nil {
			return Version{}, fmt.Errorf("%w: %v", ErrInvalidVersion, err)
		}
		numbers[index] = parsed
	}
	return Version{
		Major:      numbers[0],
		Minor:      numbers[1],
		Patch:      numbers[2],
		Prerelease: prerelease,
		raw:        value,
	}, nil
}

// MustParseVersion is a test helper for constant versions; it panics on invalid
// input and must not be used with untrusted data.
func MustParseVersion(value string) Version {
	version, err := ParseVersion(value)
	if err != nil {
		panic(err)
	}
	return version
}

func parseNumericIdentifier(value string) (uint64, error) {
	if value == "" {
		return 0, errors.New("empty numeric component")
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return 0, fmt.Errorf("non-numeric component %q", value)
		}
	}
	if len(value) > 1 && value[0] == '0' {
		return 0, fmt.Errorf("numeric component %q has a leading zero", value)
	}
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("numeric component %q overflows uint64", value)
	}
	return parsed, nil
}

func validatePrereleaseIdentifier(value string) error {
	if value == "" {
		return errors.New("empty prerelease identifier")
	}
	allNumeric := true
	for index := 0; index < len(value); index++ {
		character := value[index]
		switch {
		case character >= '0' && character <= '9':
		case character >= 'a' && character <= 'z':
			allNumeric = false
		case character >= 'A' && character <= 'Z':
			allNumeric = false
		case character == '-':
			allNumeric = false
		default:
			return fmt.Errorf("invalid prerelease character %q in %q", character, value)
		}
	}
	if allNumeric && len(value) > 1 && value[0] == '0' {
		return fmt.Errorf("numeric prerelease identifier %q has a leading zero", value)
	}
	return nil
}

// String returns the canonical release version string.
func (version Version) String() string {
	if version.raw != "" {
		return version.raw
	}
	base := fmt.Sprintf("%d.%d.%d", version.Major, version.Minor, version.Patch)
	if len(version.Prerelease) > 0 {
		base += "-" + strings.Join(version.Prerelease, ".")
	}
	return base
}

// IsPrerelease reports whether the version carries a prerelease suffix.
func (version Version) IsPrerelease() bool {
	return len(version.Prerelease) > 0
}

// ChannelForVersion derives the release channel from the version: a stable
// X.Y.Z maps to "stable", a version with a prerelease suffix maps to "beta".
// The channel stored in a signed manifest must match this derived value.
func ChannelForVersion(version Version) string {
	if version.IsPrerelease() {
		return "beta"
	}
	return "stable"
}

// Compare returns -1, 0 or +1 using semantic-version precedence. A prerelease
// has lower precedence than the corresponding release (6.4.0-beta.1 <
// 6.4.0), numeric prerelease identifiers compare numerically, alphanumeric
// identifiers lexically, numeric identifiers sort before alphanumeric ones and
// a shorter prerelease identifier list sorts first when it is a prefix.
func (version Version) Compare(other Version) int {
	if comparison := compareUint64(version.Major, other.Major); comparison != 0 {
		return comparison
	}
	if comparison := compareUint64(version.Minor, other.Minor); comparison != 0 {
		return comparison
	}
	if comparison := compareUint64(version.Patch, other.Patch); comparison != 0 {
		return comparison
	}
	switch {
	case len(version.Prerelease) == 0 && len(other.Prerelease) == 0:
		return 0
	case len(version.Prerelease) == 0:
		return 1
	case len(other.Prerelease) == 0:
		return -1
	}
	limit := len(version.Prerelease)
	if len(other.Prerelease) < limit {
		limit = len(other.Prerelease)
	}
	for index := 0; index < limit; index++ {
		left := version.Prerelease[index]
		right := other.Prerelease[index]
		leftNumeric, leftOK := parsePrereleaseNumber(left)
		rightNumeric, rightOK := parsePrereleaseNumber(right)
		switch {
		case leftOK && rightOK:
			if comparison := compareUint64(leftNumeric, rightNumeric); comparison != 0 {
				return comparison
			}
		case leftOK:
			return -1
		case rightOK:
			return 1
		default:
			if comparison := strings.Compare(left, right); comparison != 0 {
				if comparison < 0 {
					return -1
				}
				return 1
			}
		}
	}
	return compareInt(len(version.Prerelease), len(other.Prerelease))
}

func compareUint64(left, right uint64) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func compareInt(left, right int) int {
	switch {
	case left < right:
		return -1
	case left > right:
		return 1
	default:
		return 0
	}
}

func parsePrereleaseNumber(value string) (uint64, bool) {
	parsed, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return 0, false
	}
	return parsed, true
}
