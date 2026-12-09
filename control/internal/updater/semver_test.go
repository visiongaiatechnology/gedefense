package updater

import (
	"errors"
	"testing"
)

func TestParseVersionAcceptsStrictReleases(t *testing.T) {
	t.Parallel()
	valid := []string{
		"0.0.1",
		"6.4.0",
		"6.4.0-beta.1",
		"6.4.0-rc.1",
		"10.20.30-alpha.beta.gamma",
		"1.2.3-0",
		"1.2.3-x-y",
	}
	for _, value := range valid {
		version, err := ParseVersion(value)
		if err != nil {
			t.Fatalf("ParseVersion(%q): %v", value, err)
		}
		if version.String() != value {
			t.Fatalf("round-trip: got %q, want %q", version.String(), value)
		}
	}
}

func TestParseVersionRejectsInvalidReleases(t *testing.T) {
	t.Parallel()
	invalid := []string{
		"",
		" 6.4.0",
		"6.4.0 ",
		"v6.4.0",
		"6.4",
		"6",
		"6.4.0.1",
		"06.4.0",
		"6.04.0",
		"6.4.00",
		"6.4.0-",
		"6.4.0-.1",
		"6.4.0-01",
		"6.4.0-beta..1",
		"6.4.0+meta",
		"6.4.0-beta+meta",
		"6.4.0/1",
		"6.4.0\\1",
		"6.4.0\x00",
		"6.4.-1",
		"999999999999999999999.0.0",
	}
	for _, value := range invalid {
		if _, err := ParseVersion(value); !errors.Is(err, ErrInvalidVersion) {
			t.Fatalf("ParseVersion(%q): got %v, want ErrInvalidVersion", value, err)
		}
	}
}

func TestVersionCompareSemverPrecedence(t *testing.T) {
	t.Parallel()
	ordered := []string{
		"1.0.0-alpha",
		"1.0.0-alpha.1",
		"1.0.0-alpha.beta",
		"1.0.0-beta",
		"1.0.0-beta.2",
		"1.0.0-beta.11",
		"1.0.0-rc.1",
		"1.0.0",
		"1.0.1",
		"1.1.0",
		"2.0.0",
	}
	for index := 0; index < len(ordered)-1; index++ {
		left := MustParseVersion(ordered[index])
		right := MustParseVersion(ordered[index+1])
		if comparison := left.Compare(right); comparison != -1 {
			t.Fatalf("%s.Compare(%s) = %d, want -1", ordered[index], ordered[index+1], comparison)
		}
		if comparison := right.Compare(left); comparison != 1 {
			t.Fatalf("%s.Compare(%s) = %d, want 1", ordered[index+1], ordered[index], comparison)
		}
	}
	if comparison := MustParseVersion("6.4.0").Compare(MustParseVersion("6.4.0")); comparison != 0 {
		t.Fatalf("equal versions compare != 0: %d", comparison)
	}
}

func TestChannelForVersion(t *testing.T) {
	t.Parallel()
	if got := ChannelForVersion(MustParseVersion("6.4.0")); got != "stable" {
		t.Fatalf("stable channel: got %q", got)
	}
	if got := ChannelForVersion(MustParseVersion("6.4.0-beta.1")); got != "beta" {
		t.Fatalf("beta channel: got %q", got)
	}
}
