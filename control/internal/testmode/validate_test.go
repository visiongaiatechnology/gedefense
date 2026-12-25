package testmode

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCloneSettingsCopiesAllowedCIDRs(t *testing.T) {
	t.Parallel()
	in := Settings{
		Enabled:             true,
		AllowedCIDRs:        []string{"192.168.56.101/32", "2001:db8::1/128"},
		SuppressKineticBans: true,
		SuppressXDRIPBans:   true,
		ExpiresAt:           "2026-12-23T13:00:00Z",
		Reason:              "lab",
	}
	out := CloneSettings(in)
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("CloneSettings changed the value: in=%+v out=%+v", in, out)
	}
	out.AllowedCIDRs[0] = "198.51.100.1/32"
	out.AllowedCIDRs = append(out.AllowedCIDRs, "203.0.113.9/32")
	if in.AllowedCIDRs[0] != "192.168.56.101/32" || len(in.AllowedCIDRs) != 2 {
		t.Fatalf("mutating the clone changed the original: %+v", in.AllowedCIDRs)
	}
	if got := CloneSettings(Settings{}).AllowedCIDRs; got != nil {
		t.Fatalf("nil AllowedCIDRs must stay nil, got %#v", got)
	}
	empty := Settings{AllowedCIDRs: []string{}}
	if got := CloneSettings(empty).AllowedCIDRs; got != nil {
		t.Fatalf("empty AllowedCIDRs must clone like the historical helper (nil), got %#v", got)
	}
}

func TestValidateSettingsNormalizesInPlace(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	tm := &Settings{
		Enabled:             true,
		AllowedCIDRs:        []string{" 2001:db8::1 ", "192.168.56.101/32", "192.168.56.101", "192.168.56.0/24", "192.168.56.0/24"},
		SuppressKineticBans: true,
		ExpiresAt:           "  2026-12-23T13:00:00Z  ",
		Reason:              "  lab  ",
	}
	if err := ValidateSettings(tm, now, false); err != nil {
		t.Fatalf("valid settings rejected: %v", err)
	}
	wantCIDRs := []string{"192.168.56.0/24", "192.168.56.101/32", "2001:db8::1/128"}
	if !reflect.DeepEqual(tm.AllowedCIDRs, wantCIDRs) {
		t.Fatalf("AllowedCIDRs = %#v, want %#v", tm.AllowedCIDRs, wantCIDRs)
	}
	if tm.ExpiresAt != "2026-12-23T13:00:00Z" {
		t.Fatalf("ExpiresAt not trimmed: %q", tm.ExpiresAt)
	}
	if tm.Reason != "lab" {
		t.Fatalf("Reason not trimmed: %q", tm.Reason)
	}
}

func TestValidateSettingsRejectsUnsafeConfigurations(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	valid := fixtureSettings(now, []string{"192.168.56.101/32"}, true, true, time.Hour)

	tooMany := make([]string, 0, MaxCIDRs+1)
	for i := 0; i <= MaxCIDRs; i++ {
		tooMany = append(tooMany, fmt.Sprintf("192.168.56.%d/32", i))
	}
	invalid := map[string]struct {
		mutate func(*Settings)
		want   string
	}{
		"no cidr":        {func(tm *Settings) { tm.AllowedCIDRs = nil }, "requires at least one valid allowed_cidr"},
		"ipv4 default":   {func(tm *Settings) { tm.AllowedCIDRs = []string{"0.0.0.0/0"} }, "test_mode allowed CIDR"},
		"ipv6 default":   {func(tm *Settings) { tm.AllowedCIDRs = []string{"::/0"} }, "test_mode allowed CIDR"},
		"ipv4 broad /23": {func(tm *Settings) { tm.AllowedCIDRs = []string{"192.168.56.0/23"} }, "broader than /24"},
		"ipv6 broad /63": {func(tm *Settings) { tm.AllowedCIDRs = []string{"2001:db8::/63"} }, "broader than /64"},
		"no expiry":      {func(tm *Settings) { tm.ExpiresAt = "" }, "expires_at is required"},
		"bad expiry":     {func(tm *Settings) { tm.ExpiresAt = "tomorrow" }, "must be RFC3339"},
		"past expiry":    {func(tm *Settings) { tm.ExpiresAt = now.Add(-time.Second).Format(time.RFC3339) }, "must be in the future"},
		"expiry is now":  {func(tm *Settings) { tm.ExpiresAt = now.Format(time.RFC3339) }, "must be in the future"},
		"over 24h":       {func(tm *Settings) { tm.ExpiresAt = now.Add(MaxTTL + time.Second).Format(time.RFC3339) }, "not be more than 24h"},
		"no scope":       {func(tm *Settings) { tm.SuppressKineticBans, tm.SuppressXDRIPBans = false, false }, "suppress_kinetic_bans and/or suppress_xdr_ip_bans"},
		"empty cidr":     {func(tm *Settings) { tm.AllowedCIDRs = []string{"  "} }, "is empty"},
		"bad cidr":       {func(tm *Settings) { tm.AllowedCIDRs = []string{"not-an-ip"} }, "test_mode allowed CIDR"},
		"mixed bad cidr": {func(tm *Settings) { tm.AllowedCIDRs = []string{"192.168.56.101/32", "2001:db8::/48"} }, "broader than /64"},
		"too many cidrs": {func(tm *Settings) { tm.AllowedCIDRs = append([]string(nil), tooMany...) }, "exceeds 64 entries"},
		"reason too big": {func(tm *Settings) { tm.Reason = strings.Repeat("x", MaxReasonBytes+1) }, "exceeds 512 bytes"},
	}
	for name, tc := range invalid {
		tm := *valid
		tm.AllowedCIDRs = append([]string(nil), valid.AllowedCIDRs...)
		tc.mutate(&tm)
		err := ValidateSettings(&tm, now, false)
		if err == nil {
			t.Errorf("%s: invalid test mode accepted: %+v", name, tm)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %q, want substring %q", name, err, tc.want)
		}
	}
}

func TestValidateSettingsBoundaries(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// Exactly 24h in the future is still permitted; one nanosecond more is not.
	atLimit := fixtureSettings(now, []string{"192.168.56.101/32"}, true, false, MaxTTL)
	if err := ValidateSettings(atLimit, now, false); err != nil {
		t.Fatalf("expiry exactly at the 24h limit rejected: %v", err)
	}
	overLimit := fixtureSettings(now, []string{"192.168.56.101/32"}, true, false, MaxTTL)
	overLimit.ExpiresAt = now.Add(MaxTTL + time.Nanosecond).Format(time.RFC3339Nano)
	if err := ValidateSettings(overLimit, now, false); err == nil {
		t.Fatal("expiry one nanosecond over the 24h limit accepted")
	}

	// Exactly MaxCIDRs valid distinct entries are allowed; one more is rejected.
	atMax := make([]string, 0, MaxCIDRs)
	for i := 0; i < MaxCIDRs; i++ {
		atMax = append(atMax, fmt.Sprintf("192.168.56.%d/32", i))
	}
	tm := &Settings{Enabled: true, AllowedCIDRs: atMax, SuppressXDRIPBans: true, ExpiresAt: now.Add(time.Hour).Format(time.RFC3339)}
	if err := ValidateSettings(tm, now, false); err != nil {
		t.Fatalf("exactly %d CIDRs rejected: %v", MaxCIDRs, err)
	}
	if len(tm.AllowedCIDRs) != MaxCIDRs {
		t.Fatalf("exactly %d CIDRs normalized to %d", MaxCIDRs, len(tm.AllowedCIDRs))
	}

	// The reason bound is measured in bytes after trimming.
	exactReason := &Settings{Enabled: true, AllowedCIDRs: []string{"192.168.56.101/32"}, SuppressKineticBans: true,
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Reason: " " + strings.Repeat("a", MaxReasonBytes) + " "}
	if err := ValidateSettings(exactReason, now, false); err != nil {
		t.Fatalf("reason of exactly %d bytes rejected after trimming: %v", MaxReasonBytes, err)
	}
	unicodeReason := &Settings{Enabled: true, AllowedCIDRs: []string{"192.168.56.101/32"}, SuppressKineticBans: true,
		ExpiresAt: now.Add(time.Hour).Format(time.RFC3339), Reason: strings.Repeat("ä", MaxReasonBytes/2)}
	if err := ValidateSettings(unicodeReason, now, false); err != nil {
		t.Fatalf("reason of exactly %d UTF-8 bytes rejected: %v", MaxReasonBytes, err)
	}
	unicodeReason.Reason = strings.Repeat("ä", MaxReasonBytes/2+1)
	if err := ValidateSettings(unicodeReason, now, false); err == nil {
		t.Fatal("reason over the byte limit accepted")
	}
}

func TestValidateSettingsAllowExpiredAndDisabledDocuments(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

	// An already-persisted expired window stays loadable and simply becomes inactive.
	expired := *fixtureSettings(now, []string{"192.168.56.101/32"}, true, true, -time.Minute)
	if err := ValidateSettings(&expired, now, true); err != nil {
		t.Fatalf("expired persisted test mode rejected on load: %v", err)
	}
	// allowExpired does not relax the hard 24h ceiling.
	tooLong := *fixtureSettings(now, []string{"192.168.56.101/32"}, true, true, MaxTTL+time.Hour)
	if err := ValidateSettings(&tooLong, now, true); err == nil {
		t.Fatal("allowExpired accepted a window beyond 24h")
	}

	if err := ValidateSettings(nil, now, false); err != nil {
		t.Fatalf("nil settings must be accepted: %v", err)
	}
	disabled := &Settings{Enabled: false, AllowedCIDRs: []string{"192.168.56.101"}, ExpiresAt: ""}
	if err := ValidateSettings(disabled, now, false); err != nil {
		t.Fatalf("disabled document with a bare CIDR rejected: %v", err)
	}
	if !reflect.DeepEqual(disabled.AllowedCIDRs, []string{"192.168.56.101/32"}) {
		t.Fatalf("disabled document CIDRs not normalized: %#v", disabled.AllowedCIDRs)
	}
	disabledPast := &Settings{Enabled: false, AllowedCIDRs: []string{"192.168.56.101/32"}, ExpiresAt: now.Add(-time.Hour).Format(time.RFC3339)}
	if err := ValidateSettings(disabledPast, now, false); err != nil {
		t.Fatalf("disabled document with a past expiry rejected: %v", err)
	}
	disabledBadExpiry := &Settings{Enabled: false, AllowedCIDRs: []string{"192.168.56.101/32"}, ExpiresAt: "tomorrow"}
	if err := ValidateSettings(disabledBadExpiry, now, false); err == nil {
		t.Fatal("disabled document with an invalid non-empty expiry accepted")
	}
	disabledBadCIDR := &Settings{Enabled: false, AllowedCIDRs: []string{"0.0.0.0/0"}}
	if err := ValidateSettings(disabledBadCIDR, now, false); err == nil {
		t.Fatal("disabled document with an unsafe CIDR accepted")
	}
}
