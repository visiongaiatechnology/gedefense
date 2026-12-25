// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package feeds

import (
	"errors"
	"strings"
	"testing"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func feedPolicy() settings.ThreatIntelValidationSettings {
	return settings.ThreatIntelValidationSettings{
		IPv4Enabled: true, IPv6Enabled: true, GenerationPolicy: "bump",
		MalformedEntryPermille: 250, MinimumValidEntryPermille: 500,
	}
}

func TestParseThreatLine(t *testing.T) {
	t.Parallel()
	cases := []struct {
		line string
		want string
		ok   bool
	}{
		{"203.0.113.4 ; test", "203.0.113.4/32", true},
		{"203.0.113.8 # inline comment", "203.0.113.8/32", true},
		{"2001:db8::1", "2001:db8::1/128", true},
		{"203.0.113.10\t4", "203.0.113.10/32", true},
		{"  198.51.100.7  ", "198.51.100.7/32", true},
		{"127.0.0.1", "", false},
		{"169.254.169.254", "", false},
		{"garbage", "", false},
		{"# comment", "", false},
		{"; comment", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := ParseThreatLine(tc.line)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("ParseThreatLine(%q) = %q/%v, want %q/%v", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseJSONThreatFeed(t *testing.T) {
	t.Parallel()
	document := `[
		{"cidr": "203.0.113.0/24", "asn": 12345, "type": "DROP"},
		{"cidr": "198.51.100.0/24", "asn": 54321, "type": "EDROP"},
		{"cidr": "203.0.113.0/24", "asn": 1, "type": "DUPLICATE"},
		{"cidr": "127.0.0.1/32", "asn": 0, "type": "INVALID"},
		{"cidr": "169.254.169.254/32", "asn": 0, "type": "IMDS"}
	]`
	items, err := ParseJSONThreatFeed(strings.NewReader(document), 100)
	if err != nil {
		t.Fatalf("JSON parse error: %v", err)
	}
	want := []string{"198.51.100.0/24", "203.0.113.0/24"}
	if len(items) != len(want) || items[0] != want[0] || items[1] != want[1] {
		t.Fatalf("items = %v, want %v", items, want)
	}

	limited, err := ParseJSONThreatFeed(strings.NewReader(
		`["203.0.113.1","203.0.113.2","203.0.113.3","198.51.100.1"]`), 2)
	if err != nil {
		t.Fatalf("bounded JSON parse error: %v", err)
	}
	if len(limited) != 2 || limited[0] != "203.0.113.1/32" || limited[1] != "203.0.113.2/32" {
		t.Fatalf("bounded items = %v, want the first two accepted prefixes", limited)
	}
}

func TestCollectJSONThreatEntriesMetadataStrings(t *testing.T) {
	t.Parallel()
	document := `{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"}
{"cidr":"1.10.32.0/19","sblid":"SBL256895","rir":"apnic"}
{"cidr":"2001:db8::/32","sblid":"SBL256896","rir":"ripencc"}
`
	set := map[string]struct{}{}
	stats := ThreatFeedStats{}
	policy := classificationPolicy()
	if err := CollectJSONThreatEntries(strings.NewReader(document), 1000, policy, set, &stats); err != nil {
		t.Fatalf("healthy JSON feed rejected: %v", err)
	}
	if stats.Candidates != 3 || stats.Accepted != 3 || stats.Malformed != 0 || stats.Filtered != 0 {
		t.Fatalf("stats = %+v, want 3 candidates/accepted and no malformed/filtered", stats)
	}
	if len(set) != 3 {
		t.Fatalf("set size = %d, want 3", len(set))
	}
	for _, item := range []string{"1.10.16.0/20", "1.10.32.0/19", "2001:db8::/32"} {
		if _, ok := set[item]; !ok {
			t.Fatalf("prefix %q not collected: %v", item, set)
		}
	}
}

func TestCollectJSONThreatEntriesAddressShapedGarbage(t *testing.T) {
	t.Parallel()
	var builder strings.Builder
	for i := 0; i < 100; i++ {
		builder.WriteString(`{"cidr":"999.999.999.999/33","sblid":"x"}` + "\n")
	}
	set := map[string]struct{}{}
	stats := ThreatFeedStats{}
	policy := classificationPolicy()
	if err := CollectJSONThreatEntries(strings.NewReader(builder.String()), 1000, policy, set, &stats); err != nil {
		t.Fatalf("collection failed: %v", err)
	}
	if stats.Candidates != 100 || stats.Malformed != 100 || stats.Accepted != 0 {
		t.Fatalf("stats = %+v, want 100 address-shaped candidates all malformed", stats)
	}
	strict := policy
	strict.MalformedEntryPermille = 250
	strict.MinimumValidEntryPermille = 500
	if _, err := FinalizeThreatFeed(set, stats, strict); err == nil {
		t.Fatal("a feed of address-shaped garbage was accepted")
	} else if !strings.Contains(err.Error(), "feed integrity failure") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestCollectJSONThreatEntriesPureNoiseAndReadError(t *testing.T) {
	t.Parallel()
	noise := `{"note":"this feed moved to another url","contact":"abuse@example.invalid"}` + "\n"
	set := map[string]struct{}{}
	stats := ThreatFeedStats{}
	err := CollectJSONThreatEntries(strings.NewReader(noise), 1000, classificationPolicy(), set, &stats)
	if err == nil {
		t.Fatal("a document with content but no address was accepted as an empty feed")
	}
	if !strings.Contains(err.Error(), "none of them was a network address") {
		t.Fatalf("the failure does not say what was wrong: %v", err)
	}
	if stats.Candidates != 0 {
		t.Fatalf("metadata-only document counted %d candidates", stats.Candidates)
	}

	set = map[string]struct{}{}
	stats = ThreatFeedStats{}
	err = CollectJSONThreatEntries(failingReader{}, 1000, classificationPolicy(), set, &stats)
	var transient *TransientError
	if !errors.As(err, &transient) {
		t.Fatalf("read failure is not a *TransientError: %T %v", err, err)
	}
	if !strings.Contains(err.Error(), "feed JSON read failed") || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("unexpected transient read error: %v", err)
	}
}

func TestCouldBeNetworkToken(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"1.10.16.0/20", "2001:db8::/32", "::1", "10.0.0.1", "fe80::1/64", "0.0.0.0/0"} {
		if !CouldBeNetworkToken(value) {
			t.Errorf("%q should be treated as a possible address", value)
		}
	}
	for _, value := range []string{"apnic", "SBL256894", "ripencc", "not an address", "hello world", "1.10.16.0/20 extra", "Ünicode", strings.Repeat("1", 129)} {
		if CouldBeNetworkToken(value) {
			t.Errorf("%q should be treated as metadata", value)
		}
	}
}

func TestParseFeedRawFormatSelection(t *testing.T) {
	t.Parallel()
	textSource := config.ThreatFeedSource{URL: "https://example.invalid/feed.txt", Format: "lines"}
	jsonSource := config.ThreatFeedSource{URL: "https://example.invalid/feed.json", Format: "json"}
	plainSource := config.ThreatFeedSource{URL: "https://example.invalid/feed", Format: "lines"}
	suffixSource := config.ThreatFeedSource{URL: "https://example.invalid/feed.json", Format: "lines"}
	textRaw := []byte("# comment\n203.0.113.4\n198.51.100.0/24 # inline\n2001:db8::1\n127.0.0.1\n")
	jsonRaw := []byte(`[{"cidr":"203.0.113.0/24"},{"cidr":"198.51.100.7"}]`)
	wantText := []string{"198.51.100.0/24", "2001:db8::1/128", "203.0.113.4/32"}
	wantJSON := []string{"198.51.100.7/32", "203.0.113.0/24"}

	cases := []struct {
		name        string
		source      config.ThreatFeedSource
		raw         []byte
		contentType string
		want        []string
	}{
		{"lines", textSource, textRaw, "text/plain", wantText},
		{"json-format", jsonSource, jsonRaw, "", wantJSON},
		{"json-content-type", plainSource, jsonRaw, "application/json; charset=utf-8", wantJSON},
		{"json-content-type-case", plainSource, jsonRaw, "Application/JSON", wantJSON},
		{"json-url-suffix", suffixSource, jsonRaw, "text/plain", wantJSON},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			items, err := ParseFeedRaw(tc.source, tc.raw, tc.contentType, feedPolicy(), 100)
			if err != nil {
				t.Fatalf("ParseFeedRaw error: %v", err)
			}
			if len(items) != len(tc.want) {
				t.Fatalf("items = %v, want %v", items, tc.want)
			}
			for i := range tc.want {
				if items[i] != tc.want[i] {
					t.Fatalf("items = %v, want %v", items, tc.want)
				}
			}
		})
	}
}

func TestParseFeedRawBoundsAndErrors(t *testing.T) {
	t.Parallel()
	source := config.ThreatFeedSource{URL: "https://example.invalid/feed.txt", Format: "lines"}
	policy := feedPolicy()

	for _, bound := range []int{0, -1} {
		_, err := ParseFeedRaw(source, []byte("203.0.113.4\n"), "text/plain", policy, bound)
		var validation *ThreatIntelValidationException
		if !errors.As(err, &validation) || !strings.Contains(err.Error(), "feed entry bound is not configured") {
			t.Fatalf("bound %d: err = %T %v, want validation exception", bound, err, err)
		}
	}

	empty, err := ParseFeedRaw(source, nil, "text/plain", policy, 100)
	if err != nil || empty != nil {
		t.Fatalf("empty payload = %v, %v; want nil, nil", empty, err)
	}
	commentsOnly, err := ParseFeedRaw(source, []byte("# comment\n; comment\n"), "text/plain", policy, 100)
	if err != nil || commentsOnly != nil {
		t.Fatalf("comment-only payload = %v, %v; want nil, nil", commentsOnly, err)
	}

	limited, err := ParseFeedRaw(source, []byte("203.0.113.1\n203.0.113.2\n203.0.113.3\n203.0.113.4\n203.0.113.5\n"), "text/plain", policy, 2)
	if err != nil {
		t.Fatalf("bounded parse error: %v", err)
	}
	if len(limited) != 2 || limited[0] != "203.0.113.1/32" || limited[1] != "203.0.113.2/32" {
		t.Fatalf("bounded items = %v, want the first two accepted lines", limited)
	}

	// Malformed ratio: 2 of 4 is 500 per mille, above the 250 limit.
	_, err = ParseFeedRaw(source, []byte("203.0.113.1\n203.0.113.2\nnot-an-address\nalso-bad\n"), "text/plain", policy, 100)
	if err == nil || !strings.Contains(err.Error(), "feed integrity failure: 2 of 4 entries are malformed (500 per mille, limit 250)") {
		t.Fatalf("malformed-ratio error = %v", err)
	}

	// Accepted ratio: 1 of 4 usable is 250 per mille, below the 500 minimum.
	ratioPolicy := policy
	ratioPolicy.IPv6Enabled = false
	_, err = ParseFeedRaw(source, []byte("203.0.113.1\n2001:db8::1\n2001:db8::2\n2001:db8::3\n"), "text/plain", ratioPolicy, 100)
	if err == nil || !strings.Contains(err.Error(), "feed validity failure: only 250 per mille of entries were usable (minimum 500)") {
		t.Fatalf("accepted-ratio error = %v", err)
	}
}

func TestParseFeedRawOverlongLineIsTransient(t *testing.T) {
	t.Parallel()
	source := config.ThreatFeedSource{URL: "https://example.invalid/feed.txt", Format: "lines"}
	raw := []byte(strings.Repeat("a", 70*1024))
	_, err := ParseFeedRaw(source, raw, "text/plain", feedPolicy(), 100)
	var transient *TransientError
	if !errors.As(err, &transient) {
		t.Fatalf("overlong line error = %T %v, want *TransientError", err, err)
	}
	if !strings.Contains(err.Error(), "feed stream read failed") {
		t.Fatalf("unexpected transient error: %v", err)
	}
}

func TestFinalizeThreatFeed(t *testing.T) {
	t.Parallel()
	policy := feedPolicy()
	if items, err := FinalizeThreatFeed(map[string]struct{}{"203.0.113.4/32": {}}, ThreatFeedStats{}, policy); err != nil || items != nil {
		t.Fatalf("zero candidates = %v, %v; want nil, nil", items, err)
	}
	if got := (ThreatFeedStats{}).malformedPermille(); got != 0 {
		t.Fatalf("empty malformedPermille=%d want 0", got)
	}
	if got := (ThreatFeedStats{}).acceptedPermille(); got != 1000 {
		t.Fatalf("empty acceptedPermille=%d want 1000", got)
	}

	set := map[string]struct{}{"203.0.113.4/32": {}, "198.51.100.0/24": {}}
	stats := ThreatFeedStats{Candidates: 2, Accepted: 2}
	items, err := FinalizeThreatFeed(set, stats, policy)
	if err != nil || len(items) != 2 || items[0] != "198.51.100.0/24" || items[1] != "203.0.113.4/32" {
		t.Fatalf("finalize = %v, %v; want sorted items", items, err)
	}

	// The malformed threshold is inclusive: exactly 250 per mille passes.
	stats = ThreatFeedStats{Candidates: 4, Accepted: 3, Malformed: 1}
	if _, err := FinalizeThreatFeed(set, stats, policy); err != nil {
		t.Fatalf("exact malformed limit rejected: %v", err)
	}
	strict := policy
	strict.MalformedEntryPermille = 249
	if _, err := FinalizeThreatFeed(set, stats, strict); err == nil {
		t.Fatal("malformed ratio above a stricter limit was accepted")
	}

	// The minimum-valid threshold is inclusive: exactly 500 per mille passes.
	stats = ThreatFeedStats{Candidates: 4, Accepted: 2, Filtered: 2}
	if _, err := FinalizeThreatFeed(set, stats, policy); err != nil {
		t.Fatalf("exact minimum-valid limit rejected: %v", err)
	}
	strict = policy
	strict.MinimumValidEntryPermille = 501
	if _, err := FinalizeThreatFeed(set, stats, strict); err == nil {
		t.Fatal("accepted ratio below the minimum was accepted")
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("boom") }
