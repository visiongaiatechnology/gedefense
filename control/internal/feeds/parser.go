// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
// STATUS: DIAMANT VGT SUPREME
package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func ParseThreatLine(line string) (string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
		return "", false
	}
	if idx := strings.IndexAny(line, "#;"); idx != -1 {
		line = strings.TrimSpace(line[:idx])
		if line == "" {
			return "", false
		}
	}
	tok := strings.Fields(line)[0]
	tok = strings.TrimRight(tok, ";, ")
	return ParseThreatToken(tok)
}

func ParseJSONThreatFeed(r io.Reader, maxEntries int) ([]string, error) {
	set := make(map[string]struct{})
	stats := ThreatFeedStats{}
	if err := CollectJSONThreatEntries(r, maxEntries, settings.ThreatIntelValidationSettings{
		IPv4Enabled: true, IPv6Enabled: true, GenerationPolicy: "bump",
	}, set, &stats); err != nil {
		return nil, err
	}
	items := make([]string, 0, len(set))
	for item := range set {
		items = append(items, item)
	}
	sort.Strings(items)
	return items, nil
}

// CollectJSONThreatEntries walks a JSON feed and applies the same
// administrable validation policy as the line-oriented path.
func CollectJSONThreatEntries(r io.Reader, maxEntries int, policy settings.ThreatIntelValidationSettings, set map[string]struct{}, stats *ThreatFeedStats) error {
	dec := json.NewDecoder(r)
	metadata := 0
	for {
		t, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return NewTransientError("feed JSON read failed", err)
		}
		str, ok := t.(string)
		if !ok {
			continue
		}
		str = strings.TrimSpace(str)
		if str == "" {
			continue
		}
		// A JSON feed carries more than addresses, and the extra fields are not
		// malformed entries.
		//
		// Every string in the document used to be counted as a candidate, so a feed that
		// pairs each prefix with its metadata scored as though it were corrupt. Spamhaus
		// publishes {"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":"apnic"} - one address
		// to five non-addresses - and was rejected at 833 per mille malformed against a
		// limit of 250. The feed was perfectly healthy; the parser was reading its labels
		// as data, and the integrity guard that exists to catch a feed changing shape was
		// firing on a feed that had not changed at all.
		//
		// A value that cannot be an address is skipped, exactly as a comment line is
		// skipped on the line-oriented path. A value that is address-shaped and still
		// fails validation stays malformed, so the guard keeps its teeth.
		if !CouldBeNetworkToken(str) {
			metadata++
			continue
		}
		stats.Candidates++
		item, valid := ParseThreatToken(str)
		if !valid {
			stats.Malformed++
			continue
		}
		if !policy.IPv4Allowed(item) || !policy.IPv6Allowed(item) {
			stats.Filtered++
			continue
		}
		stats.Accepted++
		set[item] = struct{}{}
		if len(set) >= maxEntries {
			return nil
		}
	}
	// Skipping non-addresses must not become a way for a feed of pure noise to pass as
	// empty. A document that carried content but yielded not one address is a broken
	// feed, and saying so is the whole point of the validation policy.
	if stats.Candidates == 0 && metadata > 0 {
		return NewThreatIntelValidationException(
			fmt.Sprintf("feed validity failure: %d values were read and none of them was a network address", metadata), nil)
	}
	return nil
}

// CouldBeNetworkToken reports whether a value is made only of the characters an address
// or prefix can contain. It is deliberately a character test rather than a parse: the
// question is whether the value was meant to be an address at all, and a value that
// answers no is metadata rather than a corrupt entry.
func CouldBeNetworkToken(value string) bool {
	if len(value) > 128 {
		return false
	}
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
		case r >= 'a' && r <= 'f':
		case r >= 'A' && r <= 'F':
		case r == '.' || r == ':' || r == '/':
		default:
			return false
		}
	}
	return true
}

// ThreatFeedStats records how a download behaved so the administrable
// validation policy can reject a corrupt feed without discarding the active
// generation.
type ThreatFeedStats struct {
	Candidates int
	Accepted   int
	Malformed  int
	Filtered   int
}

func (s ThreatFeedStats) malformedPermille() int {
	if s.Candidates <= 0 {
		return 0
	}
	return s.Malformed * 1000 / s.Candidates
}

func (s ThreatFeedStats) acceptedPermille() int {
	if s.Candidates <= 0 {
		return 1000
	}
	return s.Accepted * 1000 / s.Candidates
}

// ParseFeedRaw applies one validation policy to one raw payload. It is shared
// by the network path and the local-snapshot path so the indicator set that the
// manifest signs is produced by exactly the same code that later re-derives it.
func ParseFeedRaw(src config.ThreatFeedSource, raw []byte, contentType string, policy settings.ThreatIntelValidationSettings, maxEntries int) ([]string, error) {
	if maxEntries < 1 {
		return nil, NewThreatIntelValidationException("feed entry bound is not configured", nil)
	}
	sourceURL, _ := url.Parse(src.URL)
	isJSON := src.Format == "json" || strings.Contains(strings.ToLower(contentType), "application/json")
	if sourceURL != nil {
		isJSON = isJSON || strings.HasSuffix(strings.ToLower(sourceURL.Path), ".json")
	}

	stats := ThreatFeedStats{}
	set := make(map[string]struct{})
	if isJSON {
		if err := CollectJSONThreatEntries(bytes.NewReader(raw), maxEntries, policy, set, &stats); err != nil {
			return nil, err
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		sc.Buffer(make([]byte, 4096), 64*1024)
		for sc.Scan() {
			value, kind := ClassifyThreatLine(sc.Text(), policy)
			switch kind {
			case ThreatLineAccepted:
				stats.Candidates++
				stats.Accepted++
				set[value] = struct{}{}
			case ThreatLineMalformed:
				stats.Candidates++
				stats.Malformed++
			case ThreatLineFiltered:
				stats.Candidates++
				stats.Filtered++
			}
			if len(set) >= maxEntries {
				break
			}
		}
		if err := sc.Err(); err != nil {
			return nil, NewTransientError("feed stream read failed", err)
		}
	}
	return FinalizeThreatFeed(set, stats, policy)
}

// FinalizeThreatFeed applies the validation policy to a completed download. A
// feed that is corrupt beyond the configured malformed threshold, or that
// yields fewer valid entries than the configured ratio, is rejected so the
// active last-known-good generation is preserved.
func FinalizeThreatFeed(set map[string]struct{}, stats ThreatFeedStats, policy settings.ThreatIntelValidationSettings) ([]string, error) {
	if stats.Candidates == 0 {
		return nil, nil
	}
	if stats.Malformed*1000 > policy.MalformedEntryPermille*stats.Candidates {
		return nil, NewThreatIntelValidationException(
			fmt.Sprintf("feed integrity failure: %d of %d entries are malformed (%d per mille, limit %d)",
				stats.Malformed, stats.Candidates, stats.malformedPermille(), policy.MalformedEntryPermille), nil)
	}
	if stats.acceptedPermille() < policy.MinimumValidEntryPermille {
		return nil, NewThreatIntelValidationException(
			fmt.Sprintf("feed validity failure: only %d per mille of entries were usable (minimum %d)",
				stats.acceptedPermille(), policy.MinimumValidEntryPermille), nil)
	}
	items := make([]string, 0, len(set))
	for item := range set {
		items = append(items, item)
	}
	sort.Strings(items)
	return items, nil
}
