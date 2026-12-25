// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// Query-string candidate construction, split from l7_candidates.go to keep the
// normalizer within the per-file budget. The entry points and budgets are
// unchanged.

func (n *L7Normalizer) addQueryCandidates(cfg config.L7Config, out *NormalizedRequest, raw string) error {
	if !l7RawEntryBudgetString(raw, cfg.MaxFormFields) {
		return fmt.Errorf("%w: query entry budget exceeded", ErrL7ResourceLimit)
	}
	// AP2 (6.4.3): preserve raw key/value segments before ParseQuery turns "+"
	// into a space. Base64 payloads in the corpus legitimately contain "+" and
	// "=" padding; only the raw segment can still decode them.
	n.addRawQueryValueCandidates(cfg, out, raw)
	values, err := url.ParseQuery(raw)
	tolerant := false
	if err != nil {
		// M4.3: Go rejects `;` as a separator (Hardened by the net/url change since
		// Go 1.17). An exploit chain such as `?cmd=;cat /etc/passwd#` must still be
		// inspected per parameter/value boundary instead of becoming an unscanned
		// 400. Only the separator handling is relaxed: malformed percent-encoding
		// and NUL bytes stay invalid requests.
		values, err = parseL7TolerantQuery(raw, cfg.MaxFormFields)
		if err != nil {
			return err
		}
		tolerant = true
	}
	if tolerant {
		// The whole semicolon-chained query is one attacker-controlled string; keep
		// it as its own candidate so shell-chain rules see the separator together
		// with the decoded command.
		if decoded, decodeErr := url.QueryUnescape(raw); decodeErr == nil {
			n.addCandidate(cfg, out, "query.chain", decoded)
		}
	}
	if len(values) > cfg.MaxFormFields {
		return fmt.Errorf("%w: query field budget exceeded", ErrL7ResourceLimit)
	}
	if l7FormEntryCount(values, cfg.MaxFormFields) > cfg.MaxFormFields {
		return fmt.Errorf("%w: query entry budget exceeded", ErrL7ResourceLimit)
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := values[key]
		n.addCandidate(cfg, out, "query.key", key)
		if len(entries) > 32 {
			return fmt.Errorf("%w: repeated query field budget exceeded", ErrL7ResourceLimit)
		}
		for _, value := range entries {
			n.addCandidate(cfg, out, "query."+safeLocationKey(key), value)
		}
	}
	return nil
}

// addRawQueryValueCandidates preserves the exact value bytes before form
// decoding rewrites "+" to a space. It is bounded by the configured field count
// and adds only the path-unescaped value, so a query such as `x=YWJj+ZGVm` keeps
// the Base64 alphabet visible while malformed values remain a later parse error.
func (n *L7Normalizer) addRawQueryValueCandidates(cfg config.L7Config, out *NormalizedRequest, raw string) {
	if raw == "" || cfg.MaxFormFields < 1 {
		return
	}
	entries := 0
	for len(raw) > 0 && entries < cfg.MaxFormFields {
		end := strings.IndexAny(raw, "&;")
		segment := raw
		if end >= 0 {
			segment = raw[:end]
			raw = raw[end+1:]
		} else {
			raw = ""
		}
		if segment == "" {
			continue
		}
		entries++
		_, value := segment, ""
		if split := strings.IndexByte(segment, '='); split >= 0 {
			value = segment[split+1:]
		}
		if value == "" {
			continue
		}
		decoded, err := url.PathUnescape(value)
		if err != nil {
			continue
		}
		// A raw query value is only useful when QueryUnescape's "+" -> space
		// rewrite would have corrupted a real Base64 candidate. Ordinary prose and
		// already-decoded form values are covered by the parsed candidates.
		if _, ok := decodeTextBase64(decoded, 4096); !ok {
			continue
		}
		n.addCandidate(cfg, out, "query.rawvalue", decoded)
	}
}

// parseL7TolerantQuery splits a raw key/value string on both `&` and `;` and
// decodes each side with the standard form decoding. It is only used when the
// strict parser fails; its purpose is to keep `;`-chained parameters visible to
// the detectors without weakening the encoding validation.
func parseL7TolerantQuery(raw string, limit int) (url.Values, error) {
	if limit < 1 {
		return nil, fmt.Errorf("%w: query field budget exceeded", ErrL7ResourceLimit)
	}
	values := make(url.Values)
	entries := 0
	for len(raw) > 0 && entries <= limit {
		end := strings.IndexAny(raw, "&;")
		segment := raw
		if end >= 0 {
			segment = raw[:end]
			raw = raw[end+1:]
		} else {
			raw = ""
		}
		if segment == "" {
			continue
		}
		entries++
		if entries > limit {
			return nil, fmt.Errorf("%w: query entry budget exceeded", ErrL7ResourceLimit)
		}
		keyText, valueText := segment, ""
		if split := strings.IndexByte(segment, '='); split >= 0 {
			keyText, valueText = segment[:split], segment[split+1:]
		}
		key, err := url.QueryUnescape(keyText)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed query encoding", settings.ErrL7InvalidRequest)
		}
		value, err := url.QueryUnescape(valueText)
		if err != nil {
			return nil, fmt.Errorf("%w: malformed query encoding", settings.ErrL7InvalidRequest)
		}
		if strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return nil, fmt.Errorf("%w: rejected NUL in query encoding", settings.ErrL7InvalidRequest)
		}
		values[key] = append(values[key], value)
	}
	return values, nil
}
