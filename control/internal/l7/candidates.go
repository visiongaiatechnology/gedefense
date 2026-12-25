// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

func (n *L7Normalizer) addBodyCandidates(cfg config.L7Config, out *NormalizedRequest) error {
	switch {
	case isL7JSONMediaType(out.ContentType):
		return n.addJSONCandidates(cfg, out)
	case out.ContentType == "application/x-www-form-urlencoded":
		return n.addFormCandidates(cfg, out)
	case isL7XMLMediaType(out.ContentType):
		// AP3 (6.4.3): inspect the raw XML document before/independent of any
		// strict parser. A declaration or entity must never be lost because the
		// document is not well-formed after the attacker appends a broken tail.
		// addCandidate already chunks the full XML document into MaxValueBytes windows.
		n.addCandidate(cfg, out, "body.xml.raw", strings.ToValidUTF8(string(out.Body), " "))
		return nil
	case out.ContentType == "multipart/form-data":
		return n.addMultipartCandidates(cfg, out)
	default:
		if strings.HasPrefix(out.ContentType, "text/") || isMostlyText(out.Body) {
			n.addTextChunks(cfg, out, "body.text", out.Body)
		}
		return nil
	}
}

func (n *L7Normalizer) addMultipartCandidates(cfg config.L7Config, out *NormalizedRequest) error {
	values := out.Headers["content-type"]
	if len(values) != 1 {
		return nil
	}
	_, params, err := mime.ParseMediaType(values[0])
	if err != nil || params["boundary"] == "" || len(params["boundary"]) > 200 {
		return fmt.Errorf("%w: malformed multipart content type", settings.ErrL7InvalidRequest)
	}
	reader := multipart.NewReader(bytes.NewReader(out.Body), params["boundary"])
	parts := 0
	for {
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			return nil
		}
		if nextErr != nil {
			return fmt.Errorf("%w: malformed multipart body", settings.ErrL7InvalidRequest)
		}
		parts++
		if parts > cfg.MaxMultipartParts {
			_ = part.Close()
			return fmt.Errorf("%w: multipart part budget exceeded", ErrL7ResourceLimit)
		}
		if part.FileName() != "" {
			n.addCandidate(cfg, out, "body.multipart.filename", strings.ToValidUTF8(part.FileName(), " "))
			_ = part.Close()
			continue
		}
		name := safeLocationKey(part.FormName())
		value, readErr := io.ReadAll(io.LimitReader(part, int64(cfg.MaxBodyBytes)+1))
		_ = part.Close()
		if readErr != nil {
			return fmt.Errorf("%w: multipart field read failed", settings.ErrL7InvalidRequest)
		}
		if len(value) > cfg.MaxBodyBytes {
			return fmt.Errorf("%w: multipart field budget exceeded", ErrL7ResourceLimit)
		}
		if bytes.Contains(value, []byte{0xac, 0xed, 0x00, 0x05}) {
			n.appendCandidate(cfg, out, "body.multipart."+name+".raw", "\xac\xed\x00\x05", 0)
		}
		n.addCandidate(cfg, out, "body.multipart."+name, strings.ToValidUTF8(string(value), " "))
	}
}

func (n *L7Normalizer) addJSONCandidates(cfg config.L7Config, out *NormalizedRequest) error {
	// The token stream exposes values but not object keys. A raw candidate keeps
	// keys such as `$where`/`__proto__` visible to the NoSQL and prototype-
	// pollution rules without a second unbounded parser.
	n.addCandidate(cfg, out, "body.json.raw", strings.ToValidUTF8(string(out.Body), " "))
	decoder := json.NewDecoder(bytes.NewReader(out.Body))
	decoder.UseNumber()
	depth := 0
	values := 0
	tokens := 0
	maxTokens := MaxInt(cfg.MaxFormFields*8, 256)
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("%w: malformed json body", settings.ErrL7InvalidRequest)
		}
		tokens++
		if tokens > maxTokens {
			return fmt.Errorf("%w: json token budget exceeded", ErrL7ResourceLimit)
		}
		switch value := token.(type) {
		case json.Delim:
			switch value {
			case '{', '[':
				depth++
				if depth > cfg.MaxJSONDepth {
					return fmt.Errorf("%w: json depth budget exceeded", ErrL7ResourceLimit)
				}
			case '}', ']':
				depth--
				if depth < 0 {
					return fmt.Errorf("%w: malformed json nesting", settings.ErrL7InvalidRequest)
				}
			}
		case string:
			values++
			if values > cfg.MaxFormFields {
				return fmt.Errorf("%w: json value budget exceeded", ErrL7ResourceLimit)
			}
			n.addCandidate(cfg, out, "body.json", value)
		}
	}
	if depth != 0 {
		return fmt.Errorf("%w: malformed json nesting", settings.ErrL7InvalidRequest)
	}
	return nil
}

func (n *L7Normalizer) addRawFormValueCandidates(cfg config.L7Config, out *NormalizedRequest, raw string) {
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
		split := strings.IndexByte(segment, '=')
		if split < 0 || split+1 >= len(segment) {
			continue
		}
		decoded, err := url.PathUnescape(segment[split+1:])
		if err != nil {
			continue
		}
		if _, ok := decodeTextBase64(decoded, 4096); !ok {
			continue
		}
		n.addCandidate(cfg, out, "body.form.rawvalue", decoded)
	}
}

func (n *L7Normalizer) addFormCandidates(cfg config.L7Config, out *NormalizedRequest) error {
	if len(out.Body) > cfg.MaxBodyBytes {
		return fmt.Errorf("%w: form body exceeds budget", ErrL7ResourceLimit)
	}
	if !l7RawEntryBudgetBytes(out.Body, cfg.MaxFormFields) {
		return fmt.Errorf("%w: form entry budget exceeded", ErrL7ResourceLimit)
	}
	// Base64Flat form values can contain "+"; ParseQuery rewrites it to a space.
	// Keep the raw value as an extra candidate before that form semantics applies.
	n.addRawFormValueCandidates(cfg, out, string(out.Body))
	values, err := url.ParseQuery(string(out.Body))
	if err != nil {
		// Same tolerant separator handling as the query string (M4.3): a
		// semicolon-chained form body is still inspected, while malformed
		// percent-encoding remains an invalid request.
		values, err = parseL7TolerantQuery(string(out.Body), cfg.MaxFormFields)
		if err != nil {
			return err
		}
	}
	if len(values) > cfg.MaxFormFields {
		return fmt.Errorf("%w: form field budget exceeded", ErrL7ResourceLimit)
	}
	if l7FormEntryCount(values, cfg.MaxFormFields) > cfg.MaxFormFields {
		return fmt.Errorf("%w: form entry budget exceeded", ErrL7ResourceLimit)
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := values[key]
		n.addCandidate(cfg, out, "body.form.key", key)
		if len(entries) > 32 {
			return fmt.Errorf("%w: repeated form field budget exceeded", ErrL7ResourceLimit)
		}
		for _, value := range entries {
			n.addCandidate(cfg, out, "body.form."+safeLocationKey(key), value)
		}
	}
	return nil
}

func l7RawEntryBudgetString(raw string, limit int) bool {
	if raw == "" {
		return true
	}
	if limit < 1 {
		return false
	}
	entries := 1
	for i := 0; i < len(raw); i++ {
		if raw[i] != '&' {
			continue
		}
		entries++
		if entries > limit {
			return false
		}
	}
	return true
}

func l7RawEntryBudgetBytes(raw []byte, limit int) bool {
	if len(raw) == 0 {
		return true
	}
	if limit < 1 {
		return false
	}
	entries := 1
	for _, b := range raw {
		if b != '&' {
			continue
		}
		entries++
		if entries > limit {
			return false
		}
	}
	return true
}

func l7FormEntryCount(values url.Values, limit int) int {
	if limit < 1 {
		return 1
	}
	total := 0
	for _, entries := range values {
		if len(entries) > limit-total {
			return limit + 1
		}
		total += len(entries)
	}
	return total
}

func isL7JSONMediaType(contentType string) bool {
	return contentType == "application/json" || contentType == "application/problem+json" || contentType == "application/ld+json" || strings.HasSuffix(contentType, "+json")
}

func isL7XMLMediaType(contentType string) bool {
	return contentType == "application/xml" || contentType == "text/xml" || contentType == "image/svg+xml" || strings.HasSuffix(contentType, "+xml")
}

func (n *L7Normalizer) addCandidate(cfg config.L7Config, out *NormalizedRequest, location, value string) {
	if value == "" {
		return
	}
	if len(out.Candidates) >= cfg.MaxDecodedValues || out.CandidateBytes >= cfg.MaxInspectionBytes {
		out.CandidateBudgetExceeded = true
		return
	}
	value = strings.ToValidUTF8(value, " ")
	if len(value) <= cfg.MaxValueBytes {
		n.addCandidateChunk(cfg, out, location, value)
		return
	}
	const overlap = 256
	for start := 0; start < len(value); {
		if len(out.Candidates) >= cfg.MaxDecodedValues || out.CandidateBytes >= cfg.MaxInspectionBytes {
			out.CandidateBudgetExceeded = true
			return
		}
		chunk := truncateUTF8(value[start:], cfg.MaxValueBytes)
		if chunk == "" {
			out.CandidateBudgetExceeded = true
			return
		}
		n.addCandidateChunk(cfg, out, location, chunk)
		if out.CandidateBudgetExceeded {
			return
		}
		end := start + len(chunk)
		if end >= len(value) {
			return
		}
		next := end - MinInt(overlap, len(chunk)/2)
		for next < len(value) && !utf8.RuneStart(value[next]) {
			next++
		}
		if next <= start {
			next = end
		}
		start = next
	}
}

func (n *L7Normalizer) addCandidateChunk(cfg config.L7Config, out *NormalizedRequest, location, value string) {
	if value == "" {
		return
	}
	if len(out.Candidates) >= cfg.MaxDecodedValues || out.CandidateBytes >= cfg.MaxInspectionBytes {
		out.CandidateBudgetExceeded = true
		return
	}
	value = truncateUTF8(value, cfg.MaxValueBytes)
	if value == "" {
		return
	}
	canonical := value
	for depth := 0; depth < cfg.MaxDecodeDepth; depth++ {
		decoded := canonical
		if strings.IndexByte(decoded, '%') >= 0 {
			if v, err := url.PathUnescape(decoded); err == nil {
				decoded = v
			}
			if v, changed := decodeL7OverlongUTF8(decoded, cfg.MaxValueBytes); changed {
				decoded = v
			}
		} else if strings.IndexByte(decoded, 0xc0) >= 0 || strings.IndexByte(decoded, 0xc1) >= 0 {
			if v, changed := decodeL7OverlongUTF8(decoded, cfg.MaxValueBytes); changed {
				decoded = v
			}
		}
		if strings.Contains(decoded, "&#") {
			if v, changed := decodeL7NumericEntities(decoded, cfg.MaxValueBytes); changed {
				decoded = v
			}
		}
		if strings.IndexByte(decoded, '&') >= 0 {
			decoded = html.UnescapeString(decoded)
		}
		decoded = truncateUTF8(decoded, cfg.MaxValueBytes)
		if decoded == canonical {
			break
		}
		canonical = decoded
	}
	if !n.appendCandidate(cfg, out, location, canonical, 0) {
		return
	}
	// M4.4: bound the expensive recursive expansion per request. A large body is
	// inspected completely in its raw/canonical form, and the tail chunks still
	// receive one shallow decode layer (single base64/hex/URL pass) so an encoded
	// payload at the end of a long parameter is not lost; only the deep BFS is
	// limited. That keeps a 780 KB request well inside the inspection timeout
	// instead of ending in a 503.
	if out.ExpandedChunks >= l7ExpandedChunkBudget {
		n.appendL7ShallowDecodedLayers(cfg, out, location, canonical)
		return
	}
	out.ExpandedChunks++
	// Decode recursion to a fixpoint/budget: every decoded layer is added as a
	// candidate and fed back into the pipeline, so double-base64 and deep URL
	// chains cannot exceed the old single-layer budget (F-10 / CHAIN-008).
	layerLimit := cfg.MaxDecodedValues
	if layerLimit > 256 {
		layerLimit = 256
	}
	layers, truncated := expandL7DecodedLayers(canonical, cfg.MaxDecodeDepth, cfg.MaxValueBytes, layerLimit)
	if truncated {
		out.CandidateBudgetExceeded = true
		return
	}
	for _, layer := range layers {
		if !n.appendCandidate(cfg, out, location+layer.Label, layer.Value, layer.Depth) {
			return
		}
	}
}

// appendL7ShallowDecodedLayers applies one decode layer per transform without
// re-feeding the result into the queue. It bounds the cost of the tail of a very
// large value while still exposing single-layer encoded payloads.
func (n *L7Normalizer) appendL7ShallowDecodedLayers(cfg config.L7Config, out *NormalizedRequest, location, canonical string) {
	if canonical == "" {
		return
	}
	transforms := []struct {
		label string
		apply func(string, int) (string, bool)
	}{
		{".url", func(v string, max int) (string, bool) {
			if strings.IndexByte(v, '%') < 0 {
				return "", false
			}
			decoded, err := url.PathUnescape(v)
			if err != nil || decoded == v {
				return "", false
			}
			return decoded, true
		}},
		{".overlong", func(v string, max int) (string, bool) {
			if strings.IndexByte(v, '%') < 0 && strings.IndexByte(v, 0xc0) < 0 && strings.IndexByte(v, 0xc1) < 0 {
				return "", false
			}
			return decodeL7OverlongUTF8(v, max)
		}},
		{".entities", decodeL7NumericEntities},
		{".query", decodeL7QueryPlus},
		{".shell", func(v string, max int) (string, bool) {
			if !strings.ContainsAny(v, "$'\"/;|&`") {
				return "", false
			}
			return canonicalizeL7Shell(v, max)
		}},
		{".vbs", func(v string, max int) (string, bool) {
			if len(v) < 12 || !strings.ContainsAny(v, "(&\"") {
				return "", false
			}
			return canonicalizeL7VBS(v, max)
		}},
		{".xss", func(v string, max int) (string, bool) {
			if len(v) < 10 || !strings.ContainsAny(v, " \t\r\n\x00") ||
				(!bytesContainsASCIIFold([]byte(v), []byte("java")) && !bytesContainsASCIIFold([]byte(v), []byte("vbscript"))) {
				return "", false
			}
			return compactL7ActiveScheme(v, max)
		}},
		{".sql", func(v string, max int) (string, bool) {
			if !l7NeedsSQLCanonicalization(v) {
				return "", false
			}
			return canonicalizeL7SQL(v, max)
		}},
		{".base64", func(v string, max int) (string, bool) {
			if !l7LooksLikeBase64Token(v) {
				return "", false
			}
			return decodeTextBase64(v, max)
		}},
		{".hex", func(v string, max int) (string, bool) {
			if !l7LooksLikeHexToken(v) {
				return "", false
			}
			return decodeTextHex(v, max)
		}},
	}
	for _, transform := range transforms {
		decoded, ok := transform.apply(canonical, cfg.MaxValueBytes)
		if !ok || decoded == canonical {
			continue
		}
		decoded = truncateUTF8(decoded, cfg.MaxValueBytes)
		if len(decoded) < 4 || !utf8.ValidString(decoded) || !isMostlyText([]byte(decoded)) {
			continue
		}
		if !n.appendCandidate(cfg, out, location+transform.label, decoded, 1) {
			return
		}
	}
}

func (n *L7Normalizer) appendCandidate(cfg config.L7Config, out *NormalizedRequest, location, value string, depth int) bool {
	if value == "" {
		return false
	}
	if len(out.Candidates) >= cfg.MaxDecodedValues {
		out.CandidateBudgetExceeded = true
		return false
	}
	value = truncateUTF8(value, cfg.MaxValueBytes)
	if value == "" {
		return false
	}
	remaining := cfg.MaxInspectionBytes - out.CandidateBytes
	if remaining < len(value) {
		out.CandidateBudgetExceeded = true
		return false
	}
	out.Candidates = append(out.Candidates, l7Candidate{Location: location, Value: value, Depth: depth})
	out.CandidateBytes += len(value)
	return true
}
