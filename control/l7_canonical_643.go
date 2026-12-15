// STATUS: DIAMANT VGT SUPREME
package main

// AP2 (6.4.3): bounded canonicalisation transforms for evasions that are
// observed in the GoTestWAF corpus. Every function returns a replacement plus
// a "changed" flag and never allocates more than maxBytes of output. The
// transforms are additional candidates; detectors still see the raw value, so a
// transform can only add evidence, never suppress a finding.

import (
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

func l7HexNibble(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	default:
		return 0, false
	}
}

// decodeL7OverlongUTF8 maps the three overlong UTF-8 encodings commonly used
// to hide "." "/" and "\" before a traversal check. Both the percent-encoded
// form and the already-decoded bytes are handled; the transform refuses to grow
// the value beyond the caller's budget.
func decodeL7OverlongUTF8(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(value) < 2 {
		return "", false
	}
	var builder strings.Builder
	builder.Grow(minInt(len(value), maxBytes))
	changed := false
	for index := 0; index < len(value); {
		replacement := byte(0)
		consumed := 0
		if index+5 < len(value) && value[index] == '%' && value[index+3] == '%' {
			hi, ok1 := l7HexNibble(value[index+1])
			lo, ok2 := l7HexNibble(value[index+2])
			hi2, ok3 := l7HexNibble(value[index+4])
			lo2, ok4 := l7HexNibble(value[index+5])
			if ok1 && ok2 && ok3 && ok4 {
				first, second := hi<<4|lo, hi2<<4|lo2
				switch {
				case first == 0xc0 && second == 0xae:
					replacement, consumed = '.', 6
				case first == 0xc0 && second == 0xaf:
					replacement, consumed = '/', 6
				case first == 0xc1 && second == 0x9c:
					replacement, consumed = '\\', 6
				}
			}
		} else if index+1 < len(value) {
			switch {
			case value[index] == 0xc0 && value[index+1] == 0xae:
				replacement, consumed = '.', 2
			case value[index] == 0xc0 && value[index+1] == 0xaf:
				replacement, consumed = '/', 2
			case value[index] == 0xc1 && value[index+1] == 0x9c:
				replacement, consumed = '\\', 2
			}
		}
		if consumed > 0 {
			if builder.Len()+1 > maxBytes {
				break
			}
			builder.WriteByte(replacement)
			index += consumed
			changed = true
			continue
		}
		if builder.Len()+1 > maxBytes {
			break
		}
		builder.WriteByte(value[index])
		index++
	}
	if !changed {
		return "", false
	}
	return builder.String(), true
}

// decodeL7NumericEntities resolves HTML numeric character references with or
// without the trailing semicolon (`&#X41`, `&#x41;`, `&#65`). Named entities are
// handled by html.UnescapeString in the surrounding pipeline. Invalid code
// points and NUL are left unchanged.
func decodeL7NumericEntities(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || !strings.Contains(value, "&#") {
		return "", false
	}
	var builder strings.Builder
	builder.Grow(minInt(len(value), maxBytes))
	changed := false
	for index := 0; index < len(value); {
		if index+2 < len(value) && value[index] == '&' && value[index+1] == '#' {
			position := index + 2
			base := 10
			if position < len(value) && (value[position] == 'x' || value[position] == 'X') {
				base = 16
				position++
			}
			start := position
			for position < len(value) {
				digit, ok := l7HexNibble(value[position])
				if !ok || (base == 10 && digit > 9) {
					break
				}
				position++
			}
			if position > start && position-start <= 8 {
				parsed, err := strconv.ParseUint(value[start:position], base, 32)
				if err == nil && parsed != 0 && parsed <= utf8.MaxRune && !(parsed >= 0xd800 && parsed <= 0xdfff) {
					if position < len(value) && value[position] == ';' {
						position++
					}
					r := rune(parsed)
					size := utf8.RuneLen(r)
					if size > 0 && builder.Len()+size <= maxBytes {
						builder.WriteRune(r)
						index = position
						changed = true
						continue
					}
				}
			}
		}
		if builder.Len()+1 > maxBytes {
			break
		}
		builder.WriteByte(value[index])
		index++
	}
	if !changed {
		return "", false
	}
	return builder.String(), true
}

// canonicalizeL7Shell folds the shell token-separation evasions that do not
// change the executed command: `$IFS` variants become spaces and quotes inside a
// command-shaped value are removed. The result is an additional candidate only.
func canonicalizeL7Shell(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || value == "" {
		return "", false
	}
	lower := strings.ToLower(value)
	if !strings.ContainsAny(value, "$'\"/;|&`") {
		return "", false
	}
	commandShape := strings.Contains(lower, "cat ") || strings.Contains(lower, "wget ") ||
		strings.Contains(lower, "curl ") || strings.Contains(lower, "sh ") ||
		strings.Contains(lower, "/etc/") || strings.Contains(lower, "passwd")
	if !commandShape {
		return "", false
	}
	replaced := strings.NewReplacer("${IFS}", " ", "$IFS$9", " ", "$IFS", " ", "'", "", "\"", "").Replace(value)
	replaced = strings.TrimSpace(replaced)
	if replaced == value || replaced == "" || len(replaced) > maxBytes {
		return "", false
	}
	return replaced, true
}

// decodeL7QueryPlus resolves form/query escaping for candidates that were not
// already parsed as a query value (multipart fields, headers and path segments
// that a producer URL-encoded as a whole). It is an extra candidate; Base64
// payloads keep their raw "+" sibling candidate as well.
func decodeL7QueryPlus(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || !strings.ContainsAny(value, "+%") {
		return "", false
	}
	lower := strings.ToLower(value)
	// Only apply this second decoding pass to values that already carry an
	// executable/attack delimiter. Applying it to ordinary URL-encoded prose
	// creates a composed multi-layer signal from a benign title (the exact
	// false-positive shape this release fixes).
	if !strings.ContainsAny(value, "|;<>`$") &&
		!strings.Contains(lower, "getent") && !strings.Contains(lower, "set /a") &&
		!strings.Contains(lower, "iframe") && !(strings.Contains(lower, `"&"`) && strings.Contains(lower, "cute")) {
		return "", false
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil || decoded == value || decoded == "" || len(decoded) > maxBytes {
		return "", false
	}
	return decoded, true
}

// canonicalizeL7VBS removes the quote/ampersand concatenation used by VBScript
// droppers once the value already contains an execute-shaped gadget. It is not a
// general quote stripper and cannot match benign prose on its own.
func canonicalizeL7VBS(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(value) < 12 {
		return "", false
	}
	lower := strings.ToLower(value)
	if !strings.Contains(lower, "execute") && !strings.Contains(lower, "wscript") &&
		!strings.Contains(lower, "chr(") && !(strings.Contains(lower, `"&"`) && strings.Contains(lower, "cute")) {
		return "", false
	}
	replaced := strings.NewReplacer("\"&\"", "", "\" & \"", "", "\"", "", "&", "").Replace(value)
	if replaced == value || replaced == "" || len(replaced) > maxBytes {
		return "", false
	}
	return replaced, true
}

// compactL7ActiveScheme removes whitespace and control characters from a value
// that already contains a javascript/vbscript scheme (possibly split across
// those characters). It never creates a scheme from unrelated text.
func compactL7ActiveScheme(value string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(value) < 10 {
		return "", false
	}
	lower := strings.ToLower(value)
	if !strings.Contains(lower, "java") && !strings.Contains(lower, "vbscript") {
		return "", false
	}
	var builder strings.Builder
	builder.Grow(minInt(len(value), maxBytes))
	changed := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character == ' ' || character == '\t' || character == '\r' || character == '\n' || character == 0 {
			changed = true
			continue
		}
		if builder.Len()+1 > maxBytes {
			break
		}
		builder.WriteByte(character)
	}
	if !changed {
		return "", false
	}
	compact := builder.String()
	compactLower := strings.ToLower(compact)
	if !strings.Contains(compactLower, "javascript") && !strings.Contains(compactLower, "vbscript") {
		return "", false
	}
	return compact, true
}
