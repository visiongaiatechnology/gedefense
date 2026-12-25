// STATUS: DIAMANT VGT SUPREME
package sensors

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Typed Airlock Error Hierarchy (Section 1.5.A Compliance)
type AirlockException struct {
	Message string
	Err     error
}

func (e *AirlockException) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *AirlockException) Unwrap() error { return e.Err }

type AirlockValidationException struct{ AirlockException }
type AirlockSecurityException struct{ AirlockException }
type AirlockStorageException struct{ AirlockException }

// AirlockBoundaryException marks a refusal because the inspected path left the
// configured staging root or resolved through a symbolic link. The API layer maps
// it to 403 Forbidden and records an event: this is not "the object was scanned
// and found clean", it is "the object was never looked at because the request
// tried to escape the jail".
type AirlockBoundaryException struct{ AirlockException }

func NewAirlockValidationException(msg string, err error) *AirlockValidationException {
	return &AirlockValidationException{AirlockException{Message: msg, Err: err}}
}

func NewAirlockBoundaryException(msg string, err error) *AirlockBoundaryException {
	return &AirlockBoundaryException{AirlockException{Message: msg, Err: err}}
}

func NewAirlockSecurityException(msg string, err error) *AirlockSecurityException {
	return &AirlockSecurityException{AirlockException{Message: msg, Err: err}}
}

func NewAirlockStorageException(msg string, err error) *AirlockStorageException {
	return &AirlockStorageException{AirlockException{Message: msg, Err: err}}
}

// Magic Byte Signatures
var (
	magicPNG     = []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	magicJPEG    = []byte{0xFF, 0xD8, 0xFF}
	magicGIF87   = []byte("GIF87a")
	magicGIF89   = []byte("GIF89a")
	magicPDF     = []byte("%PDF-")
	magicZIP     = []byte{0x50, 0x4B, 0x03, 0x04}
	magicELF     = []byte{0x7F, 'E', 'L', 'F'}
	magicShebang = []byte("#!")
)

// Dangerous Script Pattern regexes for polyglot detection.
// PHP and ASP/JSP tags require an explicit tag marker (`<?php`, `<?=...?>`, or
// `<%...%>` with printable script text) instead of bare 2-byte `<?`/`<%`, which
// appear ~15 times per MiB inside legitimate compressed PDF/image/ZIP streams as
// well as standard `<?xpacket` XMP metadata.
var dangerousPolyglotPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<\?(?:php\b|=[\x20-\x7e\t\r\n]{1,512}(?:\?>|\(|;|$))`),
	regexp.MustCompile(`<%[=@!]?[\x20-\x7e\t\r\n]{1,512}%>`),
	regexp.MustCompile(`(?i)<script\b`),
	regexp.MustCompile(`(?i)\b(?:eval|exec|passthru|system|shell_exec|popen|proc_open)\s*\(`),
	regexp.MustCompile(`(?i)\bbase64_decode\s*\(`),
	regexp.MustCompile(`(?i)/bin/(?:ba|da|z|k)?sh\b`),
}

var svgDangerousAttrs = regexp.MustCompile(`(?i)\bon[a-z]+\s*=`)
var svgJavascriptURI = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*["']?\s*(?:javascript|data:text/html|vbscript):`)
var svgXXEEntity = regexp.MustCompile(`(?i)<!(?:ENTITY|DOCTYPE|ELEMENT|ATTLIST)\b`)

// Active-content signatures required by F-11 / CHAIN-010. The historical
// polyglot set only covered server-side script openers, so an env-shebang,
// an HTML event handler or a SMIL/data-URI SVG upload was reported clean.
var (
	htmlActiveContentPattern = regexp.MustCompile(`(?i)<\s*(?:script|iframe|object|embed|svg|math)\b|\bjavascript\s*:|\bdata\s*:\s*(?:text/html|application/xhtml\+xml)`)
	svgActiveElementPattern  = regexp.MustCompile(`(?i)<\s*(?:animate|animateMotion|animateTransform|set|discard)\b|\battributeName\s*=|\bonbegin\s*=|\bbegin\s*=`)
	svgDataURIPattern        = regexp.MustCompile(`(?i)(?:href|xlink:href|src)\s*=\s*["']?\s*data\s*:\s*(?:image/svg\+xml|text/html|application/xhtml\+xml)`)
	svgForeignObjectPattern  = regexp.MustCompile(`(?i)<\s*foreignObject\b`)
	svgNamespacePattern      = regexp.MustCompile(`(?i)xmlns\s*=\s*["']http://www.w3.org/2000/svg["']|<svg\b`)
	// svgDataURIMarkerPattern is the ASCII case-insensitive twin of the historical
	// bytes.Contains(bytes.ToLower(...), "data:image/svg+xml") check. A regexp
	// avoids allocating a lower-cased copy of every scan window.
	svgDataURIMarkerPattern = regexp.MustCompile(`(?i)data:image/svg\+xml`)
)

// declaredMediaTypes maps a declared extension to its expected media type.
// Extensions that cannot be represented by magic bytes (text/*) are not listed
// and therefore never produce a false MIME mismatch.
var declaredMediaTypes = map[string]string{
	".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif",
	".webp": "image/webp", ".pdf": "application/pdf", ".zip": "application/zip",
}

// scriptCapableExtensions are file classes a web server may execute or render as
// active content. They are escalated according to the existing executable
// upload policy (reject => refused, report => visible finding).
//
// The list is enforced for every inspected object, not only inside the SVG
// branch: a control that only ran for one declared extension reported a clean
// .php/.jsp/.js upload whenever its bytes carried no obvious polyglot marker.
var scriptCapableExtensions = map[string]struct{}{
	".php": {}, ".phtml": {}, ".php3": {}, ".php4": {}, ".php5": {}, ".phar": {},
	".cgi": {}, ".pl": {}, ".py": {}, ".rb": {}, ".sh": {}, ".bash": {}, ".lua": {},
	".html": {}, ".htm": {}, ".xhtml": {}, ".shtml": {}, ".svg": {},
	".jsp": {}, ".jspx": {}, ".asp": {}, ".aspx": {}, ".cshtml": {},
	".js": {}, ".mjs": {}, ".cjs": {}, ".wasm": {},
}

// Scan bounds for the content inspection.
//
// The historical implementation read one 64 KiB sample and evaluated every
// pattern against it, so a payload after byte 65536 was invisible: a clean
// header was enough to pass. The scan now streams the object in bounded chunks
// with a one-chunk overlap, which makes a marker after any offset detectable at
// constant memory cost. A one-chunk overlap keeps a token that spans a chunk
// boundary observable as well.
//
// The budget is a hard, deterministic policy bound: an object larger than
// airlockScanBudgetBytes is refused instead of being scanned only in part. A
// silent partial inspection is worse than a rejection that names its reason,
// because it reports "clean" for bytes that were never looked at.
const (
	airlockInspectHeaderBytes = 1024
	airlockScanChunkBytes     = 64 << 10
	airlockScanOverlapBytes   = 4 << 10
	airlockScanBudgetBytes    = 64 << 20
)

// M1.3: raw HTTP request bodies (POST/PUT, octet-stream or unknown content type)
// are inspected with the same streaming scan as uploaded objects. The marker set
// covers the industry-standard AV test signature plus the generic webshell
// idiom (a superglobal passed straight into an interpreter primitive).
var airlockMalwareMarkerPattern = regexp.MustCompile(`(?i)(?:EICAR-STANDARD-ANTIVIRUS-TEST-FILE|\b(?:eval|assert|system|passthru|exec|shell_exec|popen|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE))`)

const airlockReportOnlyScore = 40

var activeContentMIME = map[string]struct{}{
	"text/html": {}, "image/svg+xml": {}, "application/x-executable": {}, "text/x-shellscript": {},
}

// airlockContentSignals accumulates the independent content classes while the
// bytes are streamed. The evaluation order that assigns the reported threat
// type stays in evaluateInspection; this type only records what was seen.
type airlockContentSignals struct {
	htmlActiveContent bool
	htmlEvent         htmlActiveEventScan
	svgXXE            bool
	svgActiveContent  bool
	svgDataURI        bool
	polyglotIndex     int
	malwareMarker     bool
}

func newAirlockContentSignals() airlockContentSignals {
	return airlockContentSignals{polyglotIndex: -1}
}

// complete reports whether every content class has already been observed, so
// the remaining bytes only need to be read (for the digest) and no longer
// matched.
func (s *airlockContentSignals) complete() bool {
	return s.htmlActiveContent && s.svgXXE && s.svgActiveContent && s.svgDataURI && s.malwareMarker && s.polyglotIndex >= 0
}

func (s *airlockContentSignals) consume(window []byte) {
	s.observeHTMLActiveEventAttributes(window)
	s.consumeWithScratch(window, nil)
}

func (s *airlockContentSignals) consumeWithScratch(window []byte, lowerScratch []byte) []byte {
	if len(window) == 0 {
		return lowerScratch
	}
	lower := asciiLowerTo(lowerScratch, window)
	hasLT := bytes.IndexByte(window, '<') >= 0
	hasEq := bytes.IndexByte(window, '=') >= 0
	hasColon := bytes.IndexByte(window, ':') >= 0
	hasParen := bytes.IndexByte(window, '(') >= 0

	if !s.htmlActiveContent {
		if (hasLT && (bytes.Contains(lower, []byte("cript")) || bytes.Contains(lower, []byte("iframe")) ||
			bytes.Contains(lower, []byte("object")) || bytes.Contains(lower, []byte("embed")) ||
			bytes.Contains(lower, []byte("svg")) || bytes.Contains(lower, []byte("\u017fvg")) ||
			bytes.Contains(lower, []byte("math")))) ||
			(hasColon && ((bytes.Contains(lower, []byte("java")) && bytes.Contains(lower, []byte("cript"))) ||
				bytes.Contains(lower, []byte("data")))) {
			if htmlActiveContentPattern.Match(window) {
				s.htmlActiveContent = true
			}
		}
	}
	if !s.malwareMarker {
		if bytes.Contains(lower, []byte("eicar-standard-antivirus-test-file")) ||
			(hasParen && bytes.Contains(window, []byte("$_"))) {
			if airlockMalwareMarkerPattern.Match(window) {
				s.malwareMarker = true
			}
		}
	}
	if !s.svgXXE && hasLT && bytes.Contains(lower, []byte("<!")) {
		if svgXXEEntity.Match(window) {
			s.svgXXE = true
		}
	}
	if !s.svgActiveContent {
		if (hasLT && (bytes.Contains(lower, []byte("animate")) || bytes.Contains(lower, []byte("set")) ||
			bytes.Contains(window, []byte("\u017fet")) || bytes.Contains(lower, []byte("discard")))) ||
			(hasEq && (bytes.Contains(lower, []byte("attributename")) || bytes.Contains(lower, []byte("begin")))) {
			if svgActiveElementPattern.Match(window) {
				s.svgActiveContent = true
			}
		}
		if !s.svgActiveContent && hasColon && hasEq && bytes.Contains(lower, []byte("data")) &&
			(bytes.Contains(lower, []byte("href")) || bytes.Contains(lower, []byte("src")) || bytes.Contains(window, []byte("\u017frc"))) {
			if svgDataURIPattern.Match(window) {
				s.svgActiveContent = true
			}
		}
		if !s.svgActiveContent && hasLT && bytes.Contains(lower, []byte("foreignobject")) {
			if svgForeignObjectPattern.Match(window) {
				s.svgActiveContent = true
			}
		}
		if !s.svgActiveContent && hasEq && hasWordOnEqualsCandidate(lower) {
			if svgDangerousAttrs.Match(window) {
				s.svgActiveContent = true
			}
		}
		if !s.svgActiveContent && hasColon && hasEq &&
			(bytes.Contains(lower, []byte("href")) || bytes.Contains(lower, []byte("src")) || bytes.Contains(window, []byte("\u017frc"))) &&
			(bytes.Contains(lower, []byte("cript")) || bytes.Contains(lower, []byte("data:text/html"))) {
			if svgJavascriptURI.Match(window) {
				s.svgActiveContent = true
			}
		}
	}
	if !s.svgDataURI {
		if hasColon && bytes.Contains(lower, []byte("data:image/svg+xml")) {
			if svgDataURIMarkerPattern.Match(window) {
				s.svgDataURI = true
			}
		}
		if !s.svgDataURI &&
			(bytes.Contains(lower, []byte("xmlns")) || (hasLT && (bytes.Contains(lower, []byte("<svg")) || bytes.Contains(window, []byte("<\u017fvg"))))) &&
			(bytes.Contains(lower, []byte("animate")) || bytes.Contains(lower, []byte("set")) ||
				bytes.Contains(window, []byte("\u017fet")) || bytes.Contains(lower, []byte("discard")) ||
				bytes.Contains(lower, []byte("attributename")) || bytes.Contains(lower, []byte("begin"))) {
			if svgNamespacePattern.Match(window) && svgActiveElementPattern.Match(window) {
				s.svgDataURI = true
			}
		}
	}
	if s.polyglotIndex < 0 {
		for index, re := range dangerousPolyglotPatterns {
			switch index {
			case 0:
				if !hasLT || (!bytes.Contains(lower, []byte("<?php")) && !bytes.Contains(lower, []byte("<?="))) {
					continue
				}
			case 1:
				if !hasLT || !bytes.Contains(lower, []byte("<%")) || !bytes.Contains(lower, []byte("%>")) {
					continue
				}
			case 2:
				if !hasLT || !bytes.Contains(lower, []byte("cript")) {
					continue
				}
			case 3:
				if !hasParen || (!bytes.Contains(lower, []byte("eval")) && !bytes.Contains(lower, []byte("exec")) &&
					!bytes.Contains(lower, []byte("passthru")) && !bytes.Contains(lower, []byte("pa\u017f")) &&
					!bytes.Contains(lower, []byte("system")) && !bytes.Contains(lower, []byte("\u017fy\u017f")) &&
					!bytes.Contains(lower, []byte("popen")) && !bytes.Contains(lower, []byte("proc_open"))) {
					continue
				}
			case 4:
				if !hasParen || !bytes.Contains(lower, []byte("e64_decode")) {
					continue
				}
			case 5:
				if !bytes.Contains(lower, []byte("/bin/")) {
					continue
				}
			}
			if re.Match(window) {
				s.polyglotIndex = index
				break
			}
		}
	}
	return lower
}

func asciiLowerTo(dst, src []byte) []byte {
	if cap(dst) < len(src) {
		dst = make([]byte, len(src))
	} else {
		dst = dst[:len(src)]
	}
	for i, b := range src {
		if b >= 'A' && b <= 'Z' {
			dst[i] = b + ('a' - 'A')
		} else {
			dst[i] = b
		}
	}
	return dst
}

// hasWordOnEqualsCandidate returns true when lower might contain `\bon[a-z]+\s*=`.
func hasWordOnEqualsCandidate(lower []byte) bool {
	offset := 0
	for {
		rel := bytes.IndexByte(lower[offset:], '=')
		if rel < 0 {
			return false
		}
		eqIdx := offset + rel
		j := eqIdx - 1
		for j >= 0 && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\r' || lower[j] == '\n' || lower[j] == '\f' || lower[j] == '\v') {
			j--
		}
		letters := 0
		for j >= 0 && lower[j] >= 'a' && lower[j] <= 'z' {
			j--
			letters++
		}
		if letters >= 3 && lower[j+1] == 'o' && lower[j+2] == 'n' {
			if j < 0 || !(lower[j] >= '0' && lower[j] <= '9' || lower[j] == '_') {
				return true
			}
		}
		offset = eqIdx + 1
	}
}

// scanAirlockBytes applies the streaming scan to an in-memory object.
func scanAirlockBytes(data []byte, signals *airlockContentSignals) {
	// Event-handler attributes are only active inside a real HTML start tag.
	// Run that context-sensitive pass over the complete object so a handler
	// split across a scan window or padded tag cannot evade it.
	signals.observeHTMLActiveEventAttributes(data)
	var lowerScratch []byte
	for offset := 0; offset < len(data); offset += airlockScanChunkBytes {
		end := offset + airlockScanChunkBytes + airlockScanOverlapBytes
		if end > len(data) {
			end = len(data)
		}
		lowerScratch = signals.consumeWithScratch(data[offset:end], lowerScratch)
		if signals.complete() {
			return
		}
	}
}

// scanAirlockReader applies the same bounded, overlapping scan to a stream. It
// consumes the entire reader even after every class was seen, because the
// caller computes the object digest from the same pass.
func scanAirlockReader(source io.Reader, signals *airlockContentSignals) error {
	chunk := make([]byte, airlockScanChunkBytes)
	carry := make([]byte, 0, airlockScanOverlapBytes)
	window := make([]byte, 0, airlockScanChunkBytes+airlockScanOverlapBytes)
	var lowerScratch []byte
	for {
		n, readErr := io.ReadFull(source, chunk)
		if n > 0 {
			signals.observeHTMLActiveEventAttributes(chunk[:n])
			window = window[:0]
			window = append(window, carry...)
			window = append(window, chunk[:n]...)
			if !signals.complete() {
				lowerScratch = signals.consumeWithScratch(window, lowerScratch)
			}
			if len(window) > airlockScanOverlapBytes {
				carry = append(carry[:0], window[len(window)-airlockScanOverlapBytes:]...)
			} else {
				carry = append(carry[:0], window...)
			}
		}
		if readErr != nil {
			if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
				return nil
			}
			return readErr
		}
	}
}

// airlockJailedRelativePath maps a requested inspection path onto the
// configured inspection root and proves the result stays inside it.
//
// The path is cleaned first, so absolute traversal (root/../etc/hostname) and
// dot-segments cannot name a parent directory. An absolute request must then
// live below the canonical root; a relative request is interpreted relative to
// that root. The returned name is a clean relative name that secguard.OpenBeneath walks
// one component at a time without ever following a symbolic link.
func airlockJailedRelativePath(root, requested string) (string, error) {
	trimmed := strings.TrimSpace(requested)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", NewAirlockBoundaryException("inspection target path is empty or malformed", nil)
	}
	cleaned := filepath.Clean(trimmed)
	var relative string
	if filepath.IsAbs(cleaned) {
		rel, err := filepath.Rel(root, cleaned)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", NewAirlockBoundaryException("inspection target is outside the configured inspection root", nil)
		}
		relative = rel
	} else {
		relative = cleaned
	}
	if relative == "" || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) ||
		filepath.IsAbs(relative) || len(relative) > 2048 {
		return "", NewAirlockBoundaryException("inspection target is outside the configured inspection root", nil)
	}
	for _, component := range strings.Split(relative, string(os.PathSeparator)) {
		if component == "" || component == "." || component == ".." {
			return "", NewAirlockBoundaryException("inspection target contains a non-canonical path component", nil)
		}
	}
	return relative, nil
}

// inspectionRoot resolves the canonical staging/quarantine root that every
// on-disk inspection is bound to. It comes from the administrable airlock
// policy (quarantine_directory) and falls back to the root the inspector was
// constructed with; an unconfigured or non-absolute root is a fail-closed
// condition, never an implicit "current directory".
func (a *AirlockInspector) inspectionRoot(policy airlockPolicy) (string, error) {
	candidate := strings.TrimSpace(policy.quarantineDir)
	if candidate == "" {
		a.mu.RLock()
		candidate = strings.TrimSpace(a.quarantineDir)
		a.mu.RUnlock()
	}
	if candidate == "" {
		return "", NewAirlockValidationException("airlock inspection root is not configured", nil)
	}
	if !filepath.IsAbs(candidate) {
		return "", NewAirlockValidationException("airlock inspection root must be an absolute path", nil)
	}
	// Resolve the root once so the jail anchor is a real directory. The walk
	// below every component still refuses a symbolic link, which keeps the
	// resolution from becoming a trust decision.
	resolved, err := filepath.EvalSymlinks(filepath.Clean(candidate))
	if err != nil {
		return "", NewAirlockStorageException("airlock inspection root is unavailable", err)
	}
	return resolved, nil
}

// activeContentMIME lists detected media types that are never benign when they
// appear under an unrelated extension.
