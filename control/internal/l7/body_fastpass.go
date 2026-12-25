// STATUS: DIAMANT VGT SUPREME
package l7

// M4.4: the large-body fast pass.
//
// A 780 KB body used to be cut into 16 KiB text chunks and each chunk was pushed
// through the full recursive decode expansion. Under the inline timeout that
// exceeded RequestTimeoutMillis and surfaced as a 503, i.e. an unscanned body.
//
// The fast pass scans the raw body directly (bounded chunks, no decode
// expansion) with the same read-only pattern rules and a small malware-marker
// scan. When the raw payload already crosses the block threshold the request is
// answered immediately (403, or 429 for a pure rate-limit decision). A benign
// large body simply falls through to the normal, budget-bounded pipeline, so
// nothing is silently skipped and no timeout is manufactured.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	// l7FastPassMinBodyBytes is the body size above which the raw fast pass runs.
	l7FastPassMinBodyBytes = 64 << 10
	// l7FastPassChunkBytes / l7FastPassOverlap bound one raw scan window.
	l7FastPassChunkBytes = 16 << 10
	l7FastPassOverlap    = 512
	// l7ExpandedChunkBudget bounds how many candidate chunks per request may run
	// the full recursive decode expansion. Everything after that is inspected in
	// its raw/canonical form, which keeps a large request deterministic.
	l7ExpandedChunkBudget = 8
)

// l7MalwareMarkers are well-known AV-test object markers. They are not
// benchmark payloads: the EICAR marker is the industry-standard test signature
// for "the scanner sees file content at all".
var l7MalwareMarkers = [][]byte{
	[]byte("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"),
}

// l7LargeBodyFastPath answers a clearly malicious large raw body without the
// recursive decode pipeline. It returns handled=false when it cannot prove a
// block (the caller then runs the normal bounded inspection).
//
// For valid multipart/form-data requests, WAF text pattern rules inspect only
// non-file fields, filenames, and out-of-part framing bytes (preamble/epilogue),
// never raw binary file uploads (part.FileName() != ""). Uploaded files continue
// through malware-marker scanning and the normal l7UploadDetector + Airlock path.
func (e *L7Engine) l7LargeBodyFastPath(req L7InspectionRequest, body []byte, snapshot *l7RuntimeSnapshot) (L7InspectionResponse, bool) {
	if len(body) < l7FastPassMinBodyBytes || snapshot == nil || len(body) > snapshot.cfg.MaxBodyBytes {
		return L7InspectionResponse{}, false
	}
	if !e.releaseGateAllowsBlock() || snapshot.cfg.Mode != "block" {
		return L7InspectionResponse{}, false
	}
	// The fast path still only applies a decision it can name: request identity
	// must be structurally valid, otherwise the normal validator owns the error.
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if !isHTTPToken(method, 32) {
		return L7InspectionResponse{}, false
	}
	host, err := settings.NormalizeL7Host(req.Host)
	if err != nil {
		return L7InspectionResponse{}, false
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" || len(uri) > snapshot.cfg.MaxURIBytes || !strings.HasPrefix(uri, "/") {
		return L7InspectionResponse{}, false
	}
	parsed, err := url.ParseRequestURI(uri)
	if err != nil || parsed.IsAbs() {
		return L7InspectionResponse{}, false
	}
	remoteIP := net.ParseIP(strings.TrimSpace(req.RemoteIP))
	if remoteIP == nil {
		return L7InspectionResponse{}, false
	}

	findings := l7FastPathBodyFindings(req.Headers, body, snapshot.cfg)
	if len(findings) == 0 {
		return L7InspectionResponse{}, false
	}
	_, blockable := snapshot.applyRuleOverrides(findings)
	blockableScoped := make([]L7Finding, 0, len(blockable))
	for _, finding := range blockable {
		if snapshot.blockEligible(finding.RuleID) {
			blockableScoped = append(blockableScoped, finding)
		}
	}
	blockScore, confidence, unique := AggregateFindings(blockableScoped)
	if len(unique) == 0 || blockScore < snapshot.cfg.BlockScore {
		// Below the block threshold: the normal pipeline owns scoring/metrics.
		return L7InspectionResponse{}, false
	}

	requestID, idOK := validL7RequestID(req.RequestID)
	if !idOK {
		requestID, err = newL7RequestID()
		if err != nil {
			return L7InspectionResponse{}, false
		}
	}
	digest := sha256.Sum256(body)
	response := L7InspectionResponse{
		RequestID: requestID, Decision: "block", Enforced: true,
		Score: blockScore, Confidence: confidence, Reason: "request blocked by L7 large-body fast pass",
		BodySHA256: hex.EncodeToString(digest[:]), Findings: unique,
	}
	if l7OnlyRateLimitFindings(blockableScoped) {
		response.RateLimit = true
		response.Reason = "request rate limit exceeded"
		response.RetryAfterSeconds = l7RateLimitRetryAfterSeconds
	}
	// Evidence: the normalised projection is deliberately minimal (body digest and
	// request identity only) because the body decision was made on raw bytes.
	normalized := NormalizedRequest{
		RequestID: requestID, Method: method, Scheme: "https", Host: host,
		Path: parsed.EscapedPath(), RemoteIP: remoteIP.String(), BodySHA256: response.BodySHA256,
		ServerPID: req.ServerPID, ServerProcess: safeProcessName(req.ServerProcess),
	}
	if e.xdr != nil {
		e.xdr.RecordL7Inspection(normalized, response)
	}
	e.notifyHTTPBlock(normalized, response)
	return response, true
}

// l7FastPassMarkers are generic attack-class literals. They are only a prefilter:
// if none is present, no direct (non-encoded) payload of the covered classes can
// be present either, so the raw pass can return immediately. When a marker is
// present the regex rules run only on a small window around it, which keeps the
// pass cheap even for a 2 MiB body.
var l7FastPassMarkers = []string{
	"<?php", "<?=", "<script", "onerror=", "onload=", "onfocus=", "javascript:",
	"union select", "/**/", " or 1=1", " or '1'='1", "information_schema", "group_concat(",
	"sleep(", "benchmark(", "pg_sleep(", "waitfor delay", "etc/passwd", "/proc/self/",
	"../", "..\\", ";cat ", "|sh", "&&", "$(", "`", "jndi:", "<!doctype", "<!entity",
	"php://", "phar://", "data:text/html", "os.system(", "cmd.exe", "powershell",
	"eicar-standard",
}

// l7FastPassDetector is a process-wide singleton: the regex set is immutable
// after construction, and compiling it per request was a CPU-DoS amplifier on
// large bodies (FIND-009).
var (
	l7FastPassDetectorOnce sync.Once
	l7FastPassDetector     *l7PatternDetector
	l7FastPassDetectorErr  error
)

func l7SharedFastPassDetector() (*l7PatternDetector, error) {
	l7FastPassDetectorOnce.Do(func() {
		l7FastPassDetector, l7FastPassDetectorErr = newL7PatternDetector()
	})
	return l7FastPassDetector, l7FastPassDetectorErr
}

// l7RawBodyFindings scans a large body in bounded raw windows. It deliberately
// performs no decode expansion: the fast pass exists to catch direct payloads
// quickly, not to replace the normal pipeline.
func l7RawBodyFindings(body []byte) []L7Finding {
	const (
		maxWindowsPerMarker = 4
		maxTotalWindows     = 64
	)
	findings := make([]L7Finding, 0, 8)
	seen := make(map[string]struct{}, 8)
	if len(body) >= 4 && bytes.Contains(body, []byte{0xac, 0xed, 0x00, 0x05}) {
		seen["L7.DESERIALIZE.JAVA"] = struct{}{}
		findings = append(findings, newL7Finding("L7.DESERIALIZE.JAVA", "deserialization", "high", 95, 95, "body.fastpass", "java-serialized-object", "Java serialized-object marker detected"))
	}
	// Work exclusively on the case-folded copy: strings.ToLower may change the
	// byte length for non-ASCII input (U+0130 etc.), so indices from `lower` must
	// never be used to slice `body` (FIND-009 remote panic).
	lower := strings.ToLower(string(body))
	windows := make([][2]int, 0, 32)
	for _, marker := range l7FastPassMarkers {
		start := 0
		for markerHits := 0; markerHits < maxWindowsPerMarker && len(windows) < maxTotalWindows; markerHits++ {
			index := strings.Index(lower[start:], marker)
			if index < 0 {
				break
			}
			index += start
			begin := index - l7FastPassOverlap
			if begin < 0 {
				begin = 0
			}
			end := index + len(marker) + l7FastPassOverlap
			if end > len(lower) {
				end = len(lower)
			}
			if begin < 0 {
				begin = 0
			}
			if begin > end {
				begin = end
			}
			windows = append(windows, [2]int{begin, end})
			start = index + len(marker)
		}
	}
	if len(windows) > 0 {
		detector, err := l7SharedFastPassDetector()
		if err == nil {
			for _, window := range windows {
				chunk := strings.ToValidUTF8(lower[window[0]:window[1]], " ")
				for _, rule := range detector.rules {
					if _, exists := seen[rule.id]; exists {
						continue
					}
					if !l7PrefilterMatches(rule.id, chunk) {
						continue
					}
					if !l7SQLRuleGuarded(rule.category, chunk) {
						continue
					}
					if !rule.re.MatchString(chunk) {
						continue
					}
					seen[rule.id] = struct{}{}
					findings = append(findings, newL7Finding(rule.id, rule.category, rule.severity, rule.score, rule.confidence, "body.fastpass", chunk, rule.summary))
				}
				if len(findings) >= 8 {
					break
				}
			}
		}
	}
	for _, marker := range l7MalwareMarkers {
		if !strings.Contains(lower, strings.ToLower(string(marker))) {
			continue
		}
		if _, exists := seen["L7.MALWARE.EICAR"]; !exists {
			seen["L7.MALWARE.EICAR"] = struct{}{}
			findings = append(findings, newL7Finding("L7.MALWARE.EICAR", "malware", "critical", 110, 99, "body.fastpass", "malware-marker", "Well-known antivirus test/malware marker detected in the request body"))
		}
	}
	return findings
}

func l7FastPathBodyFindings(headers []L7Header, body []byte, cfg config.L7Config) []L7Finding {
	ctValue, ctCount := l7HeaderValuesByName(headers, "content-type")
	if ctCount != 1 {
		return l7RawBodyFindings(body)
	}
	mediaType, params, err := mime.ParseMediaType(ctValue)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return l7RawBodyFindings(body)
	}
	return l7MultipartFastPathFindings(body, params["boundary"], cfg)
}

func l7HeaderValuesByName(headers []L7Header, name string) (string, int) {
	var first string
	count := 0
	for _, h := range headers {
		if strings.EqualFold(strings.TrimSpace(h.Name), name) {
			if count == 0 {
				first = h.Value
			}
			count++
		}
	}
	return first, count
}

// l7MultipartFastPathFindings prevents binary file uploads (e.g. compressed PDFs)
// from matching text WAF regexes in the raw fast pass while preserving fast-pass
// protection for large non-file form fields, preamble/epilogue smuggling, broken
// multipart framing, and uploaded malware markers.
func l7MultipartFastPathFindings(body []byte, boundary string, cfg config.L7Config) []L7Finding {
	if boundary == "" || len(boundary) > 200 {
		return l7RawBodyFindings(body)
	}
	firstBoundary := []byte("--" + boundary)
	firstIdx := bytes.Index(body, firstBoundary)
	if firstIdx < 0 {
		return l7RawBodyFindings(body)
	}

	var nonFileBuf bytes.Buffer
	if firstIdx > 0 {
		preambleLen := firstIdx
		if preambleLen > cfg.MaxBodyBytes {
			preambleLen = cfg.MaxBodyBytes
		}
		nonFileBuf.Write(body[:preambleLen])
		nonFileBuf.WriteByte('\n')
	}

	maxParts := cfg.MaxMultipartParts
	if maxParts <= 0 {
		maxParts = 64
	}
	maxTextBytes := cfg.MaxBodyBytes
	if maxTextBytes <= 0 {
		maxTextBytes = 2 << 20
	}

	reader := multipart.NewReader(bytes.NewReader(body), boundary)
	findings := make([]L7Finding, 0, 4)
	malwareSeen := false
	reachedEOF := false
	for parts := 0; parts < maxParts; parts++ {
		part, nextErr := reader.NextPart()
		if nextErr == io.EOF {
			reachedEOF = true
			break
		}
		if nextErr != nil {
			// Malformed framing mid-stream cannot rely on clean part separation.
			return l7RawBodyFindings(body)
		}
		formName := part.FormName()
		filename := part.FileName()
		if formName != "" && nonFileBuf.Len() < maxTextBytes {
			nonFileBuf.WriteString(formName)
			nonFileBuf.WriteByte('\n')
		}
		if filename != "" {
			if nonFileBuf.Len() < maxTextBytes {
				nonFileBuf.WriteString(filename)
				nonFileBuf.WriteByte('\n')
			}
			if !malwareSeen && l7StreamHasMalwareMarker(part, cfg.MaxUploadBytes) {
				malwareSeen = true
				findings = append(findings, newL7Finding("L7.MALWARE.EICAR", "malware", "critical", 110, 99, "body.fastpass", "malware-marker", "Well-known antivirus test/malware marker detected in the request body"))
			}
			_ = part.Close()
			continue
		}
		remaining := maxTextBytes - nonFileBuf.Len()
		if remaining > 0 {
			_, _ = io.Copy(&nonFileBuf, io.LimitReader(part, int64(remaining)))
			nonFileBuf.WriteByte('\n')
		}
		_ = part.Close()
	}
	if !reachedEOF {
		if extra, extraErr := reader.NextPart(); extraErr == nil {
			_ = extra.Close()
			return l7RawBodyFindings(body)
		} else if extraErr != io.EOF {
			return l7RawBodyFindings(body)
		}
	}

	closeMarker := []byte("--" + boundary + "--")
	if closeIdx := bytes.LastIndex(body, closeMarker); closeIdx >= 0 {
		epilogueStart := closeIdx + len(closeMarker)
		if epilogueStart < len(body) {
			epilogue := bytes.TrimSpace(body[epilogueStart:])
			if len(epilogue) > 64 && nonFileBuf.Len() < maxTextBytes {
				take := len(epilogue)
				if take > maxTextBytes-nonFileBuf.Len() {
					take = maxTextBytes - nonFileBuf.Len()
				}
				nonFileBuf.Write(epilogue[:take])
			}
		}
	}

	if nonFileBuf.Len() >= l7FastPassMinBodyBytes {
		findings = append(findings, l7RawBodyFindings(nonFileBuf.Bytes())...)
	}
	return findings
}

// validL7RequestID accepts an upstream-supplied request id only in the documented
// shape; otherwise a fresh one is generated.
func validL7RequestID(raw string) (string, bool) {
	text := strings.TrimSpace(raw)
	if text == "" || !validRequestID(text) {
		return "", false
	}
	return text, true
}

func l7StreamHasMalwareMarker(r io.Reader, maxUploadBytes int) bool {
	if maxUploadBytes <= 0 {
		maxUploadBytes = 2 << 20
	}
	const chunkSize = 64 << 10
	const overlap = 128
	buf := make([]byte, overlap+chunkSize)
	carry := 0
	limited := io.LimitReader(r, int64(maxUploadBytes)+1)
	for {
		n, err := limited.Read(buf[carry:])
		if n > 0 {
			window := buf[:carry+n]
			if len(l7BodyMarkerFindings(window)) > 0 {
				return true
			}
			if len(window) > overlap {
				copy(buf[:overlap], window[len(window)-overlap:])
				carry = overlap
			} else {
				copy(buf[:len(window)], window)
				carry = len(window)
			}
		}
		if err != nil {
			return false
		}
	}
}

// l7BodyMarkerFindings scans an already-decoded body for well-known malware
// markers without copying large bodies to lowercase strings. It is linear and
// independent of the content type.
func l7BodyMarkerFindings(body []byte) []L7Finding {
	findings := make([]L7Finding, 0, len(l7MalwareMarkers))
	for _, marker := range l7MalwareMarkers {
		if !bytesContainsASCIIFold(body, marker) {
			continue
		}
		findings = append(findings, newL7Finding("L7.MALWARE.EICAR", "malware", "critical", 110, 99,
			"body", "malware-marker", "Well-known antivirus test/malware marker detected in the request body"))
	}
	return findings
}

func bytesContainsASCIIFold(haystack, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	if len(haystack) < len(needle) {
		return false
	}
	n0Lower := asciiLowerByte(needle[0])
	n0Upper := n0Lower
	if n0Lower >= 'a' && n0Lower <= 'z' {
		n0Upper = n0Lower - ('a' - 'A')
	}
	limit := len(haystack) - len(needle)
	for i := 0; i <= limit; {
		search := haystack[i : limit+1]
		idx := bytes.IndexByte(search, n0Lower)
		if n0Upper != n0Lower {
			bound := search
			if idx >= 0 {
				bound = search[:idx]
			}
			if idxUpper := bytes.IndexByte(bound, n0Upper); idxUpper >= 0 {
				idx = idxUpper
			}
		}
		if idx < 0 {
			return false
		}
		i += idx
		matched := true
		for j := 1; j < len(needle); j++ {
			if asciiLowerByte(haystack[i+j]) != asciiLowerByte(needle[j]) {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
		i++
	}
	return false
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// l7OnlyRateLimitFindings reports whether every block-authorising finding is a
// rate-limit finding. Only then is the response a 429; any security finding keeps
// the response a deterministic 403.
func l7OnlyRateLimitFindings(findings []L7Finding) bool {
	if len(findings) == 0 {
		return false
	}
	for _, finding := range findings {
		if finding.Category != "rate-limit" {
			return false
		}
	}
	return true
}
