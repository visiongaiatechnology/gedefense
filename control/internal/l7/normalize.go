// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net"
	"net/url"
	"strings"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

// L7Normalizer decodes and canonicalises one inspection envelope into bounded
// candidates. Its request budgets are read from the published Fabric snapshot
// so an operator revision takes effect on the next inspection without any
// per-request configuration parsing.
type L7Normalizer struct {
	live *l7Runtime
}

func NewL7Normalizer(cfg config.L7Config) *L7Normalizer {
	return newL7NormalizerWithRuntime(cfg, newL7Runtime(settings.DefaultL7FabricSettings(cfg), 0))
}

func newL7NormalizerWithRuntime(cfg config.L7Config, live *l7Runtime) *L7Normalizer {
	if live == nil {
		live = newL7Runtime(settings.DefaultL7FabricSettings(cfg), 0)
	}
	return &L7Normalizer{live: live}
}

func (n *L7Normalizer) runtimeConfig() config.L7Config {
	snapshot := n.live.current()
	if snapshot == nil {
		return config.L7Config{}
	}
	return snapshot.cfg
}

func (n *L7Normalizer) Normalize(req L7InspectionRequest) (NormalizedRequest, error) {
	return n.NormalizeWith(req, n.live.current())
}

// NormalizeWith evaluates one request against the caller's snapshot, so a
// single inspection never mixes two configuration revisions.
func (n *L7Normalizer) NormalizeWith(req L7InspectionRequest, snapshot *l7RuntimeSnapshot) (NormalizedRequest, error) {
	if snapshot == nil {
		return NormalizedRequest{}, fmt.Errorf("%w: l7 runtime configuration unavailable", settings.ErrL7InvalidRequest)
	}
	body, err := n.decodeBody(snapshot.cfg, req.BodyBase64)
	if err != nil {
		return NormalizedRequest{}, err
	}
	return n.normalizeRaw(req, body, snapshot)
}

// NormalizeRaw evaluates one request against exactly one configuration
// snapshot. The snapshot is captured once so every budget check inside a single
// inspection is consistent even while an operator revision is being published.
func (n *L7Normalizer) NormalizeRaw(req L7InspectionRequest, body []byte) (NormalizedRequest, error) {
	return n.NormalizeRawWith(req, body, n.live.current())
}

// NormalizeRawWith evaluates one raw body against the caller's snapshot.
func (n *L7Normalizer) NormalizeRawWith(req L7InspectionRequest, body []byte, snapshot *l7RuntimeSnapshot) (NormalizedRequest, error) {
	if snapshot == nil {
		return NormalizedRequest{}, fmt.Errorf("%w: l7 runtime configuration unavailable", settings.ErrL7InvalidRequest)
	}
	return n.normalizeRaw(req, body, snapshot)
}

func (n *L7Normalizer) normalizeRaw(req L7InspectionRequest, body []byte, snapshot *l7RuntimeSnapshot) (NormalizedRequest, error) {
	cfg := snapshot.cfg
	if req.Version != l7ProtocolVersion {
		return NormalizedRequest{}, fmt.Errorf("%w: unsupported protocol version", settings.ErrL7InvalidRequest)
	}
	if len(body) > cfg.MaxBodyBytes {
		return NormalizedRequest{}, fmt.Errorf("%w: body exceeds budget", ErrL7ResourceLimit)
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if !isHTTPToken(method, 32) {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid method", settings.ErrL7InvalidRequest)
	}
	scheme := strings.ToLower(strings.TrimSpace(req.Scheme))
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid scheme", settings.ErrL7InvalidRequest)
	}
	host, err := settings.NormalizeL7Host(req.Host)
	if err != nil {
		return NormalizedRequest{}, err
	}
	uri := strings.TrimSpace(req.URI)
	if uri == "" || len(uri) > cfg.MaxURIBytes || strings.ContainsRune(uri, '\x00') {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid uri", settings.ErrL7InvalidRequest)
	}
	if uri != "*" && !strings.HasPrefix(uri, "/") {
		return NormalizedRequest{}, fmt.Errorf("%w: request uri must use origin-form", settings.ErrL7InvalidRequest)
	}
	if uri == "*" && method != "OPTIONS" {
		return NormalizedRequest{}, fmt.Errorf("%w: asterisk-form is only valid for OPTIONS", settings.ErrL7InvalidRequest)
	}
	parsedURI, err := url.ParseRequestURI(uri)
	if err != nil || parsedURI.IsAbs() {
		return NormalizedRequest{}, fmt.Errorf("%w: malformed request uri", settings.ErrL7InvalidRequest)
	}
	remoteIP := net.ParseIP(strings.TrimSpace(req.RemoteIP))
	if remoteIP == nil || remoteIP.IsUnspecified() {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid remote ip", settings.ErrL7InvalidRequest)
	}
	if req.ServerPID < 0 || req.ServerPID > 1<<30 {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid server pid", settings.ErrL7InvalidRequest)
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" {
		requestID, err = newL7RequestID()
		if err != nil {
			return NormalizedRequest{}, err
		}
	} else if !validRequestID(requestID) {
		return NormalizedRequest{}, fmt.Errorf("%w: invalid request id", settings.ErrL7InvalidRequest)
	}

	headers, contentType, err := n.normalizeHeaders(cfg, req.Headers)
	if err != nil {
		return NormalizedRequest{}, err
	}
	body, err = n.decodeContentEncoding(cfg, body, headers["content-encoding"])
	if err != nil {
		return NormalizedRequest{}, err
	}
	bodyDigest := ""
	if len(body) > 0 {
		digest := sha256.Sum256(body)
		bodyDigest = hex.EncodeToString(digest[:])
	}

	rawPath := parsedURI.EscapedPath()
	if uri == "*" {
		rawPath = "*"
	}
	normalized := NormalizedRequest{
		RequestID: requestID, Method: method, Scheme: scheme, Host: host,
		Path: rawPath, RatePath: canonicalL7RoutePath(parsedURI.Path, uri == "*"), RemoteIP: remoteIP.String(), Headers: headers,
		Body: body, BodySHA256: bodyDigest, ContentType: contentType,
		Candidates: make([]l7Candidate, 0, MinInt(cfg.MaxDecodedValues, 128)),
		ServerPID:  req.ServerPID, ServerProcess: safeProcessName(req.ServerProcess),
	}
	n.appendCandidate(cfg, &normalized, "uri.path.raw", rawPath, 0)
	n.addCandidate(cfg, &normalized, "uri.path", rawPath)
	if rawPath != "*" {
		// AP2 (6.4.3): a URI path is a sequence of segments. The whole path starts
		// with "/", which is not valid Base64, so inspect the segment sequence and
		// the leading-slash-free form separately. The split happens before URL
		// unescaping so an encoded %2F cannot merge two attacker segments.
		if l7PathNeedsSegmentDecoding(rawPath) {
			segments := strings.TrimPrefix(rawPath, "/")
			if segments != "" {
				n.addCandidate(cfg, &normalized, "uri.path.no_leading_slash", segments)
				for index, segment := range strings.Split(segments, "/") {
					if segment == "" {
						continue
					}
					n.addCandidate(cfg, &normalized, fmt.Sprintf("uri.path.seg.%d", index), segment)
				}
			}
		}
		if parsedURI.Path != "" && parsedURI.Path != rawPath {
			n.addCandidate(cfg, &normalized, "uri.path.decoded", parsedURI.Path)
		}
		if strings.ContainsAny(rawPath, "%\\") || strings.Contains(rawPath, "..") {
			n.appendCandidate(cfg, &normalized, "uri.path.raw", rawPath, 0)
		}
	}
	if normalized.RatePath != rawPath {
		n.addCandidate(cfg, &normalized, "uri.path.canonical", normalized.RatePath)
	}
	if parsedURI.RawQuery != "" {
		n.addCandidate(cfg, &normalized, "uri.query.raw", parsedURI.RawQuery)
		if err := n.addQueryCandidates(cfg, &normalized, parsedURI.RawQuery); err != nil {
			return NormalizedRequest{}, err
		}
	}
	for _, headerName := range []string{"user-agent", "referer", "x-forwarded-host", "x-original-uri"} {
		for _, value := range headers[headerName] {
			n.addCandidate(cfg, &normalized, "header."+headerName, value)
		}
	}
	if len(body) > 0 {
		if err := n.addBodyCandidates(cfg, &normalized); err != nil {
			return NormalizedRequest{}, err
		}
	}
	if normalized.CandidateBudgetExceeded {
		return NormalizedRequest{}, fmt.Errorf("%w: inspection candidate budget exhausted", ErrL7ResourceLimit)
	}
	return normalized, nil
}

// l7PathNeedsSegmentDecoding avoids multiplying the candidate set for ordinary
// paths such as /index.php. Segment decoding is needed only when a segment is
// URL-escaped, contains a traversal/UNC marker, or is a valid Base64 candidate.
func l7PathNeedsSegmentDecoding(rawPath string) bool {
	if strings.ContainsAny(rawPath, "%\\") || strings.Contains(rawPath, "..") {
		return true
	}
	trimmed := strings.TrimPrefix(rawPath, "/")
	// A Base64Flat URLPath can contain "/" itself (and "+" as well). Splitting it
	// at "/" destroys the encoding, so check the whole no-leading-slash form as
	// one candidate before falling back to per-segment checks.
	if len(trimmed) >= 8 {
		if _, ok := decodeTextBase64(trimmed, 4096); ok {
			return true
		}
	}
	for _, segment := range strings.Split(trimmed, "/") {
		if segment == "" || len(segment) < 8 {
			continue
		}
		if decoded, err := url.PathUnescape(segment); err == nil {
			if _, ok := decodeTextBase64(decoded, 4096); ok {
				return true
			}
		}
	}
	return false
}

func newL7RequestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate l7 request id: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func (n *L7Normalizer) normalizeHeaders(cfg config.L7Config, in []L7Header) (map[string][]string, string, error) {
	if len(in) > cfg.MaxHeaders {
		return nil, "", fmt.Errorf("%w: too many headers", ErrL7ResourceLimit)
	}
	headers := make(map[string][]string, len(in))
	totalBytes := 0
	for _, h := range in {
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if !isHTTPToken(name, 128) {
			return nil, "", fmt.Errorf("%w: invalid header name", settings.ErrL7InvalidRequest)
		}
		if strings.ContainsAny(h.Value, "\r\n\x00") {
			return nil, "", fmt.Errorf("%w: invalid header value", settings.ErrL7InvalidRequest)
		}
		totalBytes += len(name) + len(h.Value)
		if totalBytes > cfg.MaxHeaderBytes {
			return nil, "", fmt.Errorf("%w: header budget exceeded", ErrL7ResourceLimit)
		}
		if l7SensitiveHeader(name) || l7GatewayMetadataHeader(name) {
			// Identity metadata is peer-attested by the inline edge; a producer
			// sending these names in the raw inspect envelope must not be able to
			// smuggle identity claims into the inspected header set (G-RUST-07).
			continue
		}
		headers[name] = append(headers[name], h.Value)
		if len(headers[name]) > 16 {
			return nil, "", fmt.Errorf("%w: duplicate header budget exceeded", ErrL7ResourceLimit)
		}
	}
	contentType := ""
	if values := headers["content-type"]; len(values) > 0 {
		if len(values) != 1 {
			return nil, "", fmt.Errorf("%w: duplicate content-type header", settings.ErrL7InvalidRequest)
		}
		contentType = values[0]
		if parsed, _, err := mime.ParseMediaType(contentType); err == nil {
			contentType = strings.ToLower(parsed)
		} else {
			return nil, "", fmt.Errorf("%w: malformed content type", settings.ErrL7InvalidRequest)
		}
	}
	return headers, contentType, nil
}

// l7GatewayMetadataHeader reports the internal producer metadata names that are
// never application request headers. On the raw inspect socket they are ignored
// so client identity can only come from the SO_PEERCRED-bound producer context,
// never from a spoofable header (G-RUST-07 / CHAIN-002).
func l7GatewayMetadataHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "x-gedefense-client-ip", "x-gedefense-original-scheme", "x-gedefense-request-id":
		return true
	default:
		return false
	}
}

func (n *L7Normalizer) decodeBody(cfg config.L7Config, encoded string) ([]byte, error) {
	if encoded == "" {
		return nil, nil
	}
	maxEncoded := base64.StdEncoding.EncodedLen(cfg.MaxBodyBytes) + 8
	if len(encoded) > maxEncoded {
		return nil, fmt.Errorf("%w: encoded body exceeds budget", ErrL7ResourceLimit)
	}
	decoder := base64.NewDecoder(base64.StdEncoding, strings.NewReader(encoded))
	limited := io.LimitReader(decoder, int64(cfg.MaxBodyBytes)+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 body", settings.ErrL7InvalidRequest)
	}
	if len(body) > cfg.MaxBodyBytes {
		return nil, fmt.Errorf("%w: body exceeds budget", ErrL7ResourceLimit)
	}
	return body, nil
}

func (n *L7Normalizer) decodeContentEncoding(cfg config.L7Config, body []byte, values []string) ([]byte, error) {
	if len(body) == 0 || len(values) == 0 {
		return body, nil
	}
	if len(values) != 1 {
		return nil, fmt.Errorf("%w: multiple content-encoding headers", settings.ErrL7InvalidRequest)
	}
	encoding := strings.ToLower(strings.TrimSpace(values[0]))
	if encoding == "" || encoding == "identity" {
		return body, nil
	}
	if strings.Contains(encoding, ",") {
		return nil, fmt.Errorf("%w: stacked content encoding", ErrL7UnsupportedEncoding)
	}
	var reader io.ReadCloser
	var err error
	switch encoding {
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(bytes.NewReader(body))
	case "deflate":
		reader, err = zlib.NewReader(bytes.NewReader(body))
	default:
		return nil, fmt.Errorf("%w: %s", ErrL7UnsupportedEncoding, encoding)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: invalid compressed request body", settings.ErrL7InvalidRequest)
	}
	defer reader.Close()
	decoded, err := io.ReadAll(io.LimitReader(reader, int64(cfg.MaxBodyBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: compressed request decode failed", settings.ErrL7InvalidRequest)
	}
	if len(decoded) > cfg.MaxBodyBytes {
		return nil, fmt.Errorf("%w: decoded request body exceeds budget", ErrL7ResourceLimit)
	}
	return decoded, nil
}
