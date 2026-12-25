// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/state"
)

func (s *L7EdgeService) inspectResponse(response *http.Response) error {
	if response == nil || response.Request == nil || response.Body == nil {
		return nil
	}
	normalized, ok := response.Request.Context().Value(l7EdgeRequestContextKey{}).(NormalizedRequest)
	if !ok {
		return nil
	}
	limit := s.runtimeConfig().InlineMaxResponseBytes
	if limit <= 0 {
		return nil
	}
	prefix, replay, decoded := l7ResponseInspectionPrefix(response.Body, response.Header.Get("Content-Encoding"), limit)
	if s.engine != nil && response.Request != nil {
		s.engine.ObserveHTTPResponse(response.Request.Host, response.Header, prefix)
	}
	if replay != nil {
		response.Body = replay
	}
	if len(prefix) == 0 {
		return nil
	}
	headers := response.Header.Clone()
	if decoded {
		headers.Del("Content-Encoding")
	}
	ctx, cancel := context.WithTimeout(response.Request.Context(), time.Duration(s.cfg.RequestTimeoutMillis)*time.Millisecond)
	findings, inspectErr := s.engine.InspectResponse(ctx, normalized, response.StatusCode, map[string][]string(headers), prefix)
	cancel()
	if inspectErr != nil {
		s.responseInspectionErrors.Add(1)
		s.recordLastError(fmt.Errorf("l7 response inspection: %w", inspectErr))
		s.publishStatus(true)
		return nil
	}
	s.responsesInspected.Add(1)
	s.responseFindings.Add(uint64(len(findings)))
	s.publishStatus(true)
	return nil
}

func l7ResponseInspectionPrefix(body io.ReadCloser, contentEncoding string, maxDecoded int) ([]byte, io.ReadCloser, bool) {
	if body == nil || maxDecoded <= 0 {
		return nil, body, false
	}
	encoding := strings.ToLower(strings.TrimSpace(contentEncoding))
	if encoding == "" || encoding == "identity" {
		consumed, err := io.ReadAll(io.LimitReader(body, int64(maxDecoded)+1))
		replay := &l7ReplayBody{Reader: io.MultiReader(bytes.NewReader(consumed), body), Closer: body}
		if err != nil {
			return nil, replay, false
		}
		if len(consumed) > maxDecoded {
			consumed = consumed[:maxDecoded]
		}
		return consumed, replay, false
	}
	if strings.Contains(encoding, ",") || (encoding != "gzip" && encoding != "x-gzip" && encoding != "deflate") {
		return nil, body, false
	}
	maxRaw := maxDecoded*4 + 64<<10
	if maxRaw > 1<<20 {
		maxRaw = 1 << 20
	}
	recorder := &l7RecordingReader{reader: io.LimitReader(body, int64(maxRaw))}
	var decoder io.ReadCloser
	var err error
	if encoding == "deflate" {
		decoder, err = zlib.NewReader(recorder)
	} else {
		decoder, err = gzip.NewReader(recorder)
	}
	if err != nil {
		replay := &l7ReplayBody{Reader: io.MultiReader(bytes.NewReader(recorder.Bytes()), body), Closer: body}
		return nil, replay, false
	}
	decoded, readErr := io.ReadAll(io.LimitReader(decoder, int64(maxDecoded)+1))
	_ = decoder.Close()
	replay := &l7ReplayBody{Reader: io.MultiReader(bytes.NewReader(recorder.Bytes()), body), Closer: body}
	if readErr != nil {
		return nil, replay, false
	}
	if len(decoded) > maxDecoded {
		decoded = decoded[:maxDecoded]
	}
	return decoded, replay, true
}

type l7RecordingReader struct {
	reader io.Reader
	buf    bytes.Buffer
}

func (r *l7RecordingReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		_, _ = r.buf.Write(p[:n])
	}
	return n, err
}

func (r *l7RecordingReader) Bytes() []byte {
	return r.buf.Bytes()
}

type l7ReplayBody struct {
	io.Reader
	io.Closer
}

func l7EdgeBodyErrorStatus(err error) int {
	if errors.Is(err, ErrL7ResourceLimit) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

func l7EdgeInspectionErrorStatus(err error) int {
	if errors.Is(err, ErrL7ResourceLimit) {
		return http.StatusRequestEntityTooLarge
	}
	if errors.Is(err, ErrL7UnsupportedEncoding) {
		return http.StatusUnsupportedMediaType
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return http.StatusServiceUnavailable
	}
	return http.StatusBadRequest
}

func writeL7EdgeJSON(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"`+message+`"}`+"\n")
}

// writeL7EdgeRateLimitJSON answers a deterministic rate-limit decision: HTTP 429,
// a Retry-After header and the same JSON envelope as every other edge refusal.
func writeL7EdgeRateLimitJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Retry-After", fmt.Sprintf("%d", l7RateLimitRetryAfterSeconds))
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, fmt.Sprintf("{\"error\":\"rate limit exceeded\",\"retry_after\":%d}\n", l7RateLimitRetryAfterSeconds))
}

func l7PeerProcessName(pid int32) string {
	if pid <= 0 {
		return ""
	}
	path := fmt.Sprintf("/proc/%d/comm", pid)
	data, err := os.ReadFile(path)
	if err != nil || len(data) > 256 {
		return ""
	}
	return safeProcessName(string(bytes.TrimSpace(data)))
}

func (s *L7EdgeService) setError(err error) {
	if err == nil {
		return
	}
	s.recordLastError(err)
	s.publishStatus(false)
}

func (s *L7EdgeService) recordUpstreamError(err error) {
	if err == nil {
		return
	}
	s.upstreamErrors.Add(1)
	s.recordLastError(err)
	s.publishStatus(true)
}

func (s *L7EdgeService) recordLastError(err error) {
	if err == nil {
		return
	}
	s.lastErrMu.Lock()
	s.lastErr = err.Error()
	s.lastErrMu.Unlock()
}

func (s *L7EdgeService) lastError() string {
	s.lastErrMu.RLock()
	defer s.lastErrMu.RUnlock()
	return s.lastErr
}

// l7HopByHopHeaders returns the headers that must never be forwarded to the upstream.
// Connection-nominated names are included because a proxy must not forward fields the
// client only asked its own hop to handle.
func l7HopByHopHeaders(connectionValues []string) []string {
	headers := []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	}
	for _, value := range connectionValues {
		for _, token := range strings.Split(value, ",") {
			if token = strings.TrimSpace(token); token != "" {
				headers = append(headers, token)
			}
		}
	}
	return headers
}

func (s *L7EdgeService) lastRequestAt() *time.Time {
	raw := s.lastRequestUnix.Load()
	if raw <= 0 {
		return nil
	}
	observed := time.Unix(0, raw).UTC()
	return &observed
}

func laterL7Time(current, candidate *time.Time) *time.Time {
	if candidate == nil {
		return current
	}
	if current == nil || candidate.After(*current) {
		return candidate
	}
	return current
}

// publishStatus publishes the inline edge's observation into the shared L7 status.
//
// The inline edge is a first-class producer: its counters are folded into the
// status-wide totals, and the attachment verdict is recomputed from observed counters
// rather than from "the listener was enabled". A listener that is bound but has not
// inspected a request is attached but not a producer; a listener that is enabled but
// unhealthy is neither, even if it inspected requests before the failure.
func (s *L7EdgeService) publishStatus(healthy bool) {
	if s.state == nil {
		return
	}
	s.state.UpdateL7Status(func(status *state.L7Status) {
		// The shared status may already carry inline counters from a previous publish.
		// Subtract them before adding the new values so aggregation is idempotent.
		previousInlineRequests := status.InlineRequestsTotal
		previousInlineBlocked := status.InlineBlockedTotal
		previousInlineRateLimited := status.InlineRateLimitedTotal
		previousInlineFindings := status.InlineFindingsTotal
		previousResponseFindings := status.ResponseFindingsTotal

		socketRequests := status.RequestsTotal
		if socketRequests >= previousInlineRequests {
			socketRequests -= previousInlineRequests
		}
		socketBlocked := status.BlockedTotal
		if socketBlocked >= previousInlineBlocked {
			socketBlocked -= previousInlineBlocked
		}
		socketRateLimited := status.RateLimitedTotal
		if socketRateLimited >= previousInlineRateLimited {
			socketRateLimited -= previousInlineRateLimited
		}
		socketFindings := status.FindingsTotal
		inlineFindings := previousInlineFindings + previousResponseFindings
		if socketFindings >= inlineFindings {
			socketFindings -= inlineFindings
		}

		inlineRequests := s.requests.Load()
		inlineBlocked := s.blocked.Load()
		inlineRateLimited := s.rateLimited.Load()
		inlineFindingsNow := s.findings.Load()
		responseFindingsNow := s.responseFindings.Load()

		status.InlineEnabled = s.cfg.InlineEnabled
		status.InlineHealthy = healthy
		status.InlineSocket = s.cfg.InlineSocket
		status.InlineRequestsTotal = inlineRequests
		status.InlineBlockedTotal = inlineBlocked
		status.InlineRateLimitedTotal = inlineRateLimited
		status.InlineFindingsTotal = inlineFindingsNow
		status.InlineUpstreamErrorsTotal = s.upstreamErrors.Load()
		status.InlineLastError = s.lastError()
		status.InlineLastRequestAt = s.lastRequestAt()
		status.ResponsesInspectedTotal = s.responsesInspected.Load()
		status.ResponseFindingsTotal = responseFindingsNow
		status.ResponseInspectionErrorsTotal = s.responseInspectionErrors.Load()

		if observed := s.lastRequestAt(); observed != nil {
			status.LastInspection = laterL7Time(status.LastInspection, observed)
			status.LastRequestAt = status.LastInspection
		}
		status.RequestsTotal = socketRequests + inlineRequests
		status.BlockedTotal = socketBlocked + inlineBlocked
		status.RateLimitedTotal = socketRateLimited + inlineRateLimited
		status.FindingsTotal = socketFindings + inlineFindingsNow + responseFindingsNow
		status.ApplyAttachmentSemantics()
		if status.ProducerAttached && status.LastInspection != nil {
			status.LastProducerSeen = status.LastInspection
		}
	})
}

func (s *L7EdgeService) Errors() <-chan error { return s.errors }

func (s *L7EdgeService) Shutdown(ctx context.Context) error {
	// The watch loop is cancelled first; a probe in flight is bounded by the probe
	// timeout, so a shutdown deadline can never be stretched by the watchdog.
	s.stopInlineUpstreamWatchdog(ctx)
	if !s.cfg.InlineEnabled || s.server == nil {
		return nil
	}
	err := s.server.Shutdown(ctx)
	removeErr := os.Remove(s.cfg.InlineSocket)
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return errors.Join(err, removeErr)
	}
	return err
}
