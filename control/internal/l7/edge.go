// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/settings"
)

const (
	l7EdgeClientIPHeader = "X-Gedefense-Client-Ip"
	l7EdgeSchemeHeader   = "X-Gedefense-Original-Scheme"
)

type l7EdgeRequestContextKey struct{}

type L7EdgeService struct {
	cfg      config.L7Config
	live     *l7Runtime
	engine   *L7Engine
	state    StateHost
	proxy    *httputil.ReverseProxy
	server   *http.Server
	listener net.Listener
	errors   chan error
	started  atomic.Bool
	peerGID  uint32

	requests                 atomic.Uint64
	blocked                  atomic.Uint64
	rateLimited              atomic.Uint64
	findings                 atomic.Uint64
	upstreamErrors           atomic.Uint64
	responsesInspected       atomic.Uint64
	responseFindings         atomic.Uint64
	responseInspectionErrors atomic.Uint64
	lastRequestUnix          atomic.Int64
	lastErrMu                sync.RWMutex
	lastErr                  string

	// Inline-upstream watchdog state.
	//
	// upstreamNetwork/upstreamAddress are the parsed dial target of the boot
	// configuration. The watchdog uses them directly instead of re-reading the live
	// settings: l7.inline_upstream is a restart-class setting, so a probe must observe
	// the same origin the proxy was built for, not a revision the listener never
	// adopted.
	upstreamNetwork string
	upstreamAddress string
	// probeInterval/probeTimeout default to the package bounds and are only lowered by
	// tests that must not wait a real interval.
	probeInterval time.Duration
	probeTimeout  time.Duration
	// probeUpstream is the injected probe used by tests; nil means the real bounded
	// TCP/Unix dial.
	probeUpstream  func(context.Context) error
	watchdogMu     sync.Mutex
	watchdogCancel context.CancelFunc
	watchdogDone   chan struct{}
	upstreamMu     sync.Mutex
	upstreamHealth l7InlineUpstreamHealth
}

func NewL7EdgeService(cfg config.L7Config, engine *L7Engine, host StateHost) (*L7EdgeService, error) {
	if engine == nil || host == nil {
		return nil, errors.New("l7 inline service requires engine and state")
	}
	if !cfg.InlineEnabled {
		return &L7EdgeService{cfg: cfg, live: engine.live, engine: engine, state: host, errors: make(chan error, 1)}, nil
	}
	if err := config.ValidateL7InlineUpstream(cfg.InlineUpstream); err != nil {
		return nil, err
	}
	upstream, network, address, err := config.ParseL7InlineUpstream(cfg.InlineUpstream)
	if err != nil {
		return nil, err
	}
	service := &L7EdgeService{cfg: cfg, live: engine.live, engine: engine, state: host, errors: make(chan error, 1)}
	service.proxy = service.newReverseProxy(upstream, network, address)
	service.upstreamNetwork = network
	service.upstreamAddress = address
	// Until the first probe completes, the status says that health is unproven rather
	// than leaving an empty error next to healthy=false, which would read as a failure
	// without a cause.
	service.upstreamHealth.lastError = l7InlineUpstreamErrNotProbed
	return service, nil
}

// runtimeConfig returns the configuration the inline path must observe right
// now. The listener lifecycle still uses the boot configuration, which is the
// only configuration that can describe an already-bound socket.
func (s *L7EdgeService) runtimeConfig() config.L7Config {
	if s.live == nil {
		return s.cfg
	}
	snapshot := s.live.current()
	if snapshot == nil {
		return s.cfg
	}
	return snapshot.cfg
}

func (s *L7EdgeService) newReverseProxy(upstream *url.URL, network, address string) *httputil.ReverseProxy {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(request *httputil.ProxyRequest) {
			normalized, _ := request.In.Context().Value(l7EdgeRequestContextKey{}).(NormalizedRequest)
			request.SetURL(upstream)
			if normalized.Host != "" {
				request.Out.Host = normalized.Host
			} else {
				request.Out.Host = request.In.Host
			}
			for _, header := range append([]string{
				l7EdgeClientIPHeader, l7EdgeSchemeHeader, "X-Gedefense-Request-Id",
				"Forwarded", "X-Forwarded-For", "X-Forwarded-Proto", "X-Forwarded-Host", "X-Real-Ip",
			}, l7HopByHopHeaders(request.In.Header.Values("Connection"))...) {
				request.Out.Header.Del(header)
			}
			if normalized.RemoteIP != "" {
				request.Out.Header.Set("X-Forwarded-For", normalized.RemoteIP)
			}
			if normalized.Scheme != "" {
				request.Out.Header.Set("X-Forwarded-Proto", normalized.Scheme)
			}
			if normalized.Host != "" {
				request.Out.Header.Set("X-Forwarded-Host", normalized.Host)
			}
		},
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	proxy.Transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true,
	}
	proxy.ModifyResponse = s.inspectResponse
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		s.recordUpstreamError(fmt.Errorf("l7 inline upstream: %w", err))
		writeL7EdgeJSON(w, http.StatusBadGateway, "upstream unavailable")
	}
	return proxy
}

func (s *L7EdgeService) Start() error {
	if !s.cfg.InlineEnabled {
		s.publishStatus(true)
		return nil
	}
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("l7 inline service already started")
	}
	listener, err := openL7UnixListener(s.cfg.InlineSocket, s.cfg.SocketGroup)
	if err != nil {
		s.setError(err)
		return err
	}
	s.listener = newL7BoundedListener(listener, l7ConnectionLimit(s.cfg.MaxConcurrent))
	s.peerGID = resolveL7SocketGroupGID(s.cfg.SocketGroup)
	timeout := time.Duration(s.cfg.RequestTimeoutMillis) * time.Millisecond
	s.server = &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		ReadHeaderTimeout: timeout,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    s.cfg.MaxHeaderBytes,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			credentials, credErr := PeerCredentialsFromConn(unwrapL7Conn(conn))
			if credErr != nil {
				return context.WithValue(ctx, l7PeerContextKey{}, PeerCredentials{})
			}
			return context.WithValue(ctx, l7PeerContextKey{}, credentials)
		},
	}
	s.publishStatus(true)
	// Publish the initial "not probed" upstream state, then start the single bounded
	// observation goroutine. It probes immediately, so the placeholder is replaced
	// within one probe timeout instead of surviving the first interval.
	s.publishInlineUpstreamStatus()
	s.startInlineUpstreamWatchdog()
	go func() {
		err := s.server.Serve(s.listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.setError(err)
			select {
			case s.errors <- err:
			default:
			}
		}
	}()
	return nil
}

func (s *L7EdgeService) handle(w http.ResponseWriter, r *http.Request) {
	if !l7PeerAuthorizedWithGroup(s.cfg, r.Context(), s.peerGID) && !l7SelfTestPeerAuthorized(r.Context(), r) {
		writeL7EdgeJSON(w, http.StatusForbidden, "request rejected")
		return
	}
	// Client identity is peer-bound: only a SO_PEERCRED-authenticated producer
	// that passed the explicit identity policy may assert the original client
	// IP. Without peer credentials the header is never trusted (F-06 /
	// CHAIN-002).
	credentials, peerOK := r.Context().Value(l7PeerContextKey{}).(PeerCredentials)
	if !peerOK || credentials.PID <= 0 {
		writeL7EdgeJSON(w, http.StatusForbidden, "request rejected")
		return
	}
	// Enforce the configured header budget explicitly before touching the body or
	// contacting the upstream. Go's default server limit is far larger; without
	// this check an oversized header block reaches the engine (and would be
	// reported as a body error) instead of being refused at the edge.
	if max := s.runtimeConfig().MaxHeaderBytes; max > 0 && l7EdgeHeaderBytes(r) > max {
		writeL7EdgeJSON(w, http.StatusRequestHeaderFieldsTooLarge, "request headers rejected")
		return
	}
	admissionCtx, admissionCancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.RequestTimeoutMillis)*time.Millisecond)
	admissionErr := s.engine.acquireAdmission(admissionCtx)
	admissionCancel()
	if admissionErr != nil {
		writeL7EdgeJSON(w, http.StatusServiceUnavailable, "request inspection busy")
		return
	}
	// FIND-020: the admission slot bounds the inspection engine, not the upstream
	// round-trip. Holding it through s.proxy.ServeHTTP let one slow upstream exhaust
	// every slot, after which unrelated requests were refused before inspection even
	// started. It is therefore released at the end of inspection; the guarded
	// release also keeps every early return below from leaking a slot.
	admissionHeld := true
	releaseAdmission := func() {
		if admissionHeld {
			admissionHeld = false
			s.engine.releaseAdmission()
		}
	}
	defer releaseAdmission()
	clientIP := net.ParseIP(strings.TrimSpace(r.Header.Get(l7EdgeClientIPHeader)))
	if clientIP == nil || clientIP.IsUnspecified() {
		writeL7EdgeJSON(w, http.StatusBadRequest, "invalid proxy metadata")
		return
	}
	scheme := strings.ToLower(strings.TrimSpace(r.Header.Get(l7EdgeSchemeHeader)))
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		writeL7EdgeJSON(w, http.StatusBadRequest, "invalid proxy metadata")
		return
	}
	host, hostErr := settings.NormalizeL7Host(r.Host)
	if hostErr != nil {
		writeL7EdgeJSON(w, http.StatusBadRequest, "invalid host")
		return
	}
	if s.live != nil && !l7SelfTestPeerAuthorized(r.Context(), r) {
		if snap := s.live.current(); snap != nil {
			if _, ok := snap.hostAllowed(host); !ok {
				writeL7EdgeJSON(w, http.StatusForbidden, "host not allowed")
				return
			}
		}
	}

	rawBody, err := readL7EdgeBody(w, r, s.runtimeConfig().MaxBodyBytes)
	if err != nil {
		writeL7EdgeJSON(w, l7EdgeBodyErrorStatus(err), "request body rejected")
		return
	}
	inspection := L7InspectionRequest{
		Version: l7ProtocolVersion,
		Method:  r.Method, Scheme: scheme, Host: r.Host, URI: r.URL.RequestURI(), RemoteIP: clientIP.String(),
		Headers: l7HeadersFromHTTPRequest(r),
	}
	inspection.ServerPID = int(credentials.PID)
	inspection.ServerProcess = l7PeerProcessName(credentials.PID)
	ctx, cancel := context.WithTimeout(r.Context(), time.Duration(s.cfg.RequestTimeoutMillis)*time.Millisecond)
	response, normalized, inspectErr := s.engine.InspectRaw(ctx, inspection, rawBody)
	cancel()
	// Inspection is done: free the engine slot before the request is forwarded, so a
	// slow upstream cannot stall inspection of any other request.
	releaseAdmission()
	if inspectErr != nil {
		writeL7EdgeJSON(w, l7EdgeInspectionErrorStatus(inspectErr), "request inspection rejected")
		return
	}
	s.requests.Add(1)
	s.lastRequestUnix.Store(time.Now().UTC().UnixNano())
	if len(response.Findings) > 0 {
		s.findings.Add(uint64(len(response.Findings)))
	}
	if response.Enforced {
		if response.RateLimit {
			// M4.5: a pure rate-limit decision is answered deterministically with
			// 429 + Retry-After; it never mixes into the security 403 path.
			s.rateLimited.Add(1)
			s.publishStatus(true)
			writeL7EdgeRateLimitJSON(w)
			return
		}
		if response.Decision == "block" {
			s.blocked.Add(1)
			s.publishStatus(true)
			writeL7EdgeJSON(w, http.StatusForbidden, "request rejected")
			return
		}
	}

	r.Body = io.NopCloser(bytes.NewReader(rawBody))
	r.ContentLength = int64(len(rawBody))
	r.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(rawBody)), nil }
	r = r.WithContext(context.WithValue(r.Context(), l7EdgeRequestContextKey{}, normalized))
	s.publishStatus(true)
	s.proxy.ServeHTTP(w, r)
}

// l7EdgeHeaderBytes bounds the request head (request line plus headers) before
// the body is read. It is deliberately approximate but never underestimates the
// bytes an upstream would receive.
func l7EdgeHeaderBytes(r *http.Request) int {
	if r == nil {
		return 0
	}
	total := len(r.Method) + len(r.URL.RequestURI()) + len(r.Proto) + 4
	for name, values := range r.Header {
		total += len(name) + 2
		for _, value := range values {
			total += len(value) + 2
		}
	}
	return total
}

func readL7EdgeBody(w http.ResponseWriter, r *http.Request, maxBytes int) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	limited := http.MaxBytesReader(w, r.Body, int64(maxBytes))
	defer limited.Close()
	body, err := io.ReadAll(limited)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, fmt.Errorf("%w: request body exceeds configured limit", ErrL7ResourceLimit)
		}
		return nil, fmt.Errorf("%w: request body read failed", settings.ErrL7InvalidRequest)
	}
	return body, nil
}

func l7HeadersFromHTTPRequest(r *http.Request) []L7Header {
	if r == nil {
		return nil
	}
	headers := make([]L7Header, 0, len(r.Header)+2)
	for name, values := range r.Header {
		if l7SensitiveHeader(name) || strings.EqualFold(name, l7EdgeClientIPHeader) || strings.EqualFold(name, l7EdgeSchemeHeader) || strings.EqualFold(name, "X-Gedefense-Request-Id") {
			continue
		}
		for _, value := range values {
			headers = append(headers, L7Header{Name: name, Value: value})
		}
	}
	// Go's server-side parser retains the incoming Content-Length in
	// Request.Header (net/http fixLength). Appending it again would create a
	// duplicate framing header that the L7 protocol-anomaly detector correctly
	// rejects as request-smuggling-shaped input, blocking every normal POST with
	// a body. Only synthesize the header for a request path that does not
	// already expose it.
	if r.ContentLength > 0 && r.Header.Get("Content-Length") == "" {
		headers = append(headers, L7Header{Name: "Content-Length", Value: fmt.Sprintf("%d", r.ContentLength)})
	}
	return headers
}

func l7SensitiveHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token":
		return true
	default:
		return false
	}
}
