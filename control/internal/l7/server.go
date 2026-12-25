// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
)

type l7PeerContextKey struct{}

type l7BoundedListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newL7BoundedListener(listener net.Listener, maxConnections int) net.Listener {
	return &l7BoundedListener{Listener: listener, sem: make(chan struct{}, maxConnections), done: make(chan struct{})}
}

func l7ConnectionLimit(maxConcurrent int) int {
	limit := maxConcurrent * 4
	if limit < 32 {
		limit = 32
	}
	if limit > 2048 {
		limit = 2048
	}
	return limit
}

func (l *l7BoundedListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	conn, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &l7LimitedConn{Conn: conn, release: func() { <-l.sem }}, nil
}

func (l *l7BoundedListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type l7LimitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *l7LimitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

type L7Service struct {
	cfg       config.L7Config
	live      *l7Runtime
	engine    *L7Engine
	state     StateHost
	server    *http.Server
	listener  net.Listener
	errors    chan error
	started   atomic.Bool
	startedAt time.Time
	// peerGID is the resolved primary GID of the configured socket_group. It is
	// accepted as a peer-credential-attested identity in addition to the
	// explicit UID/GID allowlists (F-06 / CHAIN-002).
	peerGID uint32

	requests      atomic.Uint64
	findings      atomic.Uint64
	blocked       atomic.Uint64
	rateLimited   atomic.Uint64
	rejected      atomic.Uint64
	active        atomic.Int32
	lastUnix      atomic.Int64
	tlsHandshakes atomic.Uint64
	tlsFindings   atomic.Uint64
	tlsLastUnix   atomic.Int64
	tlsSinkMu     sync.RWMutex
	tlsSink       func(string, TLSClientHelloSummary, []L7Finding, time.Time)
	tlsLastErrMu  sync.RWMutex
	tlsLastErr    string
	lastErrMu     sync.RWMutex
	lastErr       string
}

// Config returns a copy of the service's L7 configuration for root integration helpers.
func (s *L7Service) Config() config.L7Config {
	if s == nil {
		return config.L7Config{}
	}
	return s.cfg
}

func NewL7Service(cfg config.L7Config, engine *L7Engine, host StateHost) (*L7Service, error) {
	if engine == nil || host == nil {
		return nil, errors.New("l7 service requires engine and state")
	}
	if engine.live == nil {
		return nil, errors.New("l7 service requires a published runtime configuration")
	}
	return &L7Service{cfg: cfg, live: engine.live, engine: engine, state: host, errors: make(chan error, 1), startedAt: time.Now().UTC()}, nil
}

// snapshot returns the configuration the service must observe right now. The
// listener lifecycle still uses the boot configuration, which is the only
// configuration that can describe an already-bound socket.
func (s *L7Service) snapshot() *l7RuntimeSnapshot {
	if s.live == nil {
		return nil
	}
	return s.live.current()
}

func (s *L7Service) Start() error {
	if !s.cfg.Enabled {
		s.publishStatus(true)
		return nil
	}
	if !s.started.CompareAndSwap(false, true) {
		return errors.New("l7 service already started")
	}
	listener, err := openL7UnixListener(s.cfg.Socket, s.cfg.SocketGroup)
	if err != nil {
		s.setError(err)
		return err
	}
	s.listener = newL7BoundedListener(listener, l7ConnectionLimit(s.cfg.MaxConcurrent))
	s.peerGID = resolveL7SocketGroupGID(s.cfg.SocketGroup)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/inspect", s.inspect)
	mux.HandleFunc("POST /v1/tls/clienthello", s.inspectTLSClientHello)
	mux.HandleFunc("GET /healthz", s.health)
	timeout := time.Duration(s.cfg.RequestTimeoutMillis) * time.Millisecond
	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: timeout,
		ReadTimeout:       timeout,
		WriteTimeout:      timeout,
		IdleTimeout:       2 * timeout,
		MaxHeaderBytes:    8 << 10,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			credentials, err := PeerCredentialsFromConn(unwrapL7Conn(conn))
			if err != nil {
				return context.WithValue(ctx, l7PeerContextKey{}, PeerCredentials{})
			}
			return context.WithValue(ctx, l7PeerContextKey{}, credentials)
		},
	}
	s.publishStatus(true)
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

func unwrapL7Conn(conn net.Conn) net.Conn {
	if limited, ok := conn.(*l7LimitedConn); ok {
		return limited.Conn
	}
	return conn
}

func openL7UnixListener(path, groupName string) (net.Listener, error) {
	if err := prepareL7SocketPath(path); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on l7 unix socket: %w", err)
	}
	cleanup := func() {
		_ = listener.Close()
		_ = os.Remove(path)
	}
	if err := os.Chmod(path, 0o660); err != nil {
		cleanup()
		return nil, fmt.Errorf("secure l7 unix socket permissions: %w", err)
	}
	if groupName == "" {
		return listener, nil
	}
	group, err := user.LookupGroup(groupName)
	if err != nil {
		cleanup()
		return nil, fmt.Errorf("resolve l7 socket group: %w", err)
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid < 0 {
		cleanup()
		return nil, errors.New("resolved l7 socket group has invalid gid")
	}
	if err := os.Chown(path, -1, gid); err != nil {
		cleanup()
		return nil, fmt.Errorf("assign l7 socket group: %w", err)
	}
	return listener, nil
}

func prepareL7SocketPath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 100 {
		return errors.New("l7 socket path must be a clean absolute path of at most 100 bytes")
	}
	parent := filepath.Dir(path)
	if parent == "/" {
		return errors.New("l7 socket must reside in a dedicated runtime directory")
	}
	if err := validateL7RuntimeDirectory(parent); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return errors.New("refusing to replace non-socket l7 path")
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("remove stale l7 socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect l7 socket path: %w", err)
	}
	return nil
}

func validateL7RuntimeDirectory(parent string) error {
	if !filepath.IsAbs(parent) || filepath.Clean(parent) != parent {
		return errors.New("l7 runtime directory must be a clean absolute path")
	}
	current := string(filepath.Separator)
	for _, component := range strings.Split(strings.TrimPrefix(parent, string(filepath.Separator)), string(filepath.Separator)) {
		if component == "" {
			continue
		}
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("l7 runtime directory must be pre-provisioned: %s", current)
			}
			return fmt.Errorf("inspect l7 runtime directory component %s: %w", current, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("l7 runtime directory contains non-directory or symlink component: %s", current)
		}
	}
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return fmt.Errorf("inspect l7 runtime directory: %w", err)
	}
	if parentInfo.Mode().Perm()&0o022 != 0 {
		return errors.New("l7 runtime directory must not be group- or world-writable")
	}
	return nil
}

func (s *L7Service) inspect(w http.ResponseWriter, r *http.Request) {
	s.active.Add(1)
	defer s.active.Add(-1)
	snapshot := s.snapshot()
	if snapshot == nil {
		s.rejected.Add(1)
		s.writeError(w, http.StatusServiceUnavailable, "request rejected")
		return
	}
	if !s.authorized(r.Context()) && !l7SelfTestPeerAuthorized(r.Context(), r) {
		s.rejected.Add(1)
		s.writeError(w, http.StatusForbidden, "request rejected")
		return
	}
	timeout := time.Duration(s.cfg.RequestTimeoutMillis) * time.Millisecond
	admissionCtx, admissionCancel := context.WithTimeout(r.Context(), timeout)
	admissionErr := s.engine.acquireAdmission(admissionCtx)
	admissionCancel()
	if admissionErr != nil {
		s.rejected.Add(1)
		s.writeError(w, http.StatusServiceUnavailable, "inspection busy")
		return
	}
	defer s.engine.releaseAdmission()
	body := http.MaxBytesReader(w, r.Body, int64(snapshot.cfg.MaxEnvelopeBytes))
	defer body.Close()
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	var request L7InspectionRequest
	if err := decoder.Decode(&request); err != nil {
		s.rejected.Add(1)
		s.writeError(w, http.StatusBadRequest, "invalid inspection envelope")
		return
	}
	if err := ensureJSONEOF(decoder); err != nil {
		s.rejected.Add(1)
		s.writeError(w, http.StatusBadRequest, "invalid inspection envelope")
		return
	}
	// Producer identity is peer-attested: the PID (and therefore the process
	// path later rendered in evidence) is taken from SO_PEERCRED, not from the
	// caller-supplied envelope (F-06 / CHAIN-002).
	if credentials, ok := r.Context().Value(l7PeerContextKey{}).(PeerCredentials); ok && credentials.PID > 0 {
		request.ServerPID = int(credentials.PID)
		request.ServerProcess = l7PeerProcessName(credentials.PID)
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	response, err := s.engine.Inspect(ctx, request)
	if err != nil {
		s.rejected.Add(1)
		status := http.StatusBadRequest
		if errors.Is(err, ErrL7ResourceLimit) {
			status = http.StatusRequestEntityTooLarge
		} else if errors.Is(err, ErrL7UnsupportedEncoding) {
			status = http.StatusUnsupportedMediaType
		} else if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			status = http.StatusServiceUnavailable
		}
		s.writeError(w, status, "inspection rejected")
		return
	}
	s.requests.Add(1)
	s.findings.Add(uint64(len(response.Findings)))
	if response.Decision == "block" {
		s.blocked.Add(1)
	}
	for _, finding := range response.Findings {
		if finding.Category == "rate-limit" {
			s.rateLimited.Add(1)
			break
		}
	}
	now := time.Now().UTC()
	s.lastUnix.Store(now.UnixNano())
	s.publishStatus(true)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(response); err != nil {
		s.setError(err)
	}
}
