// STATUS: DIAMANT VGT SUPREME
package l7

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/config"
	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

func (s *L7Service) SetTLSFindingSink(sink func(string, TLSClientHelloSummary, []L7Finding, time.Time)) {
	s.tlsSinkMu.Lock()
	s.tlsSink = sink
	s.tlsSinkMu.Unlock()
}

func (s *L7Service) inspectTLSClientHello(w http.ResponseWriter, r *http.Request) {
	s.active.Add(1)
	defer s.active.Add(-1)
	snapshot := s.snapshot()
	if snapshot == nil || !snapshot.cfg.TLSEnabled {
		s.writeError(w, http.StatusNotFound, "TLS inspection disabled")
		return
	}
	if !s.authorized(r.Context()) {
		s.rejected.Add(1)
		s.writeError(w, http.StatusForbidden, "request rejected")
		return
	}
	maxEnvelope := int64(((snapshot.cfg.TLSMaxClientHelloBytes + 2) / 3 * 4) + (16 << 10))
	body := http.MaxBytesReader(w, r.Body, maxEnvelope)
	defer body.Close()
	decoder := json.NewDecoder(body)
	decoder.DisallowUnknownFields()
	var request L7TLSClientHelloRequest
	if err := decoder.Decode(&request); err != nil || ensureJSONEOF(decoder) != nil {
		s.rejected.Add(1)
		s.setTLSError(errors.New("invalid TLS inspection envelope"))
		s.writeError(w, http.StatusBadRequest, "invalid TLS inspection envelope")
		return
	}
	if request.Version != l7ProtocolVersion || net.ParseIP(request.ClientIP) == nil {
		s.rejected.Add(1)
		s.setTLSError(errors.New("invalid TLS inspection metadata"))
		s.writeError(w, http.StatusBadRequest, "invalid TLS inspection metadata")
		return
	}
	decodedLen := base64.StdEncoding.DecodedLen(len(request.ClientHelloBase64))
	if decodedLen <= 0 || decodedLen > snapshot.cfg.TLSMaxClientHelloBytes {
		s.rejected.Add(1)
		s.setTLSError(ErrL7ResourceLimit)
		s.writeError(w, http.StatusRequestEntityTooLarge, "TLS ClientHello exceeds configured bound")
		return
	}
	payload := make([]byte, decodedLen)
	n, err := base64.StdEncoding.Strict().Decode(payload, []byte(request.ClientHelloBase64))
	if err != nil || n <= 0 || n > snapshot.cfg.TLSMaxClientHelloBytes {
		s.rejected.Add(1)
		s.setTLSError(errors.New("invalid TLS ClientHello base64"))
		s.writeError(w, http.StatusBadRequest, "invalid TLS ClientHello payload")
		return
	}
	payload = payload[:n]
	now := time.Now().UTC()
	summary, findings, err := s.engine.InspectTLSHandshake(request.ClientIP, payload, now)
	if err != nil {
		s.rejected.Add(1)
		s.setTLSError(err)
		status := http.StatusBadRequest
		if errors.Is(err, ErrL7ResourceLimit) {
			status = http.StatusRequestEntityTooLarge
		}
		s.writeError(w, status, "TLS inspection rejected")
		return
	}
	// The ClientIP in this envelope is asserted by a peer that passed
	// l7PeerAuthorized (SO_PEERCRED + explicit identity policy); it is
	// peer-attested producer metadata, never a free-form header from an
	// unauthenticated caller (F-06 / CHAIN-002).
	s.tlsHandshakes.Add(1)
	s.tlsFindings.Add(uint64(len(findings)))
	s.tlsLastUnix.Store(now.UnixNano())
	s.clearTLSError()
	s.publishStatus(true)

	s.tlsSinkMu.RLock()
	sink := s.tlsSink
	s.tlsSinkMu.RUnlock()
	if sink != nil && len(findings) > 0 {
		sink(net.ParseIP(request.ClientIP).String(), summary, findings, now)
	}

	decision := "allow"
	if len(findings) > 0 {
		decision = "observe"
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(L7TLSClientHelloResponse{Decision: decision, Summary: summary, Findings: findings}); err != nil {
		s.setTLSError(err)
	}
}

func (s *L7Service) setTLSError(err error) {
	if err == nil {
		return
	}
	s.tlsLastErrMu.Lock()
	s.tlsLastErr = err.Error()
	s.tlsLastErrMu.Unlock()
	s.publishStatus(true)
}

func (s *L7Service) clearTLSError() {
	s.tlsLastErrMu.Lock()
	s.tlsLastErr = ""
	s.tlsLastErrMu.Unlock()
}

func ensureJSONEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	return errors.New("multiple json values are not allowed")
}

func (s *L7Service) health(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(r.Context()) {
		s.writeError(w, http.StatusForbidden, "request rejected")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	status := s.state.SnapshotL7()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "ok", "protocol": l7ProtocolVersion, "coverage": status.Coverage,
		"traffic_path_verified": status.TrafficPathVerified, "tls_enabled": status.TLSEnabled,
		"tls_path_verified": status.TLSPathVerified,
	})
}

func (s *L7Service) authorized(ctx context.Context) bool {
	snapshot := s.snapshot()
	if snapshot == nil {
		return false
	}
	return l7PeerAuthorizedWithGroup(snapshot.cfg, ctx, s.peerGID)
}

// l7PeerAuthorized is the legacy entry point kept for callers that do not have a
// resolved socket-group GID.
func l7PeerAuthorized(cfg config.L7Config, ctx context.Context) bool {
	return l7PeerAuthorizedWithGroup(cfg, ctx, 0)
}

// l7PeerAuthorizedWithGroup is the single fail-closed L7 caller authorization.
//
// F-06 / CHAIN-002: authorization never succeeds on socket permissions alone.
// A peer must present kernel-attested SO_PEERCRED credentials AND match either
// one of the configured UID/GID allowlist entries or the resolved primary GID of
// the configured socket_group. When no identity policy is available every
// caller is rejected.
func l7PeerAuthorizedWithGroup(cfg config.L7Config, ctx context.Context, socketGID uint32) bool {
	cred, ok := ctx.Value(l7PeerContextKey{}).(PeerCredentials)
	if !ok || cred.PID <= 0 {
		return false
	}
	for _, uid := range cfg.AllowedPeerUIDs {
		if cred.UID == uid {
			return true
		}
	}
	for _, gid := range cfg.AllowedPeerGIDs {
		if cred.GID == gid {
			return true
		}
	}
	if socketGID != 0 && cred.GID == socketGID {
		return true
	}
	// Linux SO_PEERCRED reports only the peer's UID, PID and *primary* GID. A
	// webserver worker commonly joins the L7 socket group as a supplementary
	// group instead; ignoring that made nginx receive an opaque 403 from the
	// inline edge. /proc/<pid>/status is kernel-attested for the same peer PID,
	// and supplementary group membership cannot be set by an unprivileged
	// process, so this remains a credential check rather than a header trust.
	if socketGID != 0 && l7PeerHasSupplementaryGroup(cred.PID, socketGID) {
		return true
	}
	for _, gid := range cfg.AllowedPeerGIDs {
		if l7PeerHasSupplementaryGroup(cred.PID, gid) {
			return true
		}
	}
	return false
}

// l7PeerHasSupplementaryGroup reads the bounded Groups line of the
// kernel-attested peer process. A missing or malformed file denies access.
func l7PeerHasSupplementaryGroup(pid int32, gid uint32) bool {
	if pid <= 0 {
		return false
	}
	file, err := os.Open(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 256<<10))
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "Groups:") {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "Groups:")))
		for _, field := range fields {
			value, err := strconv.ParseUint(field, 10, 32)
			if err == nil && uint32(value) == gid {
				return true
			}
		}
		return false
	}
	return false
}

// l7SelfTestPeerAuthorized admits only the control process's own kernel-attested
// identity on the reserved self-test request path. The self-test needs to prove the
// real edge/inspect path, but a deployment must not have to grant the control UID a
// permanent producer authorization just to let its startup health check run.
//
// FIND-022: the historical admission token was the fixed header value "1", which
// turned any same-UID process into an authorised producer for /v1/inspect. The
// request now has to present a process-local, cryptographically random token that
// is generated on first use and never logged, and the kernel-attested peer must be
// this very process (same UID, same PID). The reserved path keeps the bypass from
// becoming a general same-UID route; external producers still need an explicit
// policy entry.
const l7SelfTestHeaderName = "X-Gedefense-Self-Test"

var (
	l7SelfTestTokenOnce sync.Once
	l7SelfTestToken     string
)

// l7SelfTestHeaderValue returns the ephemeral in-process self-test token. It is
// generated once from crypto/rand; a random-source failure leaves it empty, which
// makes every self-test request fail closed.
func l7SelfTestHeaderValue() string {
	l7SelfTestTokenOnce.Do(func() {
		token, err := secguard.RandomBytesHex(32)
		if err != nil {
			l7SelfTestToken = ""
			return
		}
		l7SelfTestToken = token
	})
	return l7SelfTestToken
}

func l7SelfTestPeerAuthorized(ctx context.Context, request *http.Request) bool {
	if request == nil {
		return false
	}
	token := l7SelfTestHeaderValue()
	if token == "" {
		return false
	}
	supplied := strings.TrimSpace(request.Header.Get(l7SelfTestHeaderName))
	if supplied == "" || !secguard.TokenEqual(supplied, token) {
		return false
	}
	cred, ok := ctx.Value(l7PeerContextKey{}).(PeerCredentials)
	if !ok || cred.PID <= 0 || cred.UID != uint32(os.Geteuid()) {
		return false
	}
	// Only this process itself may use the self-test bypass: the probe runs on a
	// goroutine of the control process, so SO_PEERCRED must report its PID.
	if cred.PID != int32(os.Getpid()) {
		return false
	}
	if request.URL == nil {
		return false
	}
	return request.URL.Path == l7SelfTestPath || request.URL.Path == "/v1/inspect"
}

// resolveL7SocketGroupGID resolves the configured socket group to a GID. A
// resolution failure yields 0, which disables the group path: the explicit
// UID/GID allowlists remain the only authorization path (fail closed).
func resolveL7SocketGroupGID(groupName string) uint32 {
	trimmed := strings.TrimSpace(groupName)
	if trimmed == "" {
		return 0
	}
	group, err := user.LookupGroup(trimmed)
	if err != nil {
		return 0
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil || gid < 0 || gid > 1<<31-1 {
		return 0
	}
	return uint32(gid)
}

func (s *L7Service) writeError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}

func (s *L7Service) setError(err error) {
	if err == nil {
		return
	}
	s.lastErrMu.Lock()
	s.lastErr = err.Error()
	s.lastErrMu.Unlock()
	s.publishStatus(false)
}

// describeL7Coverage turns a coverage verdict into the sentence an operator reads. It is
// a pure function of the verdict alone, so the publisher and the snapshot can both derive
// the reason without one of them having to own it.
