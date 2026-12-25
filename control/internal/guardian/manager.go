// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

type persistedState struct {
	Config  Config         `json:"config"`
	Clients []PairedClient `json:"clients"`
}

type activePairSlot struct {
	tokenHash    [32]byte
	offer        PairOffer
	expiresAt    time.Time
	attemptsLeft int
}

type liveClient struct {
	clientID string
	conn     net.Conn
	mu       sync.Mutex
}

func (c *liveClient) send(msg Message) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	if len(raw)+1 > MaxFrameBytes {
		return errors.New("guardian message exceeds frame bound")
	}
	raw = append(raw, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(WriteTimeout))
	_, err = c.conn.Write(raw)
	return err
}

func (c *liveClient) close() {
	_ = c.conn.Close()
}

type ipBucket struct {
	windowStart time.Time
	count       int
}

// Manager owns the Guardian sender state, pairing lifecycle, QR/file export,
// client whitelist, and default-off PQC-only TLS 1.3 read-only stream server.
type Manager struct {
	dir        string
	statePath  string
	nodeID     string
	version    string
	bootNonce  string
	provider   SnapshotProvider
	audit      func(severity, kind, message string)
	now        func() time.Time

	mu          sync.Mutex
	cfg         Config
	clients     map[string]*PairedClient
	pairSlot    *activePairSlot
	id          *identity
	listener    net.Listener
	listenErr   string
	live        map[*liveClient]struct{}
	rateBuckets map[string]*ipBucket
	stopCh      chan struct{}
	seq         atomic.Uint64
	wg          sync.WaitGroup
}

// NewManager loads or initializes the Guardian sender without opening any port
// unless persisted config has Enabled=true.
func NewManager(dir, nodeID, version string, provider SnapshotProvider, audit func(severity, kind, message string)) (*Manager, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("guardian state directory is required")
	}
	if nodeID == "" {
		nodeID = "gedefense-node"
	}
	if version == "" {
		version = "7.0.0"
	}
	if provider == nil {
		provider = func() Message { return Message{Level: "green"} }
	}
	nonce := make([]byte, 12)
	_, _ = rand.Read(nonce)
	m := &Manager{
		dir:         dir,
		statePath:   filepath.Join(dir, "guardian-state.json"),
		nodeID:      nodeID,
		version:     version,
		bootNonce:   hex.EncodeToString(nonce),
		provider:    provider,
		audit:       audit,
		now:         func() time.Time { return time.Now().UTC() },
		cfg:         DefaultConfig(),
		clients:     make(map[string]*PairedClient),
		live:        make(map[*liveClient]struct{}),
		rateBuckets: make(map[string]*ipBucket),
	}
	if err := m.loadState(); err != nil {
		return nil, err
	}
	id, err := loadOrCreateIdentity(dir, nodeID)
	if err != nil {
		return nil, err
	}
	m.id = id
	if m.cfg.Enabled {
		if startErr := m.startListenerLocked(); startErr != nil {
			m.listenErr = startErr.Error()
		}
	}
	return m, nil
}

func (m *Manager) emitAudit(severity, kind, msg string) {
	if m.audit != nil {
		m.audit(severity, kind, msg)
	}
}

func (m *Manager) loadState() error {
	info, err := os.Lstat(m.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return errors.New("guardian state file must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > 256<<10 {
		return errors.New("guardian state file size outside bounds")
	}
	raw, err := os.ReadFile(m.statePath)
	if err != nil {
		return err
	}
	var st persistedState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("guardian state JSON invalid: %w", err)
	}
	normListen, _, err := ValidateListenAddr(st.Config.ListenAddr)
	if err != nil {
		return err
	}
	st.Config.ListenAddr = normListen
	adv, err := ValidateAdvertisedEndpoint(st.Config.AdvertisedEndpoint)
	if err != nil {
		return err
	}
	st.Config.AdvertisedEndpoint = adv
	m.cfg = st.Config
	for i := range st.Clients {
		if i >= MaxClients {
			break
		}
		c := st.Clients[i]
		c.Connected = false
		m.clients[c.ID] = &c
	}
	return nil
}

func (m *Manager) saveStateLocked() error {
	list := make([]PairedClient, 0, len(m.clients))
	for _, c := range m.clients {
		cp := *c
		cp.Connected = false
		list = append(list, cp)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].PairedAt.Before(list[j].PairedAt) })
	raw, err := json.MarshalIndent(persistedState{Config: m.cfg, Clients: list}, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(m.statePath, append(raw, '\n'), 0o600)
}

// Status returns the non-secret status projection safe for the dashboard API.
func (m *Manager) Status() StatusResponse {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expirePairSlotLocked()
	connectedIDs := make(map[string]bool, len(m.live))
	for lc := range m.live {
		connectedIDs[lc.clientID] = true
	}
	clients := make([]PairedClient, 0, len(m.clients))
	for _, c := range m.clients {
		cp := *c
		cp.Connected = connectedIDs[cp.ID]
		clients = append(clients, cp)
	}
	sort.Slice(clients, func(i, j int) bool { return clients[i].PairedAt.Before(clients[j].PairedAt) })
	pair := PairingStatus{}
	if m.pairSlot != nil {
		exp := m.pairSlot.expiresAt
		rem := int(time.Until(exp).Seconds())
		if rem < 0 {
			rem = 0
		}
		pair = PairingStatus{
			Active:       true,
			ExpiresAt:    &exp,
			RemainingSec: rem,
			AttemptsLeft: m.pairSlot.attemptsLeft,
		}
	}
	return StatusResponse{
		Config:          m.cfg,
		Listening:       m.listener != nil,
		ListenError:     m.listenErr,
		NodeID:          m.nodeID,
		ServerKeySHA256: m.id.serverKeySHA256,
		TLSCertSHA256:   m.id.tlsCertSHA256,
		Pairing:         pair,
		Clients:         clients,
		MaxClients:      MaxClients,
		ConnectedCount:  len(m.live),
		Protocol:        MessageSchema,
		ReadOnly:        true,
	}
}

// UpdateConfig validates, persists, and applies the listener config.
func (m *Manager) UpdateConfig(next Config) (StatusResponse, error) {
	normListen, _, err := ValidateListenAddr(next.ListenAddr)
	if err != nil {
		return m.Status(), err
	}
	adv, err := ValidateAdvertisedEndpoint(next.AdvertisedEndpoint)
	if err != nil {
		return m.Status(), err
	}
	m.mu.Lock()
	prev := m.cfg
	m.cfg = Config{
		Enabled:            next.Enabled,
		ListenAddr:         normListen,
		AdvertisedEndpoint: adv,
	}
	if err := m.saveStateLocked(); err != nil {
		m.cfg = prev
		m.mu.Unlock()
		return m.Status(), err
	}
	if prev.Enabled != m.cfg.Enabled || prev.ListenAddr != m.cfg.ListenAddr {
		m.stopListenerLocked()
		m.listenErr = ""
		if m.cfg.Enabled {
			if startErr := m.startListenerLocked(); startErr != nil {
				m.listenErr = startErr.Error()
			}
		}
	}
	m.mu.Unlock()
	m.emitAudit("info", "guardian.config_updated", fmt.Sprintf("Guardian enabled=%t listen=%s", next.Enabled, normListen))
	return m.Status(), nil
}

func (m *Manager) expirePairSlotLocked() {
	if m.pairSlot == nil {
		return
	}
	if !m.now().Before(m.pairSlot.expiresAt) || m.pairSlot.attemptsLeft <= 0 {
		m.zeroPairSlotLocked()
	}
}

func (m *Manager) zeroPairSlotLocked() {
	if m.pairSlot == nil {
		return
	}
	clear(m.pairSlot.tokenHash[:])
	m.pairSlot.offer.Document.PairToken = ""
	m.pairSlot.offer.Compact = ""
	m.pairSlot = nil
}

func (m *Manager) resolveEndpointsLocked() []string {
	if m.cfg.AdvertisedEndpoint != "" {
		return []string{m.cfg.AdvertisedEndpoint}
	}
	_, port, err := ValidateListenAddr(m.cfg.ListenAddr)
	if err != nil {
		port = DefaultPort
	}
	host, _, splitErr := net.SplitHostPort(m.cfg.ListenAddr)
	if splitErr == nil && host != "" && host != "0.0.0.0" && host != "::" {
		return []string{net.JoinHostPort(host, fmt.Sprintf("%d", port))}
	}
	return []string{fmt.Sprintf("127.0.0.1:%d", port)}
}

// StartPairing mints a fresh single-use 120s CSPRNG pairing offer (replacing any
// previous active token immediately) and renders its local ISO/IEC 18004 QR matrix.
func (m *Manager) StartPairing() (PairOffer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.clients) >= MaxClients {
		return PairOffer{}, fmt.Errorf("maximum paired Guardian clients reached (%d)", MaxClients)
	}
	m.zeroPairSlotLocked()
	tokenBytes := make([]byte, PairTokenBytes)
	if _, err := rand.Read(tokenBytes); err != nil {
		return PairOffer{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256([]byte(token))
	clear(tokenBytes)

	exp := m.now().Add(PairTokenTTL)
	doc := PairDocument{
		Schema:          PairSchema,
		NodeID:          m.nodeID,
		Product:         ProductLinux,
		Endpoints:       m.resolveEndpointsLocked(),
		ServerKeySHA256: m.id.serverKeySHA256,
		TLSCertSHA256:   m.id.tlsCertSHA256,
		PairToken:       token,
		ExpiresAt:       exp.Format(time.RFC3339),
	}
	rawDoc, err := json.Marshal(doc)
	if err != nil {
		return PairOffer{}, err
	}
	compact := CompactPairPrefix + base64.RawURLEncoding.EncodeToString(rawDoc)
	qr, err := EncodeQR([]byte(compact))
	if err != nil {
		return PairOffer{}, err
	}
	offer := PairOffer{
		Document:  doc,
		Compact:   compact,
		QR:        qr,
		ExpiresAt: exp,
		TTLSec:    int(PairTokenTTL.Seconds()),
		Filename:  SafePairFilename(m.nodeID),
	}
	m.pairSlot = &activePairSlot{
		tokenHash:    tokenHash,
		offer:        offer,
		expiresAt:    exp,
		attemptsLeft: MaxPairAttempts,
	}
	m.emitAudit("info", "guardian.pairing_started", "Guardian pairing window opened (120s TTL, single-use token)")
	return offer, nil
}

// ActivePairDocumentBytes returns the JSON attachment bytes for the active
// pairing offer (or mints a fresh one if requested and none is active).
func (m *Manager) ActivePairDocumentBytes(mintIfMissing bool) (filename string, body []byte, err error) {
	m.mu.Lock()
	m.expirePairSlotLocked()
	var offer PairOffer
	have := m.pairSlot != nil
	if have {
		offer = m.pairSlot.offer
	}
	m.mu.Unlock()
	if !have {
		if !mintIfMissing {
			return "", nil, errors.New("no active pairing window")
		}
		offer, err = m.StartPairing()
		if err != nil {
			return "", nil, err
		}
	}
	raw, err := json.MarshalIndent(offer.Document, "", "  ")
	if err != nil {
		return "", nil, err
	}
	return offer.Filename, append(raw, '\n'), nil
}

// CancelPairing immediately invalidates and zeroizes any active pairing token.
func (m *Manager) CancelPairing() {
	m.mu.Lock()
	m.zeroPairSlotLocked()
	m.mu.Unlock()
	m.emitAudit("info", "guardian.pairing_cancelled", "Guardian pairing window cancelled")
}

// RevokeClient deletes a paired client and immediately disconnects any live stream.
func (m *Manager) RevokeClient(id string) error {
	m.mu.Lock()
	if _, ok := m.clients[id]; !ok {
		m.mu.Unlock()
		return errors.New("unknown guardian client")
	}
	delete(m.clients, id)
	for lc := range m.live {
		if lc.clientID == id {
			lc.close()
			delete(m.live, lc)
		}
	}
	err := m.saveStateLocked()
	m.mu.Unlock()
	m.emitAudit("info", "guardian.client_revoked", "Guardian client revoked: "+id)
	return err
}

// BroadcastAlert pushes a single sanitized read-only alert immediately to all
// currently authenticated Guardian clients.
func (m *Manager) BroadcastAlert(severity, code, action string, mitigated bool, summary string) {
	msg := Message{
		Schema:    MessageSchema,
		Type:      "alert",
		NodeID:    m.nodeID,
		Product:   ProductLinux,
		Version:   m.version,
		BootNonce: m.bootNonce,
		Seq:       m.seq.Add(1),
		SentAt:    m.now().Format(time.RFC3339),
		Severity:  TruncateSummary(severity, 16),
		Code:      TruncateSummary(code, 64),
		Action:    TruncateSummary(action, 32),
		Mitigated: mitigated,
		Summary:   TruncateSummary(summary, 240),
	}
	m.broadcast(msg)
}

func (m *Manager) broadcast(msg Message) {
	m.mu.Lock()
	targets := make([]*liveClient, 0, len(m.live))
	for lc := range m.live {
		targets = append(targets, lc)
	}
	m.mu.Unlock()
	for _, lc := range targets {
		if err := lc.send(msg); err != nil {
			lc.close()
		}
	}
}

func (m *Manager) buildSnapshotMessage(msgType string) Message {
	msg := m.provider()
	msg.Schema = MessageSchema
	msg.Type = msgType
	msg.NodeID = m.nodeID
	msg.Product = ProductLinux
	msg.Version = m.version
	msg.BootNonce = m.bootNonce
	msg.Seq = m.seq.Add(1)
	msg.SentAt = m.now().Format(time.RFC3339)
	msg.Summary = TruncateSummary(msg.Summary, 240)
	return msg
}

// ListenAddr returns the active bound address (useful for tests using :0).
func (m *Manager) ListenAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listener == nil {
		return ""
	}
	return m.listener.Addr().String()
}

// Close shuts down the listener, disconnects all clients, zeroizes secrets.
func (m *Manager) Close() {
	m.mu.Lock()
	m.stopListenerLocked()
	m.zeroPairSlotLocked()
	if m.id != nil && m.id.mlPriv != nil {
		m.id.mlPriv.Zeroize()
	}
	m.mu.Unlock()
	m.wg.Wait()
}

func (m *Manager) startListenerLocked() error {
	ln, err := net.Listen("tcp", m.cfg.ListenAddr)
	if err != nil {
		return err
	}
	tlsLn := tls.NewListener(ln, pqOnlyTLSConfig(m.id.tlsCert))
	m.listener = tlsLn
	m.stopCh = make(chan struct{})
	stopCh := m.stopCh
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		for {
			conn, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				select {
				case <-stopCh:
					return
				default:
					return
				}
			}
			m.wg.Add(1)
			go func(c net.Conn) {
				defer m.wg.Done()
				m.handleConn(c, stopCh)
			}(conn)
		}
	}()
	return nil
}

func (m *Manager) stopListenerLocked() {
	if m.stopCh != nil {
		close(m.stopCh)
		m.stopCh = nil
	}
	if m.listener != nil {
		_ = m.listener.Close()
		m.listener = nil
	}
	for lc := range m.live {
		lc.close()
		delete(m.live, lc)
	}
}

func (m *Manager) allowHandshake(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	// Bound table growth under spoofed floods.
	if len(m.rateBuckets) > 1024 {
		for k, b := range m.rateBuckets {
			if now.Sub(b.windowStart) > 5*time.Second {
				delete(m.rateBuckets, k)
			}
		}
	}
	b, ok := m.rateBuckets[host]
	if !ok || now.Sub(b.windowStart) >= time.Second {
		m.rateBuckets[host] = &ipBucket{windowStart: now, count: 1}
		return true
	}
	if b.count >= MaxHandshakesPerS {
		return false
	}
	b.count++
	return true
}

type clientHelloFrame struct {
	Op              string `json:"op"` // pair | auth
	Token           string `json:"token,omitempty"`
	Label           string `json:"label,omitempty"`
	ClientMLDSA87   string `json:"client_mldsa87_pub,omitempty"`
	ClientKeySHA256 string `json:"client_key_sha256,omitempty"`
	SignatureB64    string `json:"signature,omitempty"`
}

func (m *Manager) handleConn(rawConn net.Conn, stopCh <-chan struct{}) {
	defer rawConn.Close()
	if !m.allowHandshake(rawConn.RemoteAddr().String()) {
		return
	}
	_ = rawConn.SetDeadline(time.Now().Add(HandshakeTimeout))
	tlsConn, ok := rawConn.(*tls.Conn)
	if !ok {
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		return
	}

	// Send server challenge nonce before any client frame is trusted.
	nonce := make([]byte, AuthNonceBytes)
	if _, err := rand.Read(nonce); err != nil {
		return
	}
	challengeMsg, _ := json.Marshal(map[string]any{
		"schema":            MessageSchema,
		"type":              "challenge",
		"node_id":           m.nodeID,
		"server_key_sha256": m.id.serverKeySHA256,
		"nonce":             base64.RawURLEncoding.EncodeToString(nonce),
	})
	if _, err := tlsConn.Write(append(challengeMsg, '\n')); err != nil {
		return
	}

	reader := bufio.NewReader(io.LimitReader(tlsConn, MaxHandshakeFrameBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil || len(line) > MaxHandshakeFrameBytes {
		return
	}
	var hello clientHelloFrame
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hello); err != nil {
		return
	}
	switch hello.Op {
	case "pair":
		m.handlePairFrame(tlsConn, hello)
	case "auth":
		m.handleAuthStream(tlsConn, reader, nonce, hello, stopCh)
	default:
		return
	}
}

func (m *Manager) handlePairFrame(conn net.Conn, hello clientHelloFrame) {
	presentedHash := sha256.Sum256([]byte(hello.Token))

	m.mu.Lock()
	m.expirePairSlotLocked()
	if m.pairSlot == nil {
		m.mu.Unlock()
		_, _ = conn.Write([]byte(`{"ok":false,"error":"no active pairing window"}` + "\n"))
		return
	}
	if subtle.ConstantTimeCompare(presentedHash[:], m.pairSlot.tokenHash[:]) != 1 {
		m.pairSlot.attemptsLeft--
		if m.pairSlot.attemptsLeft <= 0 {
			m.zeroPairSlotLocked()
		}
		m.mu.Unlock()
		_, _ = conn.Write([]byte(`{"ok":false,"error":"pairing rejected"}` + "\n"))
		return
	}
	if len(m.clients) >= MaxClients {
		m.zeroPairSlotLocked()
		m.mu.Unlock()
		_, _ = conn.Write([]byte(`{"ok":false,"error":"client limit reached"}` + "\n"))
		return
	}
	// Decode and validate the ML-DSA-87 public key only after confirming an
	// active pairing window and matching the 256-bit single-use token.
	pubRaw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(hello.ClientMLDSA87))
	if decErr != nil || len(pubRaw) != pqc.MLDSA87PublicKeySize {
		m.pairSlot.attemptsLeft--
		if m.pairSlot.attemptsLeft <= 0 {
			m.zeroPairSlotLocked()
		}
		m.mu.Unlock()
		_, _ = conn.Write([]byte(`{"ok":false,"error":"invalid public key"}` + "\n"))
		return
	}
	if _, err := pqc.DecodePublicKey(pubRaw); err != nil {
		m.pairSlot.attemptsLeft--
		if m.pairSlot.attemptsLeft <= 0 {
			m.zeroPairSlotLocked()
		}
		m.mu.Unlock()
		_, _ = conn.Write([]byte(`{"ok":false,"error":"invalid public key"}` + "\n"))
		return
	}
	keySum := sha256.Sum256(pubRaw)
	keySHA := hex.EncodeToString(keySum[:])
	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	clientID := hex.EncodeToString(idBytes)
	client := &PairedClient{
		ID:              clientID,
		Label:           SanitizeClientLabel(hello.Label),
		ClientKeySHA256: keySHA,
		MLDSA87PubB64:   base64.StdEncoding.EncodeToString(pubRaw),
		PairedAt:        m.now(),
	}
	m.clients[clientID] = client
	m.zeroPairSlotLocked() // single-use: consumed immediately
	saveErr := m.saveStateLocked()
	m.mu.Unlock()
	if saveErr != nil {
		_, _ = conn.Write([]byte(`{"ok":false,"error":"persist failed"}` + "\n"))
		return
	}
	m.emitAudit("info", "guardian.client_paired", fmt.Sprintf("Guardian client paired: %s (%s)", client.Label, client.ID))
	ack, _ := json.Marshal(map[string]any{"ok": true, "client_id": clientID, "node_id": m.nodeID})
	_, _ = conn.Write(append(ack, '\n'))
}

func (m *Manager) handleAuthStream(conn net.Conn, reader *bufio.Reader, nonce []byte, hello clientHelloFrame, stopCh <-chan struct{}) {
	keySHA := strings.ToLower(strings.TrimSpace(hello.ClientKeySHA256))
	m.mu.Lock()
	var matched *PairedClient
	for _, c := range m.clients {
		if subtle.ConstantTimeCompare([]byte(c.ClientKeySHA256), []byte(keySHA)) == 1 {
			cp := *c
			matched = &cp
			break
		}
	}
	m.mu.Unlock()
	if matched == nil {
		return
	}
	pubRaw, err := base64.StdEncoding.DecodeString(matched.MLDSA87PubB64)
	if err != nil {
		return
	}
	mlPub, err := pqc.DecodePublicKey(pubRaw)
	if err != nil {
		return
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(hello.SignatureB64))
	if err != nil || len(sig) != pqc.MLDSA87SignatureSize {
		return
	}
	signedPayload := append([]byte(m.id.serverKeySHA256+":"), nonce...)
	if err := pqc.Verify(mlPub, AuthDomain, signedPayload, sig); err != nil {
		return
	}

	lc := &liveClient{clientID: matched.ID, conn: conn}
	m.mu.Lock()
	c, ok := m.clients[matched.ID]
	if !ok {
		m.mu.Unlock()
		return
	}
	c.LastSeen = m.now()
	_ = m.saveStateLocked()
	// Guarantee at most one live stream per paired device ID by evicting stale sockets.
	for existing := range m.live {
		if existing.clientID == matched.ID {
			existing.close()
			delete(m.live, existing)
		}
	}
	m.live[lc] = struct{}{}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		delete(m.live, lc)
		m.mu.Unlock()
	}()

	// Clear handshake deadline; subsequent writes use WriteTimeout.
	_ = conn.SetDeadline(time.Time{})
	if err := lc.send(m.buildSnapshotMessage("snapshot")); err != nil {
		return
	}

	// Strictly read-only: ANY byte written by the client after auth terminates
	// the connection immediately (zero command surface).
	readViolation := make(chan struct{}, 1)
	go func() {
		var buf [1]byte
		_, _ = reader.Read(buf[:])
		select {
		case readViolation <- struct{}{}:
		default:
		}
	}()

	ticker := time.NewTicker(HeartbeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-readViolation:
			return
		case <-ticker.C:
			if err := lc.send(m.buildSnapshotMessage("heartbeat")); err != nil {
				return
			}
		}
	}
}
