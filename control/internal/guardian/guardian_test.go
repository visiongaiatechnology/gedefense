// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

func TestEndpointAndFilenameValidation(t *testing.T) {
	t.Parallel()
	good := []string{
		"example.com:9846",
		"192.168.1.10:9846",
		"[2001:db8::1]:9846",
	}
	for _, ep := range good {
		if _, err := ValidateAdvertisedEndpoint(ep); err != nil {
			t.Fatalf("expected valid endpoint %q, got %v", ep, err)
		}
	}
	bad := []string{
		"https://example.com:9846",
		"example.com:9846/admin",
		"user@example.com:9846",
		"example.com:80",
		"0.0.0.0:9846",
		"example.com:9846\r\nX-Injected: 1",
		"example.com:9846?foo=bar",
		"[fe80::1%eth0]:9846",
		"[fe80::1]:9846",
		"169.254.169.254:9846",
		"100.100.100.200:9846",
		"168.63.129.16:9846",
		"192.0.0.192:9846",
		"[fd00:ec2::254]:9846",
		"[::ffff:169.254.169.254]:9846",
		"[::ffff:168.63.129.16]:9846",
	}
	for _, ep := range bad {
		if _, err := ValidateAdvertisedEndpoint(ep); err == nil {
			t.Fatalf("expected invalid endpoint %q to be rejected", ep)
		}
	}
	if _, _, err := ValidateListenAddr("[fe80::1%eth0]:9846"); err == nil {
		t.Fatal("expected IPv6 zone ID listen address to be rejected")
	}
	fn := SafePairFilename("../../evil\"\r\nnode")
	if strings.ContainsAny(fn, "/\\\"'\r\n") || !strings.HasSuffix(fn, ".vgtg.json") {
		t.Fatalf("unsafe filename produced: %q", fn)
	}
}

func TestQREncoderProducesValidMatrix(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("vgtg1:AbCdEf0123456789", 10)
	qr, err := EncodeQR([]byte(payload))
	if err != nil {
		t.Fatalf("EncodeQR failed: %v", err)
	}
	if qr.Version < 1 || qr.Version > 20 {
		t.Fatalf("unexpected QR version: %d", qr.Version)
	}
	if len(qr.Rows) != qr.Size || qr.Size != qr.Version*4+17+8 {
		t.Fatalf("QR dimension mismatch: version=%d size=%d rows=%d", qr.Version, qr.Size, len(qr.Rows))
	}
	// Verify quiet zone row 0 is all '0' and top-left finder pattern corner is '1'.
	if strings.Contains(qr.Rows[0], "1") {
		t.Fatal("quiet zone row 0 must be blank")
	}
	if qr.Rows[4][4] != '1' || qr.Rows[4][10] != '1' || qr.Rows[7][7] != '1' {
		t.Fatalf("top-left finder pattern invalid: row4=%s", qr.Rows[4][:12])
	}
}

func TestGuardianDefaultOffAndPairingStreamRevoke(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	mgr, err := NewManager(dir, "test-node", "7.0.0", func() Message {
		return Message{Level: "green", Phase: "enforce", ProtectionLevel: "full", ModulesActive: 18, ModulesTotal: 18}
	}, nil)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// Default-off: zero listening socket.
	if st := mgr.Status(); st.Listening || st.Config.Enabled {
		t.Fatalf("Guardian must default to off, got %+v", st)
	}

	// Pick an unprivileged ephemeral port on loopback (>= 1024).
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freeAddr := probe.Addr().String()
	_ = probe.Close()

	// Use a deterministic clock inside the package test before starting the
	// listener goroutine so rate limiting is tested without sleeps or races.
	var clockMu sync.Mutex
	fakeNow := time.Now().UTC()
	mgr.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return fakeNow
	}
	advanceClock := func() {
		clockMu.Lock()
		fakeNow = fakeNow.Add(2 * time.Second)
		clockMu.Unlock()
	}

	// Enable on loopback port.
	st, err := mgr.UpdateConfig(Config{Enabled: true, ListenAddr: freeAddr, AdvertisedEndpoint: freeAddr})
	if err != nil || !st.Listening {
		t.Fatalf("enable Guardian failed: st=%+v err=%v", st, err)
	}
	addr := mgr.ListenAddr()

	// Classical-only X25519 TLS client must be rejected.
	if conn, err := tls.Dial("tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
	}); err == nil {
		_ = conn.Close()
		t.Fatal("classical-only X25519 client succeeded against PQC-only Guardian")
	}
	advanceClock()

	dialPQC := func() (*tls.Conn, string) {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		})
		if err != nil {
			t.Fatalf("PQC dial failed: %v", err)
		}
		rd := bufio.NewReader(c)
		line, err := rd.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read challenge: %v", err)
		}
		var ch struct {
			Nonce string `json:"nonce"`
		}
		if err := json.Unmarshal(line, &ch); err != nil {
			t.Fatalf("parse challenge: %v", err)
		}
		return c, ch.Nonce
	}

	// Start pairing window and verify download bytes & QR matrix.
	offer, err := mgr.StartPairing()
	if err != nil {
		t.Fatalf("StartPairing: %v", err)
	}
	if offer.QR.Size == 0 || !strings.HasPrefix(offer.Compact, CompactPairPrefix) {
		t.Fatalf("incomplete pairing offer: %+v", offer.Filename)
	}
	fn, rawFile, err := mgr.ActivePairDocumentBytes(false)
	if err != nil || len(rawFile) == 0 || !strings.HasSuffix(fn, ".vgtg.json") {
		t.Fatalf("ActivePairDocumentBytes failed: fn=%q err=%v", fn, err)
	}

	// Generate client ML-DSA-87 identity.
	clientPriv, clientPub, err := pqc.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientPubRaw := clientPub.Encode()
	clientSum := sha256.Sum256(clientPubRaw)
	clientSHA := hex.EncodeToString(clientSum[:])

	// Pair with the valid one-time token.
	pconn, _ := dialPQC()
	pairReq, _ := json.Marshal(clientHelloFrame{
		Op:            "pair",
		Token:         offer.Document.PairToken,
		Label:         "Test PC",
		ClientMLDSA87: base64.StdEncoding.EncodeToString(clientPubRaw),
	})
	_, _ = pconn.Write(append(pairReq, '\n'))
	ackLine, err := bufio.NewReader(pconn).ReadBytes('\n')
	_ = pconn.Close()
	if err != nil || !strings.Contains(string(ackLine), `"ok":true`) {
		t.Fatalf("pair ack failed: %q err=%v", string(ackLine), err)
	}
	var ack struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(ackLine, &ack)

	// Reusing the single-use token must fail.
	advanceClock()
	rconn, _ := dialPQC()
	_, _ = rconn.Write(append(pairReq, '\n'))
	rack, _ := bufio.NewReader(rconn).ReadBytes('\n')
	_ = rconn.Close()
	if strings.Contains(string(rack), `"ok":true`) {
		t.Fatalf("replayed single-use pairing token succeeded: %s", string(rack))
	}

	// FIND-006: Without an active pairing window, malformed pubkey must be rejected
	// at the pairSlot check before ML-DSA decoding.
	advanceClock()
	nconn, _ := dialPQC()
	badPairReq, _ := json.Marshal(clientHelloFrame{
		Op:            "pair",
		Token:         "unused-token",
		ClientMLDSA87: "not-valid-base64!!!",
	})
	_, _ = nconn.Write(append(badPairReq, '\n'))
	nack, _ := bufio.NewReader(nconn).ReadBytes('\n')
	_ = nconn.Close()
	if !strings.Contains(string(nack), `"no active pairing window"`) {
		t.Fatalf("expected pairSlot check before pubkey decode, got: %q", string(nack))
	}

	// Authenticate with ML-DSA-87 challenge-response and receive read-only snapshot.
	advanceClock()
	sconn, nonceB64 := dialPQC()
	nonce, _ := base64.RawURLEncoding.DecodeString(nonceB64)
	signedPayload := append([]byte(st.ServerKeySHA256+":"), nonce...)
	sig, err := pqc.Sign(clientPriv, AuthDomain, signedPayload)
	if err != nil {
		t.Fatal(err)
	}
	authReq, _ := json.Marshal(clientHelloFrame{
		Op:              "auth",
		ClientKeySHA256: clientSHA,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(sig),
	})
	_, _ = sconn.Write(append(authReq, '\n'))
	srd := bufio.NewReader(sconn)
	snapLine, err := srd.ReadBytes('\n')
	if err != nil || !strings.Contains(string(snapLine), `"type":"snapshot"`) {
		t.Fatalf("snapshot read failed: %q err=%v", string(snapLine), err)
	}

	// FIND-005: Reconnecting with the same clientID must evict the old stream so
	// ConnectedCount stays exactly 1 and the first socket closes.
	advanceClock()
	sconn2, nonceB642 := dialPQC()
	nonce2, _ := base64.RawURLEncoding.DecodeString(nonceB642)
	sig2, err := pqc.Sign(clientPriv, AuthDomain, append([]byte(st.ServerKeySHA256+":"), nonce2...))
	if err != nil {
		t.Fatal(err)
	}
	authReq2, _ := json.Marshal(clientHelloFrame{
		Op:              "auth",
		ClientKeySHA256: clientSHA,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(sig2),
	})
	_, _ = sconn2.Write(append(authReq2, '\n'))
	srd2 := bufio.NewReader(sconn2)
	snapLine2, err := srd2.ReadBytes('\n')
	if err != nil || !strings.Contains(string(snapLine2), `"type":"snapshot"`) {
		t.Fatalf("second snapshot read failed: %q err=%v", string(snapLine2), err)
	}
	if got := mgr.Status().ConnectedCount; got != 1 {
		t.Fatalf("ConnectedCount after same-client reconnect = %d, want 1", got)
	}
	_ = sconn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srd.ReadByte(); err == nil {
		t.Fatal("evicted first stream remained open after reconnect")
	}
	_ = sconn.Close()

	// Attempting to send ANY command byte after auth must terminate the stream.
	_, _ = sconn2.Write([]byte("stop\n"))
	_ = sconn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := srd2.ReadByte(); err == nil {
		t.Fatal("read-only violation did not close the Guardian stream")
	}
	_ = sconn2.Close()

	// Revoke immediately blocks reconnect.
	if err := mgr.RevokeClient(ack.ClientID); err != nil {
		t.Fatalf("RevokeClient: %v", err)
	}
	advanceClock()
	vconn, vnonceB64 := dialPQC()
	vnonce, _ := base64.RawURLEncoding.DecodeString(vnonceB64)
	vsig, _ := pqc.Sign(clientPriv, AuthDomain, append([]byte(st.ServerKeySHA256+":"), vnonce...))
	vauth, _ := json.Marshal(clientHelloFrame{
		Op:              "auth",
		ClientKeySHA256: clientSHA,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(vsig),
	})
	_, _ = vconn.Write(append(vauth, '\n'))
	_ = vconn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if line, err := bufio.NewReader(vconn).ReadBytes('\n'); err == nil && len(line) > 0 {
		t.Fatalf("revoked client still received data: %q", string(line))
	}
	_ = vconn.Close()
}

func TestGuardianSymlinkStateRejected(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.json")
	_ = os.WriteFile(realFile, []byte(`{}`), 0o600)
	_ = os.Symlink(realFile, filepath.Join(dir, "guardian-state.json"))
	if _, err := NewManager(dir, "node", "7.0.0", nil, nil); err == nil {
		t.Fatal("symlinked guardian state file was accepted")
	}
}
