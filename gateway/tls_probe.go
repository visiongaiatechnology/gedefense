package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// probeLivez verifies the running gateway's /gateway/livez endpoint over TLS 1.3
// using the same PQC-only curve hierarchy (minimum X25519MLKEM768). Host curl
// binaries built against OpenSSL < 3.5 cannot speak ML-KEM and would falsely
// trip the installer rollback gate.
func probeLivez(publicHost, certPath string) error {
	host, port, err := net.SplitHostPort(publicHost)
	if err != nil || host == "" || port == "" {
		return errors.New("probe-livez requires public-host with port")
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return fmt.Errorf("read tls cert: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		return errors.New("tls cert PEM is invalid")
	}
	tlsCfg := hardenedTLSConfig(false)
	tlsCfg.RootCAs = pool
	tlsCfg.ServerName = host
	dialAddr := net.JoinHostPort("127.0.0.1", port)
	transport := &http.Transport{
		TLSClientConfig: tlsCfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, dialAddr)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get("https://" + publicHost + "/gateway/livez")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("livez HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	group := "unknown"
	if resp.TLS != nil {
		group = resp.TLS.CurveID.String()
	}
	fmt.Printf("livez ok tls_group=%s body=%s\n", group, strings.TrimSpace(string(body)))
	return nil
}
