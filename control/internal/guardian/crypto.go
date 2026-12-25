// STATUS: DIAMANT VGT SUPREME
// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only

package guardian

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/pqc"
)

// identity holds the Guardian sender's long-lived ML-DSA-87 identity key and
// its dedicated TLS 1.3 transport certificate (minimum X25519MLKEM768 KEX).
type identity struct {
	mlPriv          *pqc.PrivateKey
	mlPub           *pqc.PublicKey
	serverKeySHA256 string
	tlsCert         tls.Certificate
	tlsCertSHA256   string
}

func loadOrCreateIdentity(dir, nodeID string) (*identity, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	seedPath := filepath.Join(dir, "identity.mldsa87.seed")
	mlPriv, mlPub, err := loadOrCreateMLDSA87(seedPath)
	if err != nil {
		return nil, err
	}
	pubSum := sha256.Sum256(mlPub.Encode())
	certPath := filepath.Join(dir, "transport.crt")
	keyPath := filepath.Join(dir, "transport.key")
	tlsCert, certSHA, err := loadOrCreateTransportCert(certPath, keyPath, nodeID)
	if err != nil {
		mlPriv.Zeroize()
		return nil, err
	}
	return &identity{
		mlPriv:          mlPriv,
		mlPub:           mlPub,
		serverKeySHA256: hex.EncodeToString(pubSum[:]),
		tlsCert:         tlsCert,
		tlsCertSHA256:   certSHA,
	}, nil
}

func loadOrCreateMLDSA87(path string) (*pqc.PrivateKey, *pqc.PublicKey, error) {
	info, err := os.Lstat(path)
	if err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return nil, nil, errors.New("guardian identity key must be a regular non-symlink file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			return nil, nil, errors.New("guardian identity key must be mode 0600")
		}
		seed, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, nil, readErr
		}
		priv, decErr := pqc.DecodePrivateKey(seed)
		clear(seed)
		if decErr != nil {
			return nil, nil, decErr
		}
		pub, pubErr := priv.PublicKey()
		if pubErr != nil {
			priv.Zeroize()
			return nil, nil, pubErr
		}
		return priv, pub, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	priv, pub, genErr := pqc.GenerateKey()
	if genErr != nil {
		return nil, nil, genErr
	}
	seed, encErr := priv.Encode()
	if encErr != nil {
		priv.Zeroize()
		return nil, nil, encErr
	}
	writeErr := atomicWriteFile(path, seed, 0o600)
	clear(seed)
	if writeErr != nil {
		priv.Zeroize()
		return nil, nil, writeErr
	}
	return priv, pub, nil
}

func loadOrCreateTransportCert(certPath, keyPath, nodeID string) (tls.Certificate, string, error) {
	if certInfo, err := os.Lstat(certPath); err == nil {
		if certInfo.Mode()&os.ModeSymlink != 0 || !certInfo.Mode().IsRegular() {
			return tls.Certificate{}, "", errors.New("guardian TLS cert must be a regular non-symlink file")
		}
		keyInfo, kerr := os.Lstat(keyPath)
		if kerr != nil || keyInfo.Mode()&os.ModeSymlink != 0 || !keyInfo.Mode().IsRegular() || keyInfo.Mode().Perm()&0o077 != 0 {
			return tls.Certificate{}, "", errors.New("guardian TLS key must be a regular 0600 non-symlink file")
		}
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, "", err
		}
		sum := sha256.Sum256(cert.Certificate[0])
		return cert, hex.EncodeToString(sum[:]), nil
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	cn := nodeID
	if cn == "" {
		cn = "gedefense-guardian"
	}
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"VisionGaia Technology Guardian"}},
		NotBefore:             time.Now().UTC().Add(-5 * time.Minute),
		NotAfter:              time.Now().UTC().AddDate(2, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", cn},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := atomicWriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := atomicWriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return cert, hex.EncodeToString(sum[:]), nil
}

// pqOnlyTLSConfig enforces TLS 1.3 with post-quantum ML-KEM key exchange only
// (no classical-only X25519/P-256/P-384 curves).
func pqOnlyTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{
			tls.MLKEM1024,
			tls.SecP384r1MLKEM1024,
			tls.X25519MLKEM768,
		},
	}
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symlink: %s", path)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
