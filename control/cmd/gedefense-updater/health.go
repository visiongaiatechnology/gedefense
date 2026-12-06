package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

const (
	// maxStatusBodyBytes bounds one /api/v1/status response (live control-plane
	// snapshots carry incidents, FIM roots and event journals beyond 64 KiB).
	maxStatusBodyBytes = 8 << 20
	// statusRequestTimeout bounds every loopback status poll.
	statusRequestTimeout = 3 * time.Second
	// tokenMinLen/tokenMaxLen bound the local operator token file.
	tokenMinLen = 16
	tokenMaxLen = 512
)

// statusDocument is the strict health projection the worker decodes from the
// loopback /api/v1/status endpoint. It supports both the live control-plane
// snapshot shape (`release`, `xdr`, `l7`) and the compact synthetic health JSON,
// failing closed if any required health domain is absent.
type statusDocument struct {
	Enforce              *bool `json:"enforce"`
	KernelPolicyVerified *bool `json:"kernel_policy_verified"`
	Release              *struct {
		Phase             string `json:"phase"`
		KernelPolicyState string `json:"kernel_policy_state"`
		EmergencyStop     bool   `json:"emergency_stop"`
		FailSafeVerified  bool   `json:"fail_safe_verified"`
	} `json:"release"`
	XDR *struct {
		Degraded *bool `json:"degraded"`
	} `json:"xdr"`
	L7 *struct {
		Healthy *bool `json:"healthy"`
	} `json:"l7"`
}

// readOperatorToken reads the local dashboard token used for the status poll.
// The token is never logged; only availability and format are validated.
func readOperatorToken(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("token file: %v", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("token file must be a regular non-symlink file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return "", errors.New("token file must not be group/world accessible")
	}
	if info.Size() < tokenMinLen || info.Size() > tokenMaxLen {
		return "", errors.New("token file size outside the accepted boundary")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("token file: %v", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < tokenMinLen || len(token) > tokenMaxLen {
		return "", errors.New("token has an unexpected length")
	}
	for index := 0; index < len(token); index++ {
		character := token[index]
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || character == '-' || character == '_' {
			continue
		}
		return "", errors.New("token contains a forbidden character")
	}
	return token, nil
}

// validateLoopbackStatusURL enforces the loopback-only status contract: plain
// HTTP, literal 127.0.0.1 or ::1, explicit numeric port, no userinfo, query or
// fragment.
func validateLoopbackStatusURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("status URL: %v", err)
	}
	if parsed.Scheme != "http" {
		return nil, errors.New("status URL must use http")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("status URL must not carry userinfo, query or fragment")
	}
	host := parsed.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return nil, errors.New("status URL must target the literal loopback address 127.0.0.1 or ::1")
	}
	port := parsed.Port()
	if port == "" {
		return nil, errors.New("status URL must carry an explicit port")
	}
	if parsed.Path != "/api/v1/status" {
		return nil, errors.New("status URL path must be /api/v1/status")
	}
	return parsed, nil
}

// newLoopbackStatusPoller builds the health poller for the updater health gate.
// Redirects are refused and every response is strictly decoded.
func newLoopbackStatusPoller(rawURL, token string) (updater.StatusPoller, error) {
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("status poller requires a non-empty operator token")
	}
	parsed, err := validateLoopbackStatusURL(rawURL)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: statusRequestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("status poll redirects are forbidden")
		},
		Transport: &http.Transport{
			Proxy:              nil,
			DisableKeepAlives:  true,
			DisableCompression: true,
		},
	}
	requestURL := parsed.String()
	poll := func() (updater.StatusSnapshot, error) {
		request, err := http.NewRequest(http.MethodGet, requestURL, nil)
		if err != nil {
			return updater.StatusSnapshot{}, err
		}
		request.Header.Set("Authorization", "Bearer "+token)
		request.Header.Set("Accept", "application/json")
		response, err := client.Do(request)
		if err != nil {
			return updater.StatusSnapshot{}, fmt.Errorf("status poll: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return updater.StatusSnapshot{}, fmt.Errorf("status poll returned HTTP %d", response.StatusCode)
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, maxStatusBodyBytes+1))
		if err != nil {
			return updater.StatusSnapshot{}, fmt.Errorf("status poll body: %v", err)
		}
		if len(body) > maxStatusBodyBytes {
			return updater.StatusSnapshot{}, errors.New("status poll body exceeds the accepted boundary")
		}
		var document statusDocument
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		if err := decoder.Decode(&document); err != nil {
			return updater.StatusSnapshot{}, fmt.Errorf("status poll JSON: %v", err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return updater.StatusSnapshot{}, errors.New("status poll JSON contains trailing data")
		}
		if document.XDR == nil || document.XDR.Degraded == nil || document.L7 == nil || document.L7.Healthy == nil {
			return updater.StatusSnapshot{}, errors.New("status poll JSON missing mandatory xdr/l7 fields")
		}
		var enforce, kernelVerified bool
		if document.Release != nil {
			enforce = strings.EqualFold(strings.TrimSpace(document.Release.Phase), "enforce") && !document.Release.EmergencyStop
			kernelVerified = strings.EqualFold(strings.TrimSpace(document.Release.KernelPolicyState), "verified-enforce") && document.Release.FailSafeVerified
		} else if document.Enforce != nil && document.KernelPolicyVerified != nil {
			enforce = *document.Enforce
			kernelVerified = *document.KernelPolicyVerified
		} else {
			return updater.StatusSnapshot{}, errors.New("status poll JSON missing release health domain")
		}
		return updater.StatusSnapshot{
			Enforce:              enforce,
			KernelPolicyVerified: kernelVerified,
			XDRDegraded:          *document.XDR.Degraded,
			L7Healthy:            *document.L7.Healthy,
		}, nil
	}
	return poll, nil
}
