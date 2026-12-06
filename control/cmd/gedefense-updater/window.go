// STATUS: DIAMANT VGT SUPREME
package main

// AP 6.4: worker side of the update-window coordination with the control plane.
//
// The privileged worker opens a bounded, verified signed-update window before it
// commits the new release slot, finalizes it after the post-swap health gate is
// green (which triggers the authorized FIM/Titan release rebaseline) and closes
// it abortively when it rolls back. A worker crash leaves the window open only
// until its TTL expires. The client is loopback-only, uses the local operator
// token file and never follows redirects.

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/visiongaiatechnology/gedefense/control/internal/updater"
)

var errWindowCoordination = errors.New("updater window coordination")

const (
	windowRequestTimeout      = 20 * time.Second
	windowResponseLimitBytes  = 64 << 10
	windowOpenTTLSeconds      = int64(15 * 60)
	windowCloseReasonMaxBytes = 240
	windowCommitTokenMinBytes = 16
)

// windowOpenRequest is the POST body of /api/v1/updates/window/open.
type windowOpenRequest struct {
	ManifestPath string `json:"manifest_path"`
	ArtifactDir  string `json:"artifact_dir"`
	Version      string `json:"version"`
	Reason       string `json:"reason"`
	TTLSeconds   int64  `json:"ttl_seconds"`
	OpenedBy     string `json:"opened_by"`
}

// windowOpenResponse is the bounded control answer at open time.
type windowOpenResponse struct {
	Active         bool   `json:"active"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	ExpiresAt      string `json:"expires_at"`
	CommitToken    string `json:"commit_token"`
	TTLSeconds     int64  `json:"ttl_seconds"`
	OpenedBy       string `json:"opened_by"`
}

// windowFinalizeRequest is the POST body of /api/v1/updates/finalize.
type windowFinalizeRequest struct {
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	CommitToken    string `json:"commit_token"`
	Reason         string `json:"reason"`
}

// windowFinalizeResponse is the bounded control answer after finalize.
type windowFinalizeResponse struct {
	Status         string `json:"status"`
	Version        string `json:"version"`
	ManifestSHA256 string `json:"manifest_sha256"`
	FinalizedAt    string `json:"finalized_at"`
}

// windowStatusSummary is the read-only window projection for --status.
type windowStatusSummary struct {
	Active         bool   `json:"active"`
	Version        string `json:"version,omitempty"`
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
	ExpiresAt      string `json:"expires_at,omitempty"`
	OpenedBy       string `json:"opened_by,omitempty"`
}

// windowCoordinator is the injected control-plane client. Tests provide a fake;
// production uses the loopback HTTP implementation.
type windowCoordinator interface {
	Open(ctx context.Context, request windowOpenRequest) (windowOpenResponse, error)
	Finalize(ctx context.Context, request windowFinalizeRequest) (windowFinalizeResponse, error)
	Close(ctx context.Context, reason string, abort bool) error
	Status(ctx context.Context) (windowStatusSummary, error)
}

// validateLoopbackControlURL enforces the loopback-only control endpoint
// contract: plain HTTP, literal 127.0.0.1 or ::1, explicit numeric port, no
// userinfo, query or fragment, root path.
func validateLoopbackControlURL(raw string) (*url.URL, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("control URL: %v", err)
	}
	if parsed.Scheme != "http" {
		return nil, errors.New("control URL must use http")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("control URL must not carry userinfo, query or fragment")
	}
	host := parsed.Hostname()
	if host != "127.0.0.1" && host != "::1" {
		return nil, errors.New("control URL must target the literal loopback address 127.0.0.1 or ::1")
	}
	if parsed.Port() == "" {
		return nil, errors.New("control URL must carry an explicit port")
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return nil, errors.New("control URL must not carry a path")
	}
	parsed.Path = ""
	return parsed, nil
}

// loopbackWindowClient is the production windowCoordinator.
type loopbackWindowClient struct {
	baseURL *url.URL
	token   string
	client  *http.Client
}

// newLoopbackWindowClient builds the loopback-only coordination client.
func newLoopbackWindowClient(baseURL, token string) (windowCoordinator, error) {
	parsed, err := validateLoopbackControlURL(baseURL)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(token) == "" {
		return nil, errors.New("control coordination requires the operator token")
	}
	return &loopbackWindowClient{
		baseURL: parsed,
		token:   token,
		client: &http.Client{
			Timeout: windowRequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("control coordination redirects are forbidden")
			},
			Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true},
		},
	}, nil
}

// do performs one bounded JSON request against the fixed control path.
func (client *loopbackWindowClient) do(ctx context.Context, method, path string, payload, out any) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("control request encode: %v", err)
		}
		body = bytes.NewReader(encoded)
	}
	request, err := http.NewRequestWithContext(ctx, method, client.baseURL.String()+path, body)
	if err != nil {
		return fmt.Errorf("control request: %v", err)
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Accept", "application/json")
	request.Header.Set("X-VGT-Request-ID", newWindowRequestID())
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.client.Do(request)
	if err != nil {
		return fmt.Errorf("control request: %v", err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(response.Body, windowResponseLimitBytes+1))
	if err != nil {
		return fmt.Errorf("control response: %v", err)
	}
	if len(raw) > windowResponseLimitBytes {
		return errors.New("control response exceeds the accepted boundary")
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("control coordination returned HTTP %d", response.StatusCode)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(out); err != nil {
		return fmt.Errorf("control response JSON: %v", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errors.New("control response contains trailing data")
	}
	return nil
}

func (client *loopbackWindowClient) Open(ctx context.Context, request windowOpenRequest) (windowOpenResponse, error) {
	var response windowOpenResponse
	if err := client.do(ctx, http.MethodPost, "/api/v1/updates/window/open", request, &response); err != nil {
		return windowOpenResponse{}, err
	}
	return response, nil
}

func (client *loopbackWindowClient) Finalize(ctx context.Context, request windowFinalizeRequest) (windowFinalizeResponse, error) {
	var response windowFinalizeResponse
	if err := client.do(ctx, http.MethodPost, "/api/v1/updates/finalize", request, &response); err != nil {
		return windowFinalizeResponse{}, err
	}
	return response, nil
}

func (client *loopbackWindowClient) Close(ctx context.Context, reason string, abort bool) error {
	reason = strings.TrimSpace(reason)
	if len(reason) > windowCloseReasonMaxBytes {
		reason = reason[:windowCloseReasonMaxBytes]
	}
	return client.do(ctx, http.MethodPost, "/api/v1/updates/window/close", map[string]any{"reason": reason, "abort": abort}, &struct{}{})
}

func (client *loopbackWindowClient) Status(ctx context.Context) (windowStatusSummary, error) {
	var response struct {
		UpdateWindow windowStatusSummary `json:"update_window"`
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.baseURL.String()+"/api/v1/updates/status", nil)
	if err != nil {
		return windowStatusSummary{}, err
	}
	request.Header.Set("Authorization", "Bearer "+client.token)
	request.Header.Set("Accept", "application/json")
	httpResponse, err := client.client.Do(request)
	if err != nil {
		return windowStatusSummary{}, fmt.Errorf("control status request: %v", err)
	}
	defer httpResponse.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(httpResponse.Body, windowResponseLimitBytes+1))
	if err != nil || len(raw) > windowResponseLimitBytes || httpResponse.StatusCode != http.StatusOK {
		return windowStatusSummary{}, errors.New("control status is unavailable")
	}
	if err := json.Unmarshal(raw, &response); err != nil {
		return windowStatusSummary{}, fmt.Errorf("control status JSON: %v", err)
	}
	return response.UpdateWindow, nil
}

// applyWindowState tracks the window of one apply invocation.
type applyWindowState struct {
	coordinator windowCoordinator
	opened      *windowOpenResponse
	version     string
	finalized   bool
	// openErr records a failed open so the apply pipeline can map the preflight
	// wrapper's text-only error back to the dedicated window exit code.
	openErr error
}

// openWindowBeforeCommit opens the verified signed window for the staged release.
// It runs after the existing preflight hook and before any slot mutation.
func (state *applyWindowState) openWindowBeforeCommit(release *updater.VerifiedRelease, audit *auditLogger) error {
	if state == nil || state.coordinator == nil {
		return nil
	}
	if release == nil || release.Staged == nil {
		return errors.New("verified release staging is unavailable")
	}
	manifestPath := release.Staged.Path + "/release-manifest.signed.json"
	request := windowOpenRequest{
		ManifestPath: manifestPath,
		ArtifactDir:  release.Staged.Path,
		Version:      release.VersionString,
		Reason:       "gedefense A/B offline update " + release.VersionString,
		TTLSeconds:   windowOpenTTLSeconds,
		OpenedBy:     "gedefense-updater",
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowRequestTimeout)
	defer cancel()
	response, err := state.coordinator.Open(ctx, request)
	if err != nil {
		state.openErr = err
		return err
	}
	if !response.Active || response.Version != release.VersionString || len(response.CommitToken) < windowCommitTokenMinBytes {
		return errors.New("control window response is incomplete")
	}
	state.opened = &response
	state.version = release.VersionString
	audit.Event("window.open", map[string]any{
		"version":         response.Version,
		"manifest_sha256": response.ManifestSHA256,
		"expires_at":      response.ExpiresAt,
	})
	return nil
}

// finalizeAfterGreenHealth closes the window and triggers the authorized
// release rebaseline.
func (state *applyWindowState) finalizeAfterGreenHealth(verified *updater.VerifiedRelease, audit *auditLogger) error {
	if state == nil || state.coordinator == nil || state.opened == nil || state.finalized {
		return nil
	}
	manifestSHA256 := ""
	if verified != nil {
		manifestSHA256 = verified.ManifestSHA256
	}
	if manifestSHA256 == "" {
		return errors.New("verified manifest digest is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowRequestTimeout)
	defer cancel()
	response, err := state.coordinator.Finalize(ctx, windowFinalizeRequest{
		Version:        state.version,
		ManifestSHA256: manifestSHA256,
		CommitToken:    state.opened.CommitToken,
		Reason:         "green post-swap health gate completed the A/B release update",
	})
	if err != nil {
		return err
	}
	if response.Status != "finalized" && response.Status != "already_finalized" {
		return fmt.Errorf("control finalize returned %q", response.Status)
	}
	state.finalized = true
	audit.Event("window.finalize", map[string]any{
		"status":          response.Status,
		"version":         state.version,
		"manifest_sha256": manifestSHA256,
	})
	return nil
}

// closeAbort closes an open window after a rollback or a failed apply. It is
// best effort: an unreachable control plane leaves the window to its TTL, which
// is exactly the crash behaviour the bounded window is designed for.
func (state *applyWindowState) closeAbort(audit *auditLogger, reason string) {
	if state == nil || state.coordinator == nil || state.opened == nil || state.finalized {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), windowRequestTimeout)
	defer cancel()
	if err := state.coordinator.Close(ctx, reason, true); err != nil {
		audit.Event("window.close.failed", map[string]any{"reason": boundedWindowReason(reason), "error": err.Error()})
		return
	}
	state.opened = nil
	audit.Event("window.closed", map[string]any{"reason": boundedWindowReason(reason), "abort": true})
}

func boundedWindowReason(reason string) string {
	reason = strings.TrimSpace(reason)
	if len(reason) > windowCloseReasonMaxBytes {
		return reason[:windowCloseReasonMaxBytes]
	}
	return reason
}

// newWindowRequestID returns a fresh request identifier for the control replay
// guard. It is not a credential and is only used for correlation.
func newWindowRequestID() string {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Sprintf("updater-%d", time.Now().UnixNano())
	}
	return "updater-" + hex.EncodeToString(raw)
}
