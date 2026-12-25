// STATUS: DIAMANT VGT SUPREME
package main

// The sign-in page is rendered by this gateway, but four V7 presentation assets
// live in the control plane's embedded web bundle: the Glass Amethyst theme
// stylesheet, the studio translation catalogue, the sign-in UX helper and the theme
// switcher. They have to be reachable before any session exists, because the login
// document references them. Instead of handing the whole /assets/ namespace to
// anonymous callers, this file defines the closed set of four filenames the gateway
// is willing to fetch from its loopback backend, plus a handler that can only ever
// ask for one of them.
//
// The incoming request contributes no path, no query and no header to the backend
// request: the backend URL is assembled from the compiled-in allowlist and the
// gateway's own loopback base URL. That makes path traversal and SSRF structurally
// impossible rather than a matter of input filtering, and keeps every other
// /assets/ path behind protectedProxy's session gate.

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// loginAssetMaxBytes bounds what one asset may add to the gateway response. The
	// four files are a stylesheet and three small scripts; half a megabyte leaves room
	// for future copy while preventing a misbehaving backend from streaming an
	// unbounded body through this unauthenticated route.
	loginAssetMaxBytes = 512 << 10
	// loginAssetTimeout bounds one backend fetch. The login page is blocked on these
	// files, so a hanging backend must not leave the sign-in surface open forever.
	loginAssetTimeout = 3 * time.Second
	// loginAssetCacheControl lets browsers keep the public theme files briefly while
	// ensuring an upgrade is picked up without a hard refresh. The filenames are not
	// content-hashed, so this is deliberately not "immutable".
	loginAssetCacheControl = "public, max-age=300"
)

// loginAssetSpec describes one public login asset. Name is the exact final path
// segment under /assets/ and the exact final segment requested from the backend;
// no request value is ever used to construct either.
type loginAssetSpec struct {
	Name        string
	ContentType string
}

// loginAssetSpecs is the complete, closed allowlist for the public login assets.
// Order is the order in which the login document loads them: stylesheet first, then
// the translation catalogue, then the sign-in UX helper, then the theme switcher.
var loginAssetSpecs = []loginAssetSpec{
	{Name: "v7-themes.css", ContentType: "text/css; charset=utf-8"},
	{Name: "v7-i18n.js", ContentType: "text/javascript; charset=utf-8"},
	{Name: "v7-login-ux.js", ContentType: "text/javascript; charset=utf-8"},
	{Name: "v7-switcher.js", ContentType: "text/javascript; charset=utf-8"},
}

// loginAssetByName resolves an exact allowlist entry. It is an exact string match:
// no cleaning, prefix matching, extension guessing or case folding happens here, so
// a dot-dot segment, a trailing slash, an encoded separator or a different casing
// simply is not an allowlisted name.
func loginAssetByName(name string) (loginAssetSpec, bool) {
	for _, spec := range loginAssetSpecs {
		if spec.Name == name {
			return spec, true
		}
	}
	return loginAssetSpec{}, false
}

// loginAssetForRequest decides whether a request is exactly one of the four
// public login-asset requests. It never accepts a query string or a non-canonical
// encoded path: the login document loads these by their literal paths, so a request
// that differs in any way is not the request this allowlist exists for and falls
// back to the session gate.
func loginAssetForRequest(r *http.Request) (loginAssetSpec, bool) {
	if r == nil || r.URL == nil || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		return loginAssetSpec{}, false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		return loginAssetSpec{}, false
	}
	const prefix = "/assets/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		return loginAssetSpec{}, false
	}
	return loginAssetByName(strings.TrimPrefix(r.URL.Path, prefix))
}

// loginAsset is the standalone handler for the four public routes. protectedProxy
// dispatches the same allowlist to serveLoginAsset before its session check; this
// wrapper exists so the handler remains safe if it is wired directly as a route.
func (g *gateway) loginAsset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeLoginAssetError(w, r, http.StatusMethodNotAllowed)
		return
	}
	spec, ok := loginAssetForRequest(r)
	if !ok {
		writeLoginAssetError(w, r, http.StatusNotFound)
		return
	}
	g.serveLoginAsset(w, r, spec)
}

// serveLoginAsset fetches one allowlisted asset from the gateway's configured
// loopback backend and returns it with a fixed content type. Backend failures are
// reported as a plain 404 or 502: no backend body, transport error or stack detail
// is written to the public response.
func (g *gateway) serveLoginAsset(w http.ResponseWriter, r *http.Request, spec loginAssetSpec) {
	if g.backend == nil || g.backend.Scheme != "http" || !isLoopbackHost(g.backend.Hostname()) {
		log.Printf("login asset backend not configured as a loopback HTTP endpoint name=%q", spec.Name)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	// Build the backend target only from the trusted base URL and the compiled
	// allowlist entry. RawPath/RawQuery/User are cleared so nothing from the base
	// URL can widen or redirect the request, and nothing from r.URL is consulted.
	endpoint := *g.backend
	endpoint.User = nil
	endpoint.Opaque = ""
	endpoint.Path = "/assets/" + spec.Name
	endpoint.RawPath = ""
	endpoint.RawQuery = ""
	endpoint.ForceQuery = false
	endpoint.Fragment = ""
	ctx, cancel := context.WithTimeout(r.Context(), loginAssetTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		log.Printf("login asset backend request failed name=%q: %v", spec.Name, err)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	req.Host = endpoint.Host
	req.Header.Set("Accept", spec.ContentType)
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "gedefense-access-login-assets/1")
	// Deliberately not set: Cookie, Authorization, X-Forwarded-*, the incoming
	// User-Agent, Origin or Referer. The public backend asset route needs none of the
	// authenticated proxy's credentials, so the gateway never presents them here.
	resp, err := loginAssetClient.Do(req)
	if err != nil {
		log.Printf("login asset backend fetch failed name=%q: %v", spec.Name, err)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		log.Printf("login asset not present in backend name=%q", spec.Name)
		writeLoginAssetError(w, r, http.StatusNotFound)
		return
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		log.Printf("login asset backend answered status=%d name=%q", resp.StatusCode, spec.Name)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, loginAssetMaxBytes+1))
	if err != nil {
		log.Printf("login asset backend body read failed name=%q: %v", spec.Name, err)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	if len(body) > loginAssetMaxBytes {
		log.Printf("login asset exceeds %d-byte limit name=%q", loginAssetMaxBytes, spec.Name)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	if len(body) == 0 {
		log.Printf("login asset backend returned an empty body name=%q", spec.Name)
		writeLoginAssetError(w, r, http.StatusBadGateway)
		return
	}
	// Fixed headers, never copied from the backend response: its content type is
	// not trusted for a public same-origin script or stylesheet, and its cookies and
	// cache policy do not apply to the gateway origin.
	w.Header().Set("Content-Type", spec.ContentType)
	w.Header().Set("Cache-Control", loginAssetCacheControl)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// writeLoginAssetError answers a failed login-asset request without an oracle. The
// caller learns only that the asset is absent or unavailable; the reason stays in
// the gateway log. Errors are never cacheable.
func writeLoginAssetError(w http.ResponseWriter, r *http.Request, status int) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if status == http.StatusNotFound {
		http.NotFound(w, r)
		return
	}
	if status == http.StatusMethodNotAllowed {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	http.Error(w, "asset unavailable", http.StatusBadGateway)
}

// loginAssetClient is dedicated to the four public login assets. It forbids
// redirects (a backend redirect must not become a second fetch target), never uses
// an environment proxy, and bounds the whole exchange with a timeout. Keep-alives
// are disabled because the login surface makes at most four small requests.
var loginAssetClient = &http.Client{
	Transport: &http.Transport{
		Proxy:             nil,
		DialContext:       (&net.Dialer{Timeout: loginAssetTimeout, KeepAlive: 30 * time.Second}).DialContext,
		DisableKeepAlives: true,
	},
	Timeout: loginAssetTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}
