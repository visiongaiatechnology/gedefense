// STATUS: DIAMANT VGT SUPREME
package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestLoginV7AllowlistIsExactFourAssets pins the closed set: exactly the four V7
// login assets, in load order, with their fixed same-origin content types. Nothing
// else may resolve through the allowlist lookup.
func TestLoginV7AllowlistIsExactFourAssets(t *testing.T) {
	t.Parallel()
	want := []loginAssetSpec{
		{Name: "v7-themes.css", ContentType: "text/css; charset=utf-8"},
		{Name: "v7-i18n.js", ContentType: "text/javascript; charset=utf-8"},
		{Name: "v7-login-ux.js", ContentType: "text/javascript; charset=utf-8"},
		{Name: "v7-switcher.js", ContentType: "text/javascript; charset=utf-8"},
	}
	if len(loginAssetSpecs) != len(want) {
		t.Fatalf("login asset allowlist has %d entries, want exactly %d: %+v", len(loginAssetSpecs), len(want), loginAssetSpecs)
	}
	for i, spec := range want {
		if loginAssetSpecs[i] != spec {
			t.Errorf("allowlist[%d] = %+v, want %+v", i, loginAssetSpecs[i], spec)
		}
		if got, ok := loginAssetByName(spec.Name); !ok || got != spec {
			t.Errorf("loginAssetByName(%q) = %+v, %t", spec.Name, got, ok)
		}
	}
	for _, name := range []string{
		"", "api.js", "gedefense-logo.png", "v7-themes.css/", "../v7-themes.css",
		"v7-themes.css?x=1", "V7-THEMES.CSS", "v7-switcher.js.map", "vendor/x.js",
		"v7-login-ux.js/", "v7-login-ux.js?v=7", "v7-login-ux.js.map", "V7-LOGIN-UX.JS",
	} {
		if spec, ok := loginAssetByName(name); ok {
			t.Errorf("loginAssetByName(%q) accepted non-allowlisted input: %+v", name, spec)
		}
	}
}

// TestLoginV7AssetClientIsBoundedAndRedirectFree pins the transport policy: one
// loopback-only client, a hard timeout, no environment proxy and no redirect
// following (a backend redirect must never become a second fetch target).
func TestLoginV7AssetClientIsBoundedAndRedirectFree(t *testing.T) {
	t.Parallel()
	if loginAssetClient.Timeout <= 0 || loginAssetClient.Timeout > 10*time.Second {
		t.Errorf("login asset client timeout = %v, want >0 and <=10s", loginAssetClient.Timeout)
	}
	if loginAssetMaxBytes <= 0 || loginAssetMaxBytes > 4<<20 {
		t.Errorf("login asset body limit = %d, want >0 and <=4MiB", loginAssetMaxBytes)
	}
	if loginAssetClient.CheckRedirect == nil {
		t.Fatal("login asset client follows redirects")
	}
	if err := loginAssetClient.CheckRedirect(nil, nil); err == nil {
		t.Error("login asset client redirect policy did not refuse a redirect")
	}
	transport, ok := loginAssetClient.Transport.(*http.Transport)
	if !ok || transport == nil {
		t.Fatal("login asset client has no explicit transport")
	}
	if transport.Proxy != nil {
		t.Error("login asset client uses an environment proxy; the loopback fetch must not be proxied")
	}
}

// TestLoginV7PublicAssetsAreFetchedFromLoopbackAllowlist is the core end-to-end
// asset test: without any session the four exact paths answer 200 with the
// backend body and the fixed same-origin content type, through the full gateway
// security chain, while every client-supplied header is stripped and the backend
// only ever sees a fixed GET to its own /assets/<allowlisted-name>.
func TestLoginV7PublicAssetsAreFetchedFromLoopbackAllowlist(t *testing.T) {
	t.Parallel()
	assets := loginV7StandardAssets()
	probe := &loginV7Probe{assets: assets}
	g, front, client := newLoginV7Front(t, probe)

	clientHeaders := map[string]string{
		"Cookie":        "__Host-vgt_gedefense_session=client-cookie",
		"Authorization": "Bearer client-token",
		"X-Probe":       "client-probe",
		"Origin":        "https://attacker.invalid",
		"Referer":       "https://attacker.invalid/ref",
		"User-Agent":    "client-probe-agent/1",
	}
	for _, spec := range loginAssetSpecs {
		path := "/assets/" + spec.Name
		resp, body := loginV7Request(t, client, http.MethodGet, front.URL+path, clientHeaders)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s without session: status=%d body=%q", path, resp.StatusCode, body)
		}
		want := assets[path]
		if body != want.Body {
			t.Errorf("GET %s body = %q, want backend body %q", path, body, want.Body)
		}
		if got := resp.Header.Get("Content-Type"); got != spec.ContentType {
			t.Errorf("GET %s Content-Type = %q, want %q", path, got, spec.ContentType)
		}
		if got := resp.Header.Get("Cache-Control"); got != loginAssetCacheControl {
			t.Errorf("GET %s Cache-Control = %q, want %q", path, got, loginAssetCacheControl)
		}
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", path, got)
		}
		if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
			t.Errorf("GET %s X-Frame-Options = %q, want DENY", path, got)
		}
		if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
			t.Errorf("GET %s lost the gateway HSTS header", path)
		}
		// Backend-only headers must not cross the gateway boundary.
		if got := resp.Header.Get("Set-Cookie"); got != "" {
			t.Errorf("GET %s leaked backend Set-Cookie: %q", path, got)
		}
		if got := resp.Header.Get("X-Backend-Internal"); got != "" {
			t.Errorf("GET %s leaked backend X-Backend-Internal: %q", path, got)
		}
		if got := resp.Header.Get("Location"); got != "" {
			t.Errorf("GET %s leaked backend Location: %q", path, got)
		}
	}

	observed := probe.snapshot()
	if len(observed) != len(loginAssetSpecs) {
		t.Fatalf("backend saw %d requests, want exactly %d", len(observed), len(loginAssetSpecs))
	}
	for i, got := range observed {
		spec := loginAssetSpecs[i]
		wantPath := "/assets/" + spec.Name
		if got.Method != http.MethodGet || got.Path != wantPath || got.RawQuery != "" || got.RequestURI != wantPath {
			t.Errorf("backend request[%d] = %+v, want GET %s with no query", i, got, wantPath)
		}
		if got.Host != g.backend.Host {
			t.Errorf("backend request[%d] Host = %q, want the loopback backend host", i, got.Host)
		}
		// The gateway sends only its own fixed headers. The backend sees no client
		// cookie, bearer, origin, referer, probe or UA, and no query/path injection.
		for name, value := range map[string]string{
			"Cookie": got.Cookie, "Authorization": got.Authorization, "Origin": got.Origin,
			"Referer": got.Referer, "X-Probe": got.XProbe,
		} {
			if value != "" {
				t.Errorf("backend request[%d] leaked client %s=%q", i, name, value)
			}
		}
		if got.UserAgent != "gedefense-access-login-assets/1" {
			t.Errorf("backend request[%d] User-Agent = %q, want the gateway asset UA", i, got.UserAgent)
		}
		if got.Accept != spec.ContentType {
			t.Errorf("backend request[%d] Accept = %q, want %q", i, got.Accept, spec.ContentType)
		}
		if got.AcceptEncoding != "identity" {
			t.Errorf("backend request[%d] Accept-Encoding = %q, want identity", i, got.AcceptEncoding)
		}
	}
}

// TestLoginV7LoginUXAssetIsTheFourthAllowlistedAsset exercises the v2 addition end
// to end: the exact path is fetched anonymously from the loopback backend with a
// fixed JavaScript content type; the query-bearing, trailing-slash, case-folded and
// source-map variants are not the allowlisted request and never reach the backend.
func TestLoginV7LoginUXAssetIsTheFourthAllowlistedAsset(t *testing.T) {
	t.Parallel()
	const assetPath = "/assets/v7-login-ux.js"
	assets := loginV7StandardAssets()
	probe := &loginV7Probe{assets: assets}
	_, front, client := newLoginV7Front(t, probe)

	resp, body := loginV7Request(t, client, http.MethodGet, front.URL+assetPath, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s without session: status=%d body=%q", assetPath, resp.StatusCode, body)
	}
	if want := assets[assetPath].Body; body != want {
		t.Errorf("GET %s body = %q, want backend body %q", assetPath, body, want)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("GET %s Content-Type = %q, want text/javascript; charset=utf-8", assetPath, got)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", assetPath, got)
	}
	if got := resp.Header.Get("Cache-Control"); got != loginAssetCacheControl {
		t.Errorf("GET %s Cache-Control = %q, want %q", assetPath, got, loginAssetCacheControl)
	}

	// HEAD mirrors the headers without a body.
	headResp, headBody := loginV7Request(t, client, http.MethodHead, front.URL+assetPath, nil)
	if headResp.StatusCode != http.StatusOK || headBody != "" {
		t.Errorf("HEAD %s: status=%d body=%q, want 200 with no body", assetPath, headResp.StatusCode, headBody)
	}
	if got := headResp.Header.Get("Content-Type"); got != "text/javascript; charset=utf-8" {
		t.Errorf("HEAD %s Content-Type = %q, want text/javascript; charset=utf-8", assetPath, got)
	}

	// No query string, trailing slash, alternate casing, source-map suffix or deeper
	// path may reach the backend through the public route.
	for _, shape := range []string{
		assetPath + "?v=7", assetPath + "?", assetPath + "/", assetPath + ".map",
		"/assets/V7-LOGIN-UX.JS", assetPath + "/extra",
	} {
		r, b := loginV7Request(t, client, http.MethodGet, front.URL+shape, nil)
		if r.StatusCode == http.StatusOK || strings.Contains(b, "pwToggle") {
			t.Errorf("anonymous GET %s answered %d and returned asset content; it must stay session-gated", shape, r.StatusCode)
		}
	}

	// The backend saw exactly the two allowlisted fetches: the GET and the HEAD's GET.
	observed := probe.snapshot()
	if len(observed) != 2 {
		t.Fatalf("backend saw %d requests, want exactly 2 (GET + HEAD's GET)", len(observed))
	}
	for i, got := range observed {
		if got.Method != http.MethodGet || got.Path != assetPath || got.RawQuery != "" || got.RequestURI != assetPath {
			t.Errorf("backend request[%d] = %+v, want one GET %s with no query", i, got, assetPath)
		}
		if got.Cookie != "" || got.Authorization != "" || got.Origin != "" || got.Referer != "" || got.XProbe != "" {
			t.Errorf("backend request[%d] leaked client headers: %+v", i, got)
		}
	}
}

// TestLoginV7AssetHandlerRejectsNonAllowlistedPathsDirectly exercises the handler's
// own allowlist, independent of the mux: non-allowlisted, traversal, encoded,
// query-bearing and wrong-method requests never reach the backend.
func TestLoginV7AssetHandlerRejectsNonAllowlistedPathsDirectly(t *testing.T) {
	t.Parallel()
	probe := &loginV7Probe{assets: loginV7StandardAssets()}
	backend := httptest.NewServer(probe)
	t.Cleanup(backend.Close)
	g := newLoginV7Gateway(t, backend.URL)

	rejectedPaths := []string{
		"/assets/api.js",
		"/assets/gedefense-logo.png",
		"/assets/v7-themes.css/",
		"/assets/v7-themes.css/extra",
		"/assets/v7-themes.css.bak",
		"/assets/V7-THEMES.CSS",
		"/assets/v7-switcher.js.map",
		"/assets/v7-extra.css",
		"/assets/",
		"/assets",
		"/other/v7-themes.css",
		"/login",
		// Traversal and encoded traversal, in every shape the request target allows.
		"/assets/../assets/v7-themes.css",
		"/assets/../v7-themes.css",
		"/assets/..%2F..%2Fetc%2Fpasswd",
		"/assets/%2e%2e/v7-themes.css",
		"/assets/v7-themes.css%2f..%2fapi.js",
		"/assets/v7-themes.css/../api.js",
		"/assets//v7-themes.css",
		"//assets/v7-themes.css",
		// Query and cache-busting suffixes are not allowlisted requests.
		"/assets/v7-themes.css?x=1",
		"/assets/v7-themes.css?",
		"/assets/v7-i18n.js?v=7",
		"/assets/v7-switcher.js?cb=1",
		"/assets/v7-login-ux.js/",
		"/assets/v7-login-ux.js/extra",
		"/assets/v7-login-ux.js.bak",
		"/assets/V7-LOGIN-UX.JS",
		"/assets/v7-login-ux.js.map",
		"/assets/v7-login-ux.js?x=1",
		"/assets/v7-login-ux.js?",
		"/assets/v7-login-ux.js%2f..%2fapi.js",
		"/assets/v7-login-ux.js/../api.js",
	}
	for _, path := range rejectedPaths {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		g.loginAsset(rec, req)
		if rec.Code == http.StatusOK {
			t.Errorf("direct loginAsset(GET %q) answered 200", path)
		}
		if rec.Code != http.StatusNotFound {
			t.Errorf("direct loginAsset(GET %q) status = %d, want 404", path, rec.Code)
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("rejected path %q is cacheable: Cache-Control=%q", path, rec.Header().Get("Cache-Control"))
		}
	}

	// The handler itself only accepts GET/HEAD; a write method never reaches the
	// backend even for an allowlisted path, including the fourth asset.
	for _, asset := range []string{"/assets/v7-themes.css", "/assets/v7-login-ux.js"} {
		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch} {
			req := httptest.NewRequest(method, asset, nil)
			rec := httptest.NewRecorder()
			g.loginAsset(rec, req)
			if rec.Code != http.StatusMethodNotAllowed {
				t.Errorf("direct loginAsset(%s %s allowlisted) status = %d, want 405", method, asset, rec.Code)
			}
			if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
				t.Errorf("direct loginAsset(%s %s) Allow = %q, want GET, HEAD", method, asset, got)
			}
		}
	}
	if got := len(probe.snapshot()); got != 0 {
		t.Fatalf("the backend was fetched %d times for non-allowlisted requests, want 0", got)
	}
}

// TestLoginV7OtherAssetPathsStaySessionGated drives the real mux and security chain
// without a session: the four allowlisted assets work (covered above), while every
// other /assets/ shape - including traversal, encoded paths, trailing slashes,
// queries and writes - is answered by protectedProxy's auth gate and never reaches
// the backend. Non-clean paths may be cleaned by ServeMux with a 301; the raw
// traversal request still fetches nothing.
func TestLoginV7OtherAssetPathsStaySessionGated(t *testing.T) {
	t.Parallel()
	probe := &loginV7Probe{assets: loginV7StandardAssets()}
	_, front, client := newLoginV7Front(t, probe)

	gatedPaths := []string{
		"/assets/api.js",
		"/assets/gedefense-logo.png",
		"/assets/v7-themes.css/",
		"/assets/v7-switcher.js/",
		"/assets/V7-THEMES.CSS",
		"/assets/v7-themes.css?x=1",
		"/assets/v7-themes.css?",
		"/assets/v7-i18n.js?v=7",
		"/assets/v7-themes.css.bak",
		"/assets/v7-login-ux.js/",
		"/assets/v7-login-ux.js?x=1",
		"/assets/v7-login-ux.js?",
		"/assets/v7-login-ux.js.bak",
		"/assets/V7-LOGIN-UX.JS",
	}
	for _, path := range gatedPaths {
		resp, body := loginV7Request(t, client, http.MethodGet, front.URL+path, nil)
		if resp.StatusCode == http.StatusOK {
			t.Errorf("anonymous GET %s answered 200 (body=%q); it must stay session-gated", path, body)
		}
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
			t.Errorf("anonymous GET %s = %d Location=%q, want 303 to /login", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	traversalPaths := []string{
		"/assets/../assets/v7-themes.css",
		"/assets/../v7-themes.css",
		"/assets/%2e%2e/v7-themes.css",
		"/assets/v7-themes.css%2f..%2fapi.js",
		"//assets/v7-themes.css",
		"/assets/v7-login-ux.js%2f..%2fapi.js",
	}
	for _, path := range traversalPaths {
		resp, body := loginV7Request(t, client, http.MethodGet, front.URL+path, nil)
		if resp.StatusCode == http.StatusOK {
			t.Errorf("anonymous traversal GET %s answered 200 (body=%q)", path, body)
		}
		if strings.Contains(body, "v7-accent") || strings.Contains(body, "GeDefenseV7I18n") {
			t.Errorf("anonymous traversal GET %s returned asset content: %q", path, body)
		}
	}

	// POST to an otherwise public asset path is not public either, for every asset
	// including the fourth.
	for _, tc := range []struct{ path, marker string }{
		{"/assets/v7-themes.css", "v7-accent"},
		{"/assets/v7-login-ux.js", "pwToggle"},
	} {
		postResp, postBody := loginV7Request(t, client, http.MethodPost, front.URL+tc.path, nil)
		if postResp.StatusCode != http.StatusSeeOther || postResp.Header.Get("Location") != "/login" {
			t.Errorf("anonymous POST %s = %d Location=%q, want 303 to /login", tc.path, postResp.StatusCode, postResp.Header.Get("Location"))
		}
		if strings.Contains(postBody, tc.marker) {
			t.Errorf("anonymous POST %s returned asset content: %q", tc.path, postBody)
		}
	}

	if got := len(probe.snapshot()); got != 0 {
		t.Fatalf("the backend was fetched %d times for gated/traversal requests, want 0", got)
	}
}

// TestLoginV7AssetBackendDownIsClean starts the real gateway chain against a dead
// loopback backend. The login page still renders (it does not need the backend) and
// the public asset answers a sanitized 502 without caching or leaking a stack trace.
func TestLoginV7AssetBackendDownIsClean(t *testing.T) {
	t.Parallel()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()

	g := newLoginV7Gateway(t, deadURL)
	g.proxy = g.newProxy()
	front := httptest.NewTLSServer(g.security(g.routes()))
	t.Cleanup(front.Close)
	frontURL := mustURL(t, front.URL)
	g.publicHost = frontURL.Host
	g.publicOrigin = front.URL
	client := front.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	resp, body := loginV7Request(t, client, http.MethodGet, front.URL+"/assets/v7-themes.css", nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("backend down: status=%d body=%q, want 502", resp.StatusCode, body)
	}
	if strings.TrimSpace(body) != "asset unavailable" {
		t.Errorf("backend down: body=%q, want the generic asset error", body)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("backend down: Cache-Control=%q, want no-store", got)
	}
	if got := resp.Header.Get("Set-Cookie"); got != "" {
		t.Errorf("backend down: unexpected Set-Cookie %q", got)
	}
	for _, leak := range []string{deadURL, "127.0.0.1", "http://", "dial tcp", "connection refused", "goroutine", ".go:", "panic"} {
		if strings.Contains(body, leak) {
			t.Errorf("backend down: response leaks %q: %q", leak, body)
		}
	}

	// The sign-in surface itself is independent of the asset backend and remains
	// reachable without a session.
	loginResp, loginBody := loginV7Request(t, client, http.MethodGet, front.URL+"/login?lang=en", nil)
	if loginResp.StatusCode != http.StatusOK || !strings.Contains(loginBody, `data-v7-theme="obsidian-champagne"`) {
		t.Errorf("login page with asset backend down: status=%d", loginResp.StatusCode)
	}
}

// TestLoginV7AssetBackendErrorsAreMappedAndSanitized covers the non-200 backend
// answers: 404 stays 404, everything else (5xx, redirects, empty or oversized
// bodies) is a sanitized 502. None may leak the backend body, Location or the
// backend-only headers into the public response.
func TestLoginV7AssetBackendErrorsAreMappedAndSanitized(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		asset      string
		spec       loginV7ProbeAsset
		wantStatus int
		wantBody   string
	}{
		{
			name: "backend-404", asset: "/assets/v7-i18n.js",
			spec: loginV7ProbeAsset{Status: http.StatusNotFound, Body: "backend-missing-marker"}, wantStatus: http.StatusNotFound, wantBody: "404 page not found",
		},
		{
			name: "backend-404-fourth-asset", asset: "/assets/v7-login-ux.js",
			spec: loginV7ProbeAsset{Status: http.StatusNotFound, Body: "backend-missing-marker"}, wantStatus: http.StatusNotFound, wantBody: "404 page not found",
		},
		{
			name: "backend-500", asset: "/assets/v7-themes.css",
			spec: loginV7ProbeAsset{Status: http.StatusInternalServerError, Body: "backend-stack-marker"}, wantStatus: http.StatusBadGateway, wantBody: "asset unavailable",
		},
		{
			name: "backend-redirect", asset: "/assets/v7-switcher.js",
			spec: loginV7ProbeAsset{Status: http.StatusFound, Location: "https://evil.invalid/steal", Body: "redirect-body-marker"}, wantStatus: http.StatusBadGateway, wantBody: "asset unavailable",
		},
		{
			name: "backend-empty-body", asset: "/assets/v7-i18n.js",
			spec: loginV7ProbeAsset{Status: http.StatusOK, Body: ""}, wantStatus: http.StatusBadGateway, wantBody: "asset unavailable",
		},
		{
			name: "backend-oversized-body", asset: "/assets/v7-themes.css",
			spec: loginV7ProbeAsset{Status: http.StatusOK, Body: strings.Repeat("x", loginAssetMaxBytes+1)}, wantStatus: http.StatusBadGateway, wantBody: "asset unavailable",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := &loginV7Probe{assets: map[string]loginV7ProbeAsset{tc.asset: tc.spec}}
			_, front, client := newLoginV7Front(t, probe)
			resp, body := loginV7Request(t, client, http.MethodGet, front.URL+tc.asset, nil)
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d body=%q, want %d", resp.StatusCode, body, tc.wantStatus)
			}
			if strings.TrimSpace(body) != tc.wantBody {
				t.Errorf("body=%q, want %q", body, tc.wantBody)
			}
			if got := resp.Header.Get("Cache-Control"); got != "no-store" {
				t.Errorf("Cache-Control=%q, want no-store on an error", got)
			}
			if got := resp.Header.Get("Location"); got != "" {
				t.Errorf("error response leaked Location=%q", got)
			}
			if got := resp.Header.Get("Set-Cookie"); got != "" {
				t.Errorf("error response leaked Set-Cookie=%q", got)
			}
			if got := resp.Header.Get("X-Backend-Internal"); got != "" {
				t.Errorf("error response leaked X-Backend-Internal=%q", got)
			}
			for _, leak := range []string{"backend-missing-marker", "backend-stack-marker", "redirect-body-marker", "evil.invalid", "goroutine", ".go:"} {
				if strings.Contains(body, leak) {
					t.Errorf("error response leaks %q: %q", leak, body)
				}
			}
			// Exactly one backend attempt: a redirect is not followed and a retry is
			// not made.
			if got := len(probe.snapshot()); got != 1 {
				t.Errorf("backend saw %d requests, want exactly 1", got)
			}
		})
	}
}

// TestLoginV7AssetHeadIsServedWithoutBody checks the GET route also answers HEAD
// cleanly (same URL, headers and length, no body) without turning the fetch into a
// write or changing the backend request method, for the catalogue script and the
// fourth login asset.
func TestLoginV7AssetHeadIsServedWithoutBody(t *testing.T) {
	t.Parallel()
	for _, assetPath := range []string{"/assets/v7-i18n.js", "/assets/v7-login-ux.js"} {
		assetPath := assetPath
		t.Run(assetPath, func(t *testing.T) {
			t.Parallel()
			assets := loginV7StandardAssets()
			probe := &loginV7Probe{assets: assets}
			_, front, client := newLoginV7Front(t, probe)

			resp, body := loginV7Request(t, client, http.MethodHead, front.URL+assetPath, nil)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("HEAD %s: status=%d", assetPath, resp.StatusCode)
			}
			if body != "" {
				t.Errorf("HEAD returned a body: %q", body)
			}
			if got := resp.Header.Get("Content-Type"); got != "text/javascript; charset=utf-8" {
				t.Errorf("HEAD Content-Type=%q", got)
			}
			observed := probe.snapshot()
			if len(observed) != 1 || observed[0].Method != http.MethodGet || observed[0].Path != assetPath {
				t.Errorf("backend observed %+v, want one GET %s", observed, assetPath)
			}
		})
	}
}
