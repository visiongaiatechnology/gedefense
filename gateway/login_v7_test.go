// STATUS: DIAMANT VGT SUPREME
package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

// loginV7TemplateNoncePattern extracts the nonce the handler embedded in the single
// inline style block. The CSP assertion below must be bound to exactly this value.
var loginV7TemplateNoncePattern = regexp.MustCompile(`<style nonce="([^"]+)">`)

// TestLoginV7TemplateCarriesAmethystShellAndBranding pins the visual shell contract
// of the gateway sign-in page: the V7 theme hooks, the external stylesheet/scripts
// in load order, the brushed gold GeDefense V7 wordmark, the Sir Du stage and the
// single submit action next to the password eye. It runs the real template for every
// language the copy catalogue supports.
func TestLoginV7TemplateCarriesAmethystShellAndBranding(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"de", "en", "ru", "zh-CN"} {
		rendered := renderLoginForTest(t, lang, true, false)

		for _, required := range []string{
			`<html lang="` + lang + `" data-v7-theme="obsidian-champagne" data-v7-logo="/gateway/logo.png">`,
			`<style nonce="nonce-value-for-test">`,
			`<link rel="stylesheet" href="/assets/v7-themes.css">`,
			`<body class="v7-login-page">`,
			`<div class="brand-title-row"><strong>GeDefense</strong><span class="v7-gold">V7</span></div>`,
			`<h2 class="lead-statement">`,
			`<p class="lead-sub">`,
			`<span class="terminal-badge">`,
			`<script src="/assets/v7-i18n.js"></script>`,
			`<script src="/assets/v7-login-ux.js" defer></script>`,
			`<script src="/assets/v7-switcher.js"></script>`,
			// Classic 6.4.5 fallback tokens for when the switcher removes data-v7-theme.
			`html:not([data-v7-theme])`,
			`--v7-accent: #4CC9FF;`,
			`--v7-accent-2: #E7BD57;`,
			`<button type="submit" class="lg-submit">`,
			`type="button" id="pwToggle" class="pw-eye"`,
			`id="password" name="password" type="password" autocomplete="current-password" minlength="12" maxlength="1024" required autofocus`,
			`name="csrf" value="0123456789abcdef0123456789abcdef"`,
			`name="lang" value="` + lang + `"`,
			`method="post" action="/login"`,
			`<code>203.0.113.10:9843</code>`,
			`data-channel="secure"`,
			`class="mascot-stage"`, `class="vault-seal"`, `class="vault-ring-outer"`,
			`class="vault-ring-inner"`, `class="mascot"`, `src="/gateway/sirdu.png"`,
			`class="trust-strip"`,
			`TLS 1.3 · ML-KEM-768`, `Argon2id · Step-Up RBAC`, `Local-First · Zero Cloud`,
			`paypal.me/dergoldenelotus`,
			`bc1q3ue5gq822tddmkdrek79adlkm36fatat3lz0dm`,
			`0xD37DEfb09e07bD775EaaE9ccDaFE3a5b2348Fe85`,
		} {
			if !strings.Contains(rendered, required) {
				t.Errorf("lang=%s: the V7 login page no longer renders %q", lang, required)
			}
		}

		// v7-themes.css is the last stylesheet in the head (after the nonce-bound
		// inline shell style) so V7 theme rules win over the inline defaults. The
		// i18n catalogue loads first, then the deferred sign-in UX helper (eye and
		// caps lock), then the switcher that consumes the theme; all before </body>.
		linkAt := strings.Index(rendered, `<link rel="stylesheet" href="/assets/v7-themes.css">`)
		styleAt := strings.Index(rendered, `<style nonce="nonce-value-for-test">`)
		i18nAt := strings.Index(rendered, `<script src="/assets/v7-i18n.js"></script>`)
		uxAt := strings.Index(rendered, `<script src="/assets/v7-login-ux.js" defer></script>`)
		switcherAt := strings.Index(rendered, `<script src="/assets/v7-switcher.js"></script>`)
		headCloseAt := strings.Index(rendered, "</head>")
		bodyCloseAt := strings.Index(rendered, "</body>")
		if !(styleAt >= 0 && linkAt > styleAt && headCloseAt > linkAt) {
			t.Errorf("lang=%s: v7-themes.css must be the last stylesheet in the head, after the inline style (style=%d link=%d head=%d)", lang, styleAt, linkAt, headCloseAt)
		}
		if !(i18nAt >= 0 && uxAt > i18nAt && switcherAt > uxAt && bodyCloseAt > switcherAt) {
			t.Errorf("lang=%s: v7-i18n.js, v7-login-ux.js (defer) and v7-switcher.js must be external scripts loaded in order before </body> (i18n=%d ux=%d switcher=%d body=%d)", lang, i18nAt, uxAt, switcherAt, bodyCloseAt)
		}

		// Exactly one language link is marked active and it is the current language.
		active := regexp.MustCompile(`<a href="/login\?lang=([^"]+)" class="active">`).FindAllStringSubmatch(rendered, -1)
		if len(active) != 1 || active[0][1] != lang {
			t.Errorf("lang=%s: active language links = %v, want exactly [%s]", lang, active, lang)
		}

		// Exactly one submit button, plus the password-eye helper button that must be
		// type="button" so it can never submit the form. One inline style, one
		// stylesheet, three external scripts.
		if count := strings.Count(rendered, "<button"); count != 2 {
			t.Errorf("lang=%s: the page renders %d buttons, want exactly 2 (1 submit + 1 password eye)", lang, count)
		}
		if count := strings.Count(rendered, `<button type="submit"`); count != 1 {
			t.Errorf("lang=%s: the page renders %d submit buttons, want exactly 1", lang, count)
		}
		if count := strings.Count(rendered, `<button type="button"`); count != 1 {
			t.Errorf("lang=%s: the page renders %d type=button buttons, want exactly 1 (password eye)", lang, count)
		}
		if count := strings.Count(rendered, "<style"); count != 1 {
			t.Errorf("lang=%s: the page renders %d style blocks, want exactly 1", lang, count)
		}
		if count := strings.Count(rendered, "<link "); count != 1 {
			t.Errorf("lang=%s: the page renders %d link tags, want exactly 1", lang, count)
		}
		if count := strings.Count(rendered, "<script"); count != 3 {
			t.Errorf("lang=%s: the page renders %d script tags, want exactly 3 external scripts", lang, count)
		}
	}
}

// TestLoginV7KeepsLiveCopyFactsAndFormContract proves the visual port kept every
// operator-visible fact and the real Go template values rather than the reference
// demo text: host, channel verdict, grants, custody, support channels, CSRF token
// and the password field all come from the existing copy catalogue and handler data.
func TestLoginV7KeepsLiveCopyFactsAndFormContract(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"de", "en", "ru", "zh-CN"} {
		rendered := renderLoginForTest(t, lang, true, false)
		copy := copyForLanguage(lang)
		for _, value := range []string{
			copy.ProductSub, copy.Title, copy.Intro, copy.PasswordLabel, copy.Submit,
			copy.LeadStatement, copy.LeadSub, copy.Badge, copy.TrustAria,
			copy.ShowPassword, copy.HidePassword, copy.CapsLock,
			copy.FactsHeading, copy.HostLabel, copy.HostNote, copy.ChannelLabel,
			copy.ChannelTLS, copy.ChannelNote, copy.GrantLabel, copy.GrantValue,
			copy.CustodyLabel, copy.CustodyValue, copy.Support, copy.SupportIntro, copy.Footer,
		} {
			if strings.TrimSpace(value) == "" {
				t.Fatalf("lang=%s: copy value unexpectedly empty", lang)
			}
			if !strings.Contains(rendered, value) {
				t.Errorf("lang=%s: live copy %q is missing from the rendered page", lang, value)
			}
		}
		for _, required := range []string{
			`class="facts"`,
			`<dt>` + copy.HostLabel + `</dt>`,
			`<dt>` + copy.ChannelLabel + `</dt>`,
			`<dt>` + copy.GrantLabel + `</dt>`,
			`<dt>` + copy.CustodyLabel + `</dt>`,
			`rel="noreferrer noopener"`,
			`class="support"`,
			`data-label-show="` + copy.ShowPassword + `"`,
			`data-label-hide="` + copy.HidePassword + `"`,
			`aria-label="` + copy.TrustAria + `"`,
		} {
			if !strings.Contains(rendered, required) {
				t.Errorf("lang=%s: the facts/support section is missing %q", lang, required)
			}
		}
	}

	// The channel is still read from the observed connection, not hardcoded.
	plain := renderLoginForTest(t, "en", false, false)
	if !strings.Contains(plain, `data-channel="plain"`) {
		t.Error("a plaintext connection is not marked data-channel=plain")
	}
	if !strings.Contains(plain, "unencrypted transport") {
		t.Error("a plaintext connection does not state its verdict")
	}
	if strings.Contains(plain, "TLS, certificate verified") {
		t.Error("a plaintext connection claimed TLS")
	}
	if !strings.Contains(plain, `data-channel="secure"`) || !strings.Contains(renderLoginForTest(t, "en", true, false), "TLS, certificate verified") {
		t.Error("a TLS connection no longer states the verified channel")
	}

	// The failed and stale notices remain announced alerts with their real copy.
	en := copyForLanguage("en")
	failed := renderLoginWithState(t, "en", true, true, false)
	if count := strings.Count(failed, `class="error" role="alert"`); count != 1 {
		t.Errorf("failed state renders %d alerts, want 1", count)
	}
	if !strings.Contains(failed, en.Failed) || !strings.Contains(failed, `class="facts"`) {
		t.Error("the failed state lost its message or the attested facts")
	}
	stale := renderLoginWithState(t, "en", true, false, true)
	if count := strings.Count(stale, `class="error" role="alert"`); count != 1 {
		t.Errorf("stale state renders %d alerts, want 1", count)
	}
	if !strings.Contains(stale, en.Stale) {
		t.Error("the stale state does not show the stale-form message")
	}
	both := renderLoginWithState(t, "en", true, true, true)
	if count := strings.Count(both, `class="error" role="alert"`); count != 2 {
		t.Errorf("failed+stale state renders %d alerts, want 2", count)
	}
}

// TestLoginV7PortsV2GoldLeadStageTrustStripAndPasswordAffordances pins the v2
// visual layer that sits on top of the attested facts: the brushed gold V7 badge,
// the lead statement, the Sir Du smoke-glass stage with its counter-rotating vault
// seal (both rings stopped under prefers-reduced-motion), the static trust strip
// (cryptographic facts only, never live handler data), and the password eye /
// caps-lock hooks consumed by /assets/v7-login-ux.js. The one-submit contract and
// the untouched password field are asserted as well.
func TestLoginV7PortsV2GoldLeadStageTrustStripAndPasswordAffordances(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"de", "en", "ru", "zh-CN"} {
		rendered := renderLoginForTest(t, lang, true, false)
		copy := copyForLanguage(lang)
		for _, want := range []string{
			`<div class="brand-title-row"><strong>GeDefense</strong><span class="v7-gold">V7</span></div>`,
			`<h2 class="lead-statement">` + copy.LeadStatement + `</h2>`,
			`<p class="lead-sub">` + copy.LeadSub + `</p>`,
			`<span class="terminal-badge">`,
			copy.Badge,
			`<div class="mascot-stage">`,
			`<svg class="vault-seal" viewBox="0 0 280 280" aria-hidden="true">`,
			`class="vault-ring-outer"`,
			`class="vault-ring-inner"`,
			`@keyframes lg-orbit { to { transform: rotate(360deg); } }`,
			`@keyframes lg-orbit-rev { to { transform: rotate(-360deg); } }`,
			`@media (prefers-reduced-motion: reduce) {`,
			`.vault-ring-outer, .vault-ring-inner { animation: none; }`,
			`<div class="trust-strip" role="group" aria-label="` + copy.TrustAria + `">`,
			`TLS 1.3 · ML-KEM-768`,
			`Argon2id · Step-Up RBAC`,
			`Local-First · Zero Cloud`,
			`<button type="button" id="pwToggle" class="pw-eye" aria-label="` + copy.ShowPassword + `" aria-pressed="false" data-label-show="` + copy.ShowPassword + `" data-label-hide="` + copy.HidePassword + `">`,
			`<p id="capsHint" class="caps-hint" role="status" hidden>` + copy.CapsLock + `</p>`,
			`id="password" name="password" type="password" autocomplete="current-password" minlength="12" maxlength="1024" required autofocus`,
		} {
			if !strings.Contains(rendered, want) {
				t.Errorf("lang=%s: the v2 login layer is missing %q", lang, want)
			}
		}

		// Exactly one submit button, and the only other button is the non-submitting
		// eye that /assets/v7-login-ux.js binds to from inside the same form.
		if got := strings.Count(rendered, `<button type="submit"`); got != 1 {
			t.Errorf("lang=%s: submit buttons = %d, want exactly 1", lang, got)
		}
		if got := strings.Count(rendered, `<button`); got != 2 {
			t.Errorf("lang=%s: buttons = %d, want exactly 2 (1 submit + 1 password eye)", lang, got)
		}
		if got := strings.Count(rendered, `type="button" id="pwToggle"`); got != 1 {
			t.Errorf("lang=%s: password eye type=button hooks = %d, want exactly 1", lang, got)
		}
		submitAt := strings.Index(rendered, `<button type="submit"`)
		eyeAt := strings.Index(rendered, `<button type="button" id="pwToggle"`)
		if !(eyeAt > 0 && submitAt > eyeAt) {
			t.Errorf("lang=%s: expected the password eye before the single submit action (eye=%d submit=%d)", lang, eyeAt, submitAt)
		}

		// The trust strip is static: it must not repeat the live host, version or
		// observed channel verdict, and must not claim an unobserved enforce state.
		start := strings.Index(rendered, `<div class="trust-strip"`)
		if start < 0 {
			t.Fatalf("lang=%s: trust strip missing", lang)
		}
		end := strings.Index(rendered[start:], "</div>")
		if end < 0 {
			t.Fatalf("lang=%s: trust strip is not closed", lang)
		}
		strip := rendered[start : start+end]
		if got := strings.Count(strip, `class="trust-item"`); got != 3 {
			t.Errorf("lang=%s: trust strip has %d items, want exactly 3", lang, got)
		}
		for _, live := range []string{"203.0.113.10:9843", "4.2.1", "TLS, certificate verified", "unencrypted transport", "Enforce", "ML-DSA-87"} {
			if strings.Contains(strip, live) {
				t.Errorf("lang=%s: the static trust strip leaks live handler data or an unobserved status: %q", lang, live)
			}
		}
	}

	// The approved German v2 wording is rendered verbatim and the action text comes
	// from the copy catalogue like every other operator-visible string.
	de := renderLoginForTest(t, "de", true, false)
	for _, want := range []string{
		`Verteidigung auf Kernel-Ebene. Souverän.`,
		`Sitzung entsperren →`,
		`Operator-Gateway`,
		`▲ Feststelltaste (Caps Lock) ist aktiv`,
	} {
		if !strings.Contains(de, want) {
			t.Errorf("the German login page does not render the approved v2 wording %q", want)
		}
	}
	deCopy := copyForLanguage("de")
	if deCopy.Submit != "Sitzung entsperren →" {
		t.Errorf("German submit copy = %q, want %q", deCopy.Submit, "Sitzung entsperren →")
	}
	for _, lang := range []string{"de", "en", "ru", "zh-CN"} {
		if !strings.HasSuffix(copyForLanguage(lang).Submit, "→") {
			t.Errorf("lang=%s: submit copy %q does not end with the v2 arrow", lang, copyForLanguage(lang).Submit)
		}
	}
}

// TestLoginV7HasNoDemoMarkupInlineHandlersOrLegacyArtifacts pins the differences from
// the reference demo page and the retired V6 login chrome. It also guards the CSP
// assumptions of the server document: no inline event handler, no inline style
// attribute, no inline script and no remote resource for link/img/script.
func TestLoginV7HasNoDemoMarkupInlineHandlersOrLegacyArtifacts(t *testing.T) {
	t.Parallel()
	rendered := renderLoginForTest(t, "en", true, false)

	for _, forbidden := range []string{
		// Reference-demo leftovers.
		"onsubmit", "demo-preview-mode", `value="demo`, `href="#de"`, `href="#en"`, `href="#ru"`, `href="#zh"`,
		"@import", "url(http", "http://", "//cdn", "javascript:", "eval(",
		// Retired login chrome / test anchors that must not come back.
		"V6.4 VASILI", "VASILI", "42px 42px",
		`class="stack"`, "--stroke", "KERNEL", "RESPONSE", "At kernel speed", "Host defense.",
		// No inline style attribute: style-src has no unsafe-inline.
		` style="`,
	} {
		if strings.Contains(rendered, forbidden) {
			t.Errorf("the V7 login page carries the forbidden artifact %q", forbidden)
		}
	}

	// Frosted glass is scoped to the two spatial planes from the reference: the
	// Sir Du stage and the operator terminal. It must never become a shell effect.
	if got := strings.Count(rendered, "backdrop-filter:"); got != 4 {
		t.Errorf("the V7 login page uses backdrop-filter %d times, want 4 (stage + terminal, prefixed and unprefixed)", got)
	}
	for _, selector := range []string{"mascot-stage", "act"} {
		block := regexp.MustCompile(`(?s)\.` + selector + ` \{.*?\n\}`).FindString(rendered)
		if !strings.Contains(block, "backdrop-filter:") {
			t.Errorf("the .%s plane lost its scoped smoke-glass backdrop", selector)
		}
	}
	if block := regexp.MustCompile(`(?s)\.shell \{.*?\n\}`).FindString(rendered); strings.Contains(block, "backdrop-filter") {
		t.Error("the login shell itself carries a backdrop filter; glass must stay scoped to the stage and terminal")
	}

	inlineHandler := regexp.MustCompile(`(?i)\son(?:submit|click|load|error|change|input|focus|blur|keydown|keyup|mouseover|mouseenter|mouseleave|animationend|transitionend)\s*=`)
	if loc := inlineHandler.FindString(rendered); loc != "" {
		t.Errorf("the V7 login page contains an inline event handler: %q", loc)
	}

	scripts := regexp.MustCompile(`<script\b[^>]*>`).FindAllString(rendered, -1)
	if len(scripts) != 3 {
		t.Fatalf("the V7 login page has %d script tags, want 3 external scripts", len(scripts))
	}
	for _, tag := range scripts {
		if !strings.Contains(tag, `src="/assets/v7-`) || strings.Contains(tag, "nonce") {
			t.Errorf("script tag is not a plain same-origin external script: %q", tag)
		}
	}
	if got := strings.Count(rendered, " defer>"); got != 1 {
		t.Errorf("the V7 login page has %d deferred scripts, want exactly 1 (v7-login-ux.js)", got)
	}
	if strings.Count(rendered, "</script>") != 3 {
		t.Error("the V7 login page contains inline script content; every script must be an external file")
	}

	// Every resource the browser fetches at page load is same-origin.
	resourcePaths := append([][]string{},
		regexp.MustCompile(`<script[^>]+src="([^"]+)"`).FindAllStringSubmatch(rendered, -1)...,
	)
	resourcePaths = append(resourcePaths, regexp.MustCompile(`<img[^>]+src="([^"]+)"`).FindAllStringSubmatch(rendered, -1)...)
	resourcePaths = append(resourcePaths, regexp.MustCompile(`<link[^>]+href="([^"]+)"`).FindAllStringSubmatch(rendered, -1)...)
	if len(resourcePaths) != 6 {
		t.Fatalf("expected 6 same-origin resources (1 stylesheet, 3 scripts, 2 images), found %d", len(resourcePaths))
	}
	for _, match := range resourcePaths {
		if !strings.HasPrefix(match[1], "/") || strings.HasPrefix(match[1], "//") {
			t.Errorf("login resource %q is not same-origin", match[1])
		}
	}
}

// TestLoginV7CSPIsExactNonceBoundAndStrict pins the new login policy byte for byte
// against the nonce in the served document. It allows exactly the external V7
// stylesheet/scripts and data: images; no unsafe-inline, no unsafe-eval and no
// wildcard may enter. Fresh responses must get fresh nonces.
func TestLoginV7CSPIsExactNonceBoundAndStrict(t *testing.T) {
	t.Parallel()
	g := &gateway{publicHost: "203.0.113.10:9843", sessionKey: []byte(strings.Repeat("s", 32))}
	seen := map[string]bool{}
	render := func(lang string) (string, string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "https://203.0.113.10:9843/login?lang="+lang, nil)
		req.Host = "203.0.113.10:9843"
		rec := httptest.NewRecorder()
		g.loginPage(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("lang=%s login status=%d", lang, rec.Code)
		}
		body := rec.Body.String()
		match := loginV7TemplateNoncePattern.FindStringSubmatch(body)
		if len(match) != 2 || match[1] == "" {
			t.Fatalf("lang=%s: no nonce-bearing inline style found in %q", lang, body)
		}
		if match[1] == "nonce-value-for-test" {
			t.Fatalf("lang=%s: handler reused the test-only fixed nonce", lang)
		}
		nonce := match[1]
		want := "default-src 'none'; style-src 'self' 'nonce-" + nonce + "'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
		got := rec.Header().Get("Content-Security-Policy")
		if got != want {
			t.Fatalf("lang=%s:\n got CSP %q\nwant CSP %q", lang, got, want)
		}
		for _, weak := range []string{"unsafe-inline", "unsafe-eval", "unsafe-hashes", "*", "http:", "https:"} {
			if strings.Contains(got, weak) {
				t.Errorf("lang=%s: CSP contains forbidden token %q: %q", lang, weak, got)
			}
		}
		if strings.Count(got, "data:") != 1 || !strings.Contains(got, "img-src 'self' data:;") {
			t.Errorf("lang=%s: data: must be allowed for images only: %q", lang, got)
		}
		if strings.Contains(got, "script-src 'self' 'nonce-") || strings.Contains(got, "script-src 'self' unsafe") {
			t.Errorf("lang=%s: script-src must be exactly 'self': %q", lang, got)
		}
		return body, nonce
	}

	for _, lang := range []string{"de", "en", "ru", "zh-CN"} {
		_, nonce := render(lang)
		if seen[nonce] {
			t.Errorf("lang=%s: nonce %q was reused across responses", lang, nonce)
		}
		seen[nonce] = true
	}
	// A second render in the same language must not reuse the first nonce.
	_, again := render("en")
	if seen[again] {
		t.Errorf("a repeated login render reused nonce %q", again)
	}
}

// Shared fixtures for the asset-proxy tests in login_assets_test.go.
// loginV7ProbeAsset describes one response from the fake loopback control plane.
type loginV7ProbeAsset struct {
	Body        string
	Status      int
	ContentType string
	Location    string
}

// loginV7ProbeRequest records what the gateway actually sent to the backend, so the
// tests can prove the client's path, query, cookies, auth and origins never leak.
type loginV7ProbeRequest struct {
	Method, Path, RawQuery, RequestURI, Host string
	UserAgent, Accept, AcceptEncoding        string
	Cookie, Authorization, XProbe            string
	Origin, Referer                          string
}

// loginV7Probe is a concurrency-safe fake control-plane /assets/ endpoint.
type loginV7Probe struct {
	mu       sync.Mutex
	requests []loginV7ProbeRequest
	assets   map[string]loginV7ProbeAsset
}

func (p *loginV7Probe) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	p.requests = append(p.requests, loginV7ProbeRequest{
		Method: r.Method, Path: r.URL.Path, RawQuery: r.URL.RawQuery, RequestURI: r.URL.RequestURI(),
		Host: r.Host, UserAgent: r.UserAgent(), Accept: r.Header.Get("Accept"),
		AcceptEncoding: r.Header.Get("Accept-Encoding"), Cookie: r.Header.Get("Cookie"),
		Authorization: r.Header.Get("Authorization"), XProbe: r.Header.Get("X-Probe"),
		Origin: r.Header.Get("Origin"), Referer: r.Header.Get("Referer"),
	})
	p.mu.Unlock()

	asset, ok := p.assets[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	// Deliberate backend headers that must never be copied by the gateway.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Set-Cookie", "backend_probe=leak; Path=/")
	w.Header().Set("X-Backend-Internal", "must-not-leak")
	if asset.ContentType != "" {
		w.Header().Set("Content-Type", asset.ContentType)
	}
	if asset.Location != "" {
		w.Header().Set("Location", asset.Location)
	}
	status := asset.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, asset.Body)
}

func (p *loginV7Probe) snapshot() []loginV7ProbeRequest {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]loginV7ProbeRequest(nil), p.requests...)
}

func loginV7StandardAssets() map[string]loginV7ProbeAsset {
	return map[string]loginV7ProbeAsset{
		"/assets/v7-themes.css":  {Body: "/* GeDefense V7 test theme */\n:root{--v7-accent:#A78BFA;}\n", ContentType: "text/css; charset=utf-8"},
		"/assets/v7-i18n.js":     {Body: "'use strict';window.GeDefenseV7I18n={};\n", ContentType: "text/javascript; charset=utf-8"},
		"/assets/v7-login-ux.js": {Body: "'use strict';(()=>{const t=document.getElementById('pwToggle');})();\n", ContentType: "text/javascript; charset=utf-8"},
		"/assets/v7-switcher.js": {Body: "'use strict';(()=>{})();\n", ContentType: "text/javascript; charset=utf-8"},
	}
}

func newLoginV7Gateway(t *testing.T, backendURL string) *gateway {
	t.Helper()
	g := &gateway{
		backend:      mustURL(t, backendURL),
		backendToken: strings.Repeat("a", 40),
		sessionKey:   bytes.Repeat([]byte("s"), 32),
		limiter:      newLimiter(),
	}
	return g
}

// newLoginV7Front starts a fake backend and the real gateway security + routing
// chain in front of it. The test client never follows redirects, so the session
// gate's 303 to /login is observable.
func newLoginV7Front(t *testing.T, probe *loginV7Probe) (*gateway, *httptest.Server, *http.Client) {
	t.Helper()
	backend := httptest.NewServer(probe)
	t.Cleanup(backend.Close)
	g := newLoginV7Gateway(t, backend.URL)
	g.proxy = g.newProxy()
	front := httptest.NewTLSServer(g.security(g.routes()))
	t.Cleanup(front.Close)
	frontURL := mustURL(t, front.URL)
	g.publicHost = frontURL.Host
	g.publicOrigin = front.URL
	client := front.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return g, front, client
}

func loginV7Request(t *testing.T, client *http.Client, method, rawURL string, headers map[string]string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		t.Fatalf("read %s %s: %v", method, rawURL, err)
	}
	return resp, string(body)
}
