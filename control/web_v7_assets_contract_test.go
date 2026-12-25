// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package main

// V7 UI contract, part 1/3: embedded assets, index wiring, legacy branding, the
// preserved Test-Mode banner styles, CSP and static switcher/theme safety.
//   - the three new assets are embedded, allowlisted and served with the right type;
//   - index.html loads the theme sheet last, carries the default V7 theme, the
//     GeDefense V7 badge and the two classic scripts after the module entry point;
//   - the test-mode banner CSS survived the layout.css diff-merge;
//   - "V6.4 VASILI" / brand.sub are gone from the embedded dashboard;
//   - the new JS is CSP/Trusted-Types clean, local-only and keeps the Classic
//     fallback, the one-time gallery and the optional test-mode simulation;
//   - the CSP still allows local + data: images only and never inline/eval.
//
// Shared helpers live here; the i18n parity test is in
// web_v7_i18n_contract_test.go and the Node behaviour harness/runner in
// web_v7_switcher_contract_test.go. Splitting keeps every test file <=500 lines
// without changing any assertion.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var (
	v7StylesheetLinkPattern = regexp.MustCompile(`<link\s+rel="stylesheet"\s+href="([^"]+)"\s*>`)
	v7ScriptTagPattern      = regexp.MustCompile(`<script\b[^>]*\bsrc="([^"]+)"[^>]*>`)
)

func v7Catalogs(t *testing.T) map[string]map[string]string {
	t.Helper()
	source := embeddedWebFile(t, "v7-i18n.js")
	const marker = "const CATALOGS = "
	start := strings.Index(source, marker)
	if start < 0 {
		t.Fatal("v7-i18n.js lost the CATALOGS map")
	}
	rest := source[start+len(marker):]
	end := strings.Index(rest, "\n  };")
	if end < 0 {
		t.Fatal("v7-i18n.js CATALOGS map is unterminated")
	}
	// rest[end:] is "\n  };" - the JSON object's closing brace is end+3.
	block := rest[:end+4]
	catalogs := map[string]map[string]string{}
	if err := json.Unmarshal([]byte(block), &catalogs); err != nil {
		t.Fatalf("v7-i18n.js CATALOGS is not valid JSON: %v", err)
	}
	return catalogs
}

func v7MatchedAssets(t *testing.T) map[string]bool {
	t.Helper()
	return map[string]bool{
		"v7-themes.css":  true,
		"v7-i18n.js":     true,
		"v7-switcher.js": true,
	}
}

// TestV7AssetsAreEmbeddedAllowlistedAndServed proves go:embed and the real
// /assets/ route serve the three new files (and that the allowlist entry exists,
// otherwise the exhaustive asset contract would fail with a 404).
func TestV7AssetsAreEmbeddedAllowlistedAndServed(t *testing.T) {
	t.Parallel()
	cfg := defaultConfig()
	server := NewAPIServer(cfg, NewState("test", cfg), nil, nil, nil, nil, nil, nil, "0123456789abcdef0123456789abcdef")

	cases := []struct {
		name        string
		contentType string
	}{
		{"v7-themes.css", "text/css; charset=utf-8"},
		{"v7-i18n.js", "text/javascript; charset=utf-8"},
		{"v7-switcher.js", "text/javascript; charset=utf-8"},
	}
	for _, tc := range cases {
		if !webAssetAllowlist[tc.name] {
			t.Errorf("%s is embedded but missing from webAssetAllowlist (asset route would 404)", tc.name)
		}
		body := embeddedWebFile(t, tc.name)
		if len(body) == 0 {
			t.Errorf("%s is empty", tc.name)
		}
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/assets/"+tc.name, nil)
		req.Host = "127.0.0.1"
		server.http.Handler.ServeHTTP(recorder, req)
		if recorder.Code != http.StatusOK {
			t.Fatalf("GET /assets/%s status=%d want=200", tc.name, recorder.Code)
		}
		if got := recorder.Header().Get("Content-Type"); got != tc.contentType {
			t.Errorf("GET /assets/%s content-type=%q want=%q", tc.name, got, tc.contentType)
		}
		if recorder.Body.String() != body {
			t.Errorf("GET /assets/%s did not serve the embedded bytes", tc.name)
		}
		if recorder.Header().Get("ETag") == "" {
			t.Errorf("GET /assets/%s lost its ETag", tc.name)
		}
	}
}

// TestV7IndexIntegratesThemeBrandingScriptsAndKeepsTestModeBanner pins the served
// markup order: default data-v7-theme, V7 badge, v7-themes.css as the last
// stylesheet in <head>, the module entry point followed by v7-i18n.js and
// v7-switcher.js at the end of <body>, and the Test-Mode banner that the
// layout.css diff-merge had to preserve.
func TestV7IndexIntegratesThemeBrandingScriptsAndKeepsTestModeBanner(t *testing.T) {
	t.Parallel()
	index := embeddedWebFile(t, "index.html")

	if !strings.Contains(index, `<html lang="de" data-v7-theme="obsidian-champagne">`) {
		t.Fatal("index.html must default to <html lang=\"de\" data-v7-theme=\"obsidian-champagne\">")
	}
	if !strings.Contains(index, `<strong class="brand-title">GeDefense <span class="brand-v7-pill">V7</span></strong>`) {
		t.Fatal("index.html sidebar branding is not GeDefense with the brand-v7-pill V7 badge")
	}
	for _, banned := range []string{"V6.4 VASILI", `data-i18n="brand.sub"`, `class="brand-sub"`} {
		if strings.Contains(index, banned) {
			t.Errorf("index.html still contains legacy branding marker %q", banned)
		}
	}

	// v7-themes.css is the last stylesheet and still lives in <head>.
	headEnd := strings.Index(index, "</head>")
	if headEnd < 0 {
		t.Fatal("index.html has no </head>")
	}
	linkMatches := v7StylesheetLinkPattern.FindAllStringSubmatchIndex(index, -1)
	if len(linkMatches) < 20 {
		t.Fatalf("only %d stylesheet links found; the scan looks wrong", len(linkMatches))
	}
	last := linkMatches[len(linkMatches)-1]
	if got := index[last[2]:last[3]]; got != "/assets/v7-themes.css" {
		t.Fatalf("last stylesheet = %q, want /assets/v7-themes.css", got)
	}
	if last[0] > headEnd {
		t.Fatal("v7-themes.css is not inside <head>")
	}
	if strings.Count(index, `href="/assets/v7-themes.css"`) != 1 {
		t.Fatal("v7-themes.css must be linked exactly once")
	}

	// Scripts: one module root followed by the two classic V7 scripts in order.
	scriptMatches := v7ScriptTagPattern.FindAllStringSubmatchIndex(index, -1)
	gotScripts := make([]string, 0, len(scriptMatches))
	for _, match := range scriptMatches {
		gotScripts = append(gotScripts, index[match[2]:match[3]])
	}
	wantScripts := []string{"/assets/app.js", "/assets/v7-i18n.js", "/assets/v7-switcher.js"}
	if strings.Join(gotScripts, ",") != strings.Join(wantScripts, ",") {
		t.Fatalf("script order = %v, want %v", gotScripts, wantScripts)
	}
	if strings.Count(index, "<script") != len(wantScripts) {
		t.Fatalf("index.html must load exactly %d scripts, found %d", len(wantScripts), strings.Count(index, "<script"))
	}
	if strings.Count(index, `type="module"`) != 1 {
		t.Fatalf("index.html must keep exactly one type=module entry point, found %d", strings.Count(index, `type="module"`))
	}
	if !strings.Contains(index, `<script type="module" src="/assets/app.js"></script>`) {
		t.Fatal("the module entry point is no longer app.js")
	}
	bodyEnd := strings.LastIndex(index, "</body>")
	lastMain := strings.LastIndex(index, "</main>")
	for _, name := range []string{"/assets/v7-i18n.js", "/assets/v7-switcher.js"} {
		pos := strings.Index(index, `<script src="`+name+`"></script>`)
		if pos < 0 {
			t.Fatalf("%s is not loaded as a classic script", name)
		}
		if bodyEnd < 0 || pos > bodyEnd {
			t.Fatalf("%s is not before </body>", name)
		}
		if lastMain >= 0 && pos < lastMain {
			t.Fatalf("%s must sit at the end of the document, after the main views", name)
		}
	}

	// The Test-Mode banner markup (Welle 7) is still present between topbar and workspace.
	for _, marker := range []string{
		`id="testModeBanner"`, `class="test-mode-banner"`, `id="testModeDetail"`,
		`data-i18n="testMode.title"`, `data-i18n="testMode.note"`,
	} {
		if !strings.Contains(index, marker) {
			t.Errorf("index.html lost the test-mode banner marker %q", marker)
		}
	}

	// Diff-merge evidence: every Test-Mode banner selector from the pre-V7
	// layout.css block is still present in the package-based layout.css.
	layout := embeddedWebFile(t, "css/layout.css")
	for _, selector := range []string{
		".test-mode-banner {",
		".test-mode-banner:has(+ #connectionBanner:not([hidden]))",
		".test-mode-banner[hidden]",
		".test-mode-indicator",
		".test-mode-copy",
		".test-mode-copy .test-mode-detail",
		".test-mode-copy .test-mode-note",
	} {
		if !strings.Contains(layout, selector) {
			t.Errorf("layout.css lost the diff-merged test-mode banner selector %q", selector)
		}
	}
	themes := embeddedWebFile(t, "v7-themes.css")
	if !strings.Contains(themes, ".test-mode-banner") {
		t.Error("v7-themes.css no longer harmonises the test-mode banner surface")
	}
}

// TestV7LegacyBrandingIsGoneFromEmbeddedWeb enforces the zero-hit rule over the
// embedded dashboard: no V6.4 VASILI string and no brand.sub key or attribute.
// (The .brand-sub CSS class is a layout selector, not the i18n key, and stays.)
func TestV7LegacyBrandingIsGoneFromEmbeddedWeb(t *testing.T) {
	t.Parallel()
	catalogs := v7Catalogs(t)
	for _, language := range []string{"de", "en", "ru", "zh-CN"} {
		catalog, ok := catalogs[language]
		if !ok {
			t.Fatalf("v7 catalogs lack language %q", language)
		}
		if value, present := catalog["brand.sub"]; present && strings.TrimSpace(value) != "" {
			t.Errorf("v7-i18n.js %s still carries a non-empty brand.sub: %q", language, value)
		}
	}
	for _, name := range embeddedWebFilesRecursive(t) {
		if strings.HasSuffix(name, ".png") {
			continue
		}
		body := embeddedWebFile(t, name)
		if strings.Contains(body, "V6.4 VASILI") {
			t.Errorf("%s still contains the retired V6.4 VASILI tagline", name)
		}
		if strings.Contains(body, "brand.sub") {
			t.Errorf("%s still contains the retired brand.sub key", name)
		}
	}
}

// TestV7SwitcherIsCspSafeLocalOnlyAndKeepsClassicFallback pins the security and
// behaviour invariants that must survive the i18n refactor: no HTML sinks, no
// external network, local-only FileReader watermark, Classic 6.4.5 fallback,
// one-time gallery (not on /login), ?v7-welcome=1, guarded test-mode checkbox,
// and language-event refresh. It also enforces the <=500-line rule.
func TestV7SwitcherIsCspSafeLocalOnlyAndKeepsClassicFallback(t *testing.T) {
	t.Parallel()
	switcher := embeddedWebFile(t, "v7-switcher.js")
	i18nSource := embeddedWebFile(t, "v7-i18n.js")
	themes := embeddedWebFile(t, "v7-themes.css")

	for name, source := range map[string]string{"v7-switcher.js": switcher, "v7-i18n.js": i18nSource} {
		lines := strings.Count(source, "\n") + 1
		if lines > 500 {
			t.Errorf("%s has %d lines; the V7 JS budget is 500", name, lines)
		}
		forbiddenSink := regexp.MustCompile(`(?i)\.(innerHTML|outerHTML)\s*=|\[['"](innerHTML|outerHTML)['"]\]\s*=|insertAdjacentHTML\s*\(|document\.write\s*\(|createContextualFragment\s*\(|\.srcdoc\s*=|\.setHTML\(|eval\s*\(|new Function|set(?:Timeout|Interval)\(\s*['"]|setAttribute\(\s*['"]style|createElement\(\s*['"](script|iframe|object|embed)`)
		if match := forbiddenSink.FindString(source); match != "" {
			t.Errorf("%s uses a forbidden sink: %q", name, match)
		}
		if match := regexp.MustCompile(`(?i)['"]on[a-z]+\s*=`).FindString(source); match != "" {
			t.Errorf("%s embeds an inline event handler: %q", name, match)
		}
		if strings.Contains(source, "http://") || strings.Contains(source, "https://") {
			t.Errorf("%s references an external URL", name)
		}
		if match := regexp.MustCompile(`\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\b`).FindString(source); match != "" {
			t.Errorf("%s contains a network API: %q", name, match)
		}
		// Keep the sink word out of the new sources entirely, comments included.
		if strings.Contains(source, "innerHTML") {
			t.Errorf("%s mentions innerHTML", name)
		}
	}

	// Local-only logo watermark requirements.
	for _, marker := range []string{
		"document.documentElement.dataset.v7Logo || '/assets/gedefense-logo.png'",
		"const MAX_LOGO_BYTES = 2 * 1024 * 1024;",
		"image/png,image/svg+xml,image/webp",
		"readAsDataURL",
		"new FileReader()",
		"store.set(K_WM_SRC, defaultLogo())",
		"['corner', 'center', 'off']",
		"Math.min(0.28, parsedOp)",
		"Math.max(0, Math.min(0.28",
	} {
		if !strings.Contains(switcher, marker) {
			t.Errorf("v7-switcher.js lost the watermark contract marker %q", marker)
		}
	}

	// Classic 6.4.5 fallback: removes data-v7-theme, forces the legacy accent pair,
	// hides the watermark and disables V7-only colour controls.
	for _, marker := range []string{
		"const CLASSIC_A1 = '#4CC9FF';",
		"const CLASSIC_A2 = '#E7BD57';",
		"root.removeAttribute('data-v7-theme')",
		"const classic = st.model === 'original';",
		"const hidden = classic || st.wmPos === 'off' || !st.wmSrc;",
		"root.style.setProperty('--v7-accent', a1);",
		"root.style.setProperty('--v7-accent-2', a2);",
		"i1.disabled = classic;",
		"dot.disabled = classic;",
	} {
		if !strings.Contains(switcher, marker) {
			t.Errorf("v7-switcher.js lost the Classic fallback marker %q", marker)
		}
	}

	// Gallery, login suppression, test-mode guard and language refresh.
	for _, marker := range []string{
		"window.location.pathname.startsWith('/login')",
		"params.get('v7-welcome') === '1'",
		"store.get(K_ONBOARD, '') !== '1'",
		"store.set(K_ONBOARD, '1')",
		"typeof window.__v7SetTestMode === 'function'",
		"typeof window.__v7GetTestMode === 'function'",
		"document.addEventListener('gedefense:language', onLanguageChanged)",
		"I18N.setLanguage((event && event.detail) || '')",
		"I18N.apply(document)",
		"document.getElementById('v7OnboardBackdrop')",
	} {
		if !strings.Contains(switcher, marker) {
			t.Errorf("v7-switcher.js lost the behaviour marker %q", marker)
		}
	}

	// Theme sheet: V7 variants, watermark, gallery, badge and grain data URI; no
	// external import or remote URL.
	for _, marker := range []string{
		`[data-v7-theme^="amethyst-"]`, `[data-v7-theme="obsidian-champagne"]`,
		`.v7-watermark`, `.v7-onboard-backdrop`, `.brand-v7-pill`, `--v7-accent`,
		`data:image/svg+xml`, `.test-mode-banner`, `.v7-sw-status`,
	} {
		if !strings.Contains(themes, marker) {
			t.Errorf("v7-themes.css lost the theme contract marker %q", marker)
		}
	}
	if strings.Contains(themes, "@import") {
		t.Error("v7-themes.css gained an @import")
	}
	if regexp.MustCompile(`(?i)url\(\s*['"]?(https?:)?//`).MatchString(themes) {
		t.Error("v7-themes.css loads a remote URL")
	}
}

// TestV7CSPStillAllowsLocalAndDataImagesWithoutInline keeps the security policy
// pinned while the V7 grain and FileReader data: images rely on img-src data:.
func TestV7CSPStillAllowsLocalAndDataImagesWithoutInline(t *testing.T) {
	t.Parallel()
	policy := contentSecurityPolicy
	for _, forbidden := range []string{"unsafe-inline", "unsafe-eval", "'unsafe-hashes'", "*"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("CSP still grants %q", forbidden)
		}
	}
	for _, required := range []string{
		"default-src 'self'", "script-src 'self'", "style-src 'self'", "img-src 'self' data:",
		"object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'",
		"require-trusted-types-for 'script'", "connect-src 'self'", "worker-src 'none'",
	} {
		if !strings.Contains(policy, required) {
			t.Errorf("CSP missing required directive %q", required)
		}
	}

	cfg := defaultConfig()
	server := NewAPIServer(cfg, NewState("test", cfg), nil, nil, nil, nil, nil, nil, "0123456789abcdef0123456789abcdef")
	recorder := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	req.Host = "127.0.0.1"
	server.http.Handler.ServeHTTP(recorder, req)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET / status=%d want=200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Security-Policy"); got != policy {
		t.Fatalf("served CSP drifted from the constant: %q", got)
	}
}
