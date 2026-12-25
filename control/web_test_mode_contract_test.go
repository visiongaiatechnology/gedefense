package main

// Welle 7: the dashboard must show a visible, non-blocking warning while the
// TTL-bounded test mode (block_without_ban) is active. These contract tests pin
// the served markup / accessibility attributes, the status-to-DOM wiring, the
// four-catalogue i18n parity and the pure banner model (via Node, when
// available). They complement the existing asset, i18n and DOM-sink contracts.

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func testModeWebFile(t *testing.T, name string) string {
	t.Helper()
	body, err := webAssets.ReadFile("web/" + name)
	if err != nil {
		t.Fatalf("embedded web asset %s: %v", name, err)
	}
	return string(body)
}

// testModeBannerMarkup returns the opening tag and the inner HTML of the
// served test-mode banner so assertions do not accidentally match unrelated
// elements elsewhere in the document.
func testModeBannerMarkup(t *testing.T) (string, string) {
	t.Helper()
	html := testModeWebFile(t, "index.html")
	anchor := strings.Index(html, `id="testModeBanner"`)
	if anchor < 0 {
		t.Fatal("index.html no longer contains the test-mode warning banner (id=testModeBanner)")
	}
	tagStart := strings.LastIndex(html[:anchor], "<")
	tagEnd := strings.Index(html[anchor:], ">")
	if tagStart < 0 || tagEnd < 0 {
		t.Fatal("test-mode banner opening tag could not be delimited")
	}
	openTag := html[tagStart : anchor+tagEnd+1]
	rest := html[anchor+tagEnd+1:]
	end := strings.Index(rest, `id="connectionBanner"`)
	if end < 0 {
		t.Fatal("connectionBanner is no longer the next banner after the test-mode banner")
	}
	return openTag, rest[:end]
}

func TestTestModeBannerMarkupIsVisibleAccessibleAndNonBlocking(t *testing.T) {
	t.Parallel()
	openTag, body := testModeBannerMarkup(t)

	// An informational live region (not a dialog, not a focus trap): the banner
	// must not block the workspace and must be announced as a status.
	if !strings.HasPrefix(openTag, "<div ") {
		t.Fatalf("test-mode banner is no longer a non-blocking div: %s", openTag)
	}
	for _, required := range []string{
		`id="testModeBanner"`,
		`role="status"`,
		`aria-live="polite"`,
		`aria-atomic="true"`,
		`hidden`,
		`class="test-mode-banner"`,
	} {
		if !strings.Contains(openTag, required) {
			t.Fatalf("test-mode banner opening tag lost %s: %s", required, openTag)
		}
	}
	for _, required := range []string{
		`id="testModeTitle"`,
		`data-i18n="testMode.title"`,
		`id="testModeDetail"`,
		`data-i18n="testMode.note"`,
	} {
		if !strings.Contains(body, required) {
			t.Fatalf("test-mode banner body lost %s", required)
		}
	}
	if strings.Contains(openTag, "aria-modal") || strings.Contains(body, "<dialog") {
		t.Fatal("test-mode banner became a modal/blocking surface")
	}
	if match := regexp.MustCompile(`(?i)\son[a-z]{3,}\s*=`).FindString(openTag + body); match != "" {
		t.Fatalf("test-mode banner introduced an inline event handler: %q", match)
	}
	if strings.Contains(openTag+body, "style=") {
		t.Fatal("test-mode banner relies on an inline style attribute (CSP)")
	}

	html := testModeWebFile(t, "index.html")
	headerEnd := strings.Index(html, "</header>")
	bannerStart := strings.Index(html, `id="testModeBanner"`)
	workspace := strings.Index(html, `<main id="workspace"`)
	if headerEnd < 0 || bannerStart < 0 || workspace < 0 || !(headerEnd < bannerStart && bannerStart < workspace) {
		t.Fatal("test-mode banner must sit between the topbar and the workspace")
	}

	css := testModeWebFile(t, "css/layout.css")
	for _, selector := range []string{
		".test-mode-banner {",
		".test-mode-banner:has(+ #connectionBanner:not([hidden]))",
		".test-mode-banner[hidden]",
		".test-mode-indicator",
		".test-mode-copy",
		".test-mode-detail",
	} {
		if !strings.Contains(css, selector) {
			t.Fatalf("layout.css lost the test-mode banner style %q", selector)
		}
	}
}

func TestTestModeBannerIsWiredIntoStatusRefreshAndStreamPaths(t *testing.T) {
	t.Parallel()
	state := testModeWebFile(t, "js/state.js")
	render := testModeWebFile(t, "render.js")

	// updateSnapshot is the single render entry for both the REST refresh and
	// the SSE snapshot stream; the banner sync must run inside it.
	start := strings.Index(state, "function updateSnapshot(data) {")
	if start < 0 {
		t.Fatal("updateSnapshot no longer exists in state.js")
	}
	end := strings.Index(state[start:], "\n}")
	if end < 0 {
		t.Fatal("updateSnapshot is unterminated")
	}
	updateBody := state[start : start+end]
	if !strings.Contains(updateBody, "syncTestModeBanner(data)") {
		t.Fatal("updateSnapshot does not synchronise the test-mode banner")
	}

	for _, anchor := range []string{
		"renderTestModeBanner,",
		"resolveTestModeView,",
		"testModeExpiryDelay,",
		"function syncTestModeBanner(data)",
		"resolveTestModeView(testModeView, data)",
		"renderTestModeBanner(testModeView)",
		"function scheduleTestModeRefresh(view)",
		"if (!view || view.active !== true) return",
		"testModePollTimer = globalThis.setInterval(",
		"testModeExpiryDelay(view)",
		"testModeExpiryTimer = globalThis.setTimeout(",
		"updateSnapshot(snap)",
		"updateSnapshot(payload)",
	} {
		if !strings.Contains(state, anchor) {
			t.Fatalf("state.js lost the test-mode wiring anchor %q", anchor)
		}
	}

	// Only a payload that carries test_mode may replace the remembered view;
	// otherwise an SSE snapshot (which has no test_mode field) would hide a
	// still-active warning. A /status payload with active:false replaces it.
	syncStart := strings.Index(state, "function syncTestModeBanner(data) {")
	syncEnd := strings.Index(state[syncStart:], "\n}")
	if syncStart < 0 || syncEnd < 0 {
		t.Fatal("syncTestModeBanner is missing or unterminated")
	}
	syncBody := state[syncStart : syncStart+syncEnd]
	if !strings.Contains(syncBody, "testModeView = resolveTestModeView(testModeView, data)") ||
		!strings.Contains(syncBody, "renderTestModeBanner(testModeView)") {
		t.Fatalf("syncTestModeBanner no longer preserves the last authoritative view:\n%s", syncBody)
	}

	// The pure model and the DOM writer must use the authoritative fields and
	// text-only writes.
	for _, anchor := range []string{
		"export function testModeBannerModel(testMode)",
		"testMode.active !== true",
		"testMode.suppress_kinetic_bans === true",
		"testMode.suppress_xdr_ip_bans === true",
		"testMode.allowed_cidrs",
		"testMode.expires_at",
		"export function resolveTestModeView(previous, payload)",
		"hasOwnProperty.call(payload, 'test_mode')",
		"export function testModeExpiryDelay(testMode, now = Date.now())",
		"Math.min(untilExpiry + 1000, 2147483000)",
		"export function renderTestModeBanner(testMode)",
		"banner.hidden = true",
		"banner.hidden = false",
		"text('testModeDetail', model.detail)",
		"text('testModeDetail', '')",
		"byID('testModeBanner')",
	} {
		if !strings.Contains(render, anchor) {
			t.Fatalf("render.js lost the test-mode banner anchor %q", anchor)
		}
	}
	if match := regexp.MustCompile(`\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|document\.write\(`).FindString(render); match != "" {
		t.Fatalf("render.js uses an unsafe HTML sink: %q", match)
	}
}

func TestTestModeBannerCatalogParityAndPlaceholders(t *testing.T) {
	t.Parallel()
	catalogs := map[string]map[string]string{}
	keyword := map[string]string{
		"de": "WARNUNG", "en": "WARNING", "ru": "ВНИМАНИЕ", "zh-CN": "警告",
	}
	keys := []string{
		"testMode.title",
		"testMode.detail",
		"testMode.note",
		"testMode.scope.kinetic",
		"testMode.scope.xdr",
		"testMode.scope.none",
		"testMode.cidrsUnknown",
		"testMode.expiryUnknown",
	}
	tokenPattern := regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
	for _, language := range []string{"de", "en", "ru", "zh-CN"} {
		source := testModeWebFile(t, "i18n/"+language+".js")
		const marker = "export const catalog = Object.freeze("
		start := strings.Index(source, marker)
		end := strings.LastIndex(source, ");")
		if start < 0 || end < start {
			t.Fatalf("catalogue %s has an unexpected structure", language)
		}
		catalog := map[string]string{}
		if err := json.Unmarshal([]byte(source[start+len(marker):end]), &catalog); err != nil {
			t.Fatalf("catalogue %s is not valid JSON: %v", language, err)
		}
		catalogs[language] = catalog
		for _, key := range keys {
			if value := strings.TrimSpace(catalog[key]); value == "" {
				t.Errorf("catalogue %s is missing the non-empty key %q", language, key)
			}
		}
		if !strings.Contains(catalog["testMode.title"], keyword[language]) {
			t.Errorf("catalogue %s title is not localised: %q", language, catalog["testMode.title"])
		}
		tokens := map[string]bool{}
		for _, match := range tokenPattern.FindAllStringSubmatch(catalog["testMode.detail"], -1) {
			tokens[match[1]] = true
		}
		got := make([]string, 0, len(tokens))
		for token := range tokens {
			got = append(got, token)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != "cidrs,expires,scope" {
			t.Errorf("catalogue %s testMode.detail placeholders = %v, want [cidrs expires scope]", language, got)
		}
	}
	if len(catalogs) != 4 {
		t.Fatalf("expected four catalogues, parsed %d", len(catalogs))
	}
	for _, key := range keys {
		for _, language := range []string{"de", "en", "ru", "zh-CN"} {
			if _, ok := catalogs[language][key]; !ok {
				t.Errorf("key %q is missing from %s", key, language)
			}
		}
	}
	// The two dynamic model fallbacks must exist as non-empty translations in
	// every catalogue as well (the parity test above covers all other keys).
	for _, language := range []string{"de", "en", "ru", "zh-CN"} {
		for _, key := range []string{"testMode.cidrsUnknown", "testMode.expiryUnknown", "testMode.scope.none"} {
			if strings.TrimSpace(catalogs[language][key]) == "" {
				t.Errorf("%s: %q must carry a non-empty fallback", language, key)
			}
		}
	}
}

// TestTestModeBannerModelBehaviour executes the pure banner model and the DOM
// writer in Node. The Go contract tests above keep working when Node is absent;
// in the normal dev/CI environment this proves localization, placeholder
// substitution, scope precision and the show/hide decision for real.
func TestTestModeBannerModelBehaviour(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available; static test-mode banner contract still runs")
	}
	renderPath, err := filepath.Abs("web/render.js")
	if err != nil {
		t.Fatalf("resolve web/render.js: %v", err)
	}
	i18nPath, err := filepath.Abs("web/i18n.js")
	if err != nil {
		t.Fatalf("resolve web/i18n.js: %v", err)
	}
	script := `import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';

const elements = {
  testModeBanner: { hidden: true },
  testModeDetail: { textContent: '' }
};
globalThis.document = {
  documentElement: {},
  querySelectorAll: () => [],
  querySelector: () => null,
  getElementById: id => elements[id] || null,
  dispatchEvent: () => {}
};
if (typeof globalThis.CustomEvent === 'undefined') {
  globalThis.CustomEvent = class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } };
}

const render = await import(pathToFileURL(process.env.GEDEFENSE_RENDER_JS).href);
const i18n = await import(pathToFileURL(process.env.GEDEFENSE_I18N_JS).href);

assert.equal(render.testModeBannerModel(null).active, false);
assert.equal(render.testModeBannerModel(undefined).active, false);
assert.equal(render.testModeBannerModel({ active: false }).active, false);
assert.equal(render.testModeBannerModel({ active: 'true' }).active, false, 'only literal true activates the banner');
assert.equal(render.testModeBannerModel({ active: 1 }).active, false, 'truthy non-boolean must not activate the banner');
assert.equal(render.testModeBannerModel({}).active, false);

const future = new Date(Date.now() + 60 * 60 * 1000).toISOString();
const view = { active: true, allowed_cidrs: ['192.0.2.0/24', '2001:db8::/64'], expires_at: future, suppress_kinetic_bans: true, suppress_xdr_ip_bans: false };

// A stream snapshot without test_mode must keep the last authoritative view;
// an explicit status payload replaces or clears it.
const activeView = { active: true, allowed_cidrs: ['192.0.2.0/24'], expires_at: future, suppress_kinetic_bans: true };
assert.equal(render.resolveTestModeView(null, {}), null, 'a payload without test_mode has no view yet');
assert.equal(render.resolveTestModeView(activeView, { xdr: {} }), activeView, 'SSE snapshot without test_mode must preserve the active view');
assert.equal(render.resolveTestModeView(activeView, { test_mode: { active: false } }).active, false, 'status active:false replaces the view');
assert.equal(render.resolveTestModeView(activeView, { test_mode: null }), null, 'null test_mode clears the view');
assert.equal(render.resolveTestModeView(activeView, { test_mode: 'bad' }), null, 'malformed test_mode clears the view');
assert.equal(render.resolveTestModeView(activeView, { test_mode: activeView }), activeView);

// Expiry timing: one second after expires_at, never a tight loop for a past TTL.
const fixedNow = Date.parse('2026-12-23T22:00:00Z');
assert.equal(render.testModeExpiryDelay({ active: true, expires_at: '2026-12-23T23:00:00Z' }, fixedNow), 3601000);
assert.equal(render.testModeExpiryDelay({ active: true, expires_at: '2026-12-23T21:59:59Z' }, fixedNow), 0);
assert.equal(render.testModeExpiryDelay({ active: true }, fixedNow), 0);
assert.equal(render.testModeExpiryDelay({ active: false, expires_at: '2026-12-23T23:00:00Z' }, fixedNow), 0);
assert.equal(render.testModeExpiryDelay(null, fixedNow), 0);

const expectations = {
  de: { keyword: 'WARNUNG', unknownCidr: 'keine CIDR gemeldet', unknownExpiry: 'unbekannt' },
  en: { keyword: 'WARNING', unknownCidr: 'no CIDR reported', unknownExpiry: 'unknown' },
  ru: { keyword: 'ВНИМАНИЕ', unknownCidr: 'CIDR не указаны', unknownExpiry: 'неизвестно' },
  'zh-CN': { keyword: '警告', unknownCidr: '未报告 CIDR', unknownExpiry: '未知' }
};
for (const [lang, expected] of Object.entries(expectations)) {
  i18n.setLanguage(lang);
  const title = i18n.t('testMode.title');
  assert.ok(title.includes(expected.keyword), lang + ' title not localised: ' + title);
  assert.ok(title.includes('block_without_ban'), lang + ' title lost the mode name: ' + title);
  const model = render.testModeBannerModel(view);
  assert.equal(model.active, true);
  assert.ok(model.detail.includes('192.0.2.0/24') && model.detail.includes('2001:db8::/64'), lang + ' detail lacks CIDRs: ' + model.detail);
  assert.ok(model.detail.includes('Kinetic'), lang + ' detail lacks the kinetic scope: ' + model.detail);
  assert.ok(!model.detail.includes('XDR'), lang + ' detail claims an XDR suppression that was not configured: ' + model.detail);
  assert.ok(!/[{}]/.test(model.detail), lang + ' detail kept an unresolved placeholder: ' + model.detail);
  const both = render.testModeBannerModel({ ...view, suppress_xdr_ip_bans: true });
  assert.ok(both.detail.includes('Kinetic') && both.detail.includes('XDR'), lang + ' detail lacks both scopes: ' + both.detail);
  const empty = render.testModeBannerModel({ active: true, allowed_cidrs: [], expires_at: '' });
  assert.ok(empty.detail.includes(expected.unknownCidr), lang + ' missing CIDR fallback: ' + empty.detail);
  assert.ok(empty.detail.includes(expected.unknownExpiry), lang + ' missing expiry fallback: ' + empty.detail);
  const inactive = render.testModeBannerModel({ active: false, allowed_cidrs: ['192.0.2.0/24'], expires_at: future });
  assert.deepEqual(inactive, { active: false, detail: '' });
}

i18n.setLanguage('de');
elements.testModeBanner.hidden = true;
elements.testModeDetail.textContent = '';
assert.equal(render.renderTestModeBanner(view), true);
assert.equal(elements.testModeBanner.hidden, false);
assert.ok(elements.testModeDetail.textContent.includes('192.0.2.0/24'));
assert.equal(render.renderTestModeBanner({ active: false }), false);
assert.equal(elements.testModeBanner.hidden, true);
assert.equal(elements.testModeDetail.textContent, '');
assert.equal(render.renderTestModeBanner(null), false);
assert.equal(elements.testModeBanner.hidden, true);
console.log('testmode banner model: ok (de, en, ru, zh-CN)');
`
	scriptPath := filepath.Join(t.TempDir(), "testmode_banner_test.mjs")
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		t.Fatalf("write node harness: %v", err)
	}
	command := exec.Command(node, scriptPath)
	command.Env = append(os.Environ(),
		"GEDEFENSE_RENDER_JS="+renderPath,
		"GEDEFENSE_I18N_JS="+i18nPath,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("test-mode banner model behaviour failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "testmode banner model: ok") {
		t.Fatalf("node harness did not confirm success: %s", output)
	}
}
