// SPDX-FileCopyrightText: 2026 VisionGaia Technology
// SPDX-License-Identifier: AGPL-3.0-only
package main

// V7 UI contract, part 3/3: browser-free behaviour of the real v7-i18n.js and
// v7-switcher.js sources in Node against a minimal DOM shim: default theme,
// Classic fallback + forced accents + hidden watermark, persistence, one-time
// gallery, ?v7-welcome=1, /login suppression, language switching, presets,
// colours, opacity 0, local logo validation/reset and the guarded test-mode
// checkbox. It does not replace the lead's browser E2E and needs no network.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// v7SwitcherBehaviourHarness is written to a temp .mjs file and executed by
// TestV7SwitcherBehaviour with Node. Shared helpers live in
// web_v7_assets_contract_test.go; every assertion is unchanged from the original
// single-file contract (only blank lines inside the JS body were compacted to
// keep this file within the 500-line budget).
const v7SwitcherBehaviourHarness = `import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
const i18nSource = fs.readFileSync(process.env.GEDEFENSE_V7_I18N_JS, 'utf8');
const switcherSource = fs.readFileSync(process.env.GEDEFENSE_V7_SWITCHER_JS, 'utf8');
class FakeClassList {
  constructor() { this.set = new Set(); }
  add(...names) { names.forEach((name) => this.set.add(name)); }
  remove(...names) { names.forEach((name) => this.set.delete(name)); }
  contains(name) { return this.set.has(name); }
  toggle(name, force) {
    const on = force === undefined ? !this.set.has(name) : !!force;
    if (on) this.set.add(name); else this.set.delete(name);
    return on;
  }
}
class FakeStyle {
  constructor() { this.props = new Map(); }
  setProperty(name, value) { this.props.set(name, String(value)); }
  getPropertyValue(name) { return this.props.get(name) || ''; }
}
class FakeNode {
  constructor(tag) {
    this.tagName = String(tag).toUpperCase();
    this.children = [];
    this.parentNode = null;
    this.attributes = new Map();
    this.listeners = new Map();
    this.classList = new FakeClassList();
    this.style = new FakeStyle();
    this.dataset = {};
    this.hidden = false;
    this.disabled = false;
    this.value = '';
    this.checked = false;
    this.files = [];
    this.tabIndex = 0;
    this._id = '';
    this._text = '';
  }
  get className() { return [...this.classList.set].join(' '); }
  set className(value) { this.classList.set = new Set(String(value).split(/\s+/).filter(Boolean)); }
  get id() { return this._id; }
  set id(value) { this._id = String(value); }
  get textContent() { return this._text; }
  set textContent(value) { this._text = String(value); this.children = []; }
  setAttribute(name, value) { this.attributes.set(name, String(value)); if (name === 'id') this._id = String(value); }
  getAttribute(name) { return this.attributes.has(name) ? this.attributes.get(name) : null; }
  hasAttribute(name) { return this.attributes.has(name); }
  removeAttribute(name) { this.attributes.delete(name); }
  appendChild(child) {
    if (typeof child === 'string') { this._text += child; return child; }
    child.parentNode = this;
    this.children.push(child);
    return child;
  }
  append(...items) { items.forEach((item) => this.appendChild(item)); }
  prepend(...items) {
    items.slice().reverse().forEach((item) => {
      if (typeof item === 'string') { this._text = item + this._text; return; }
      item.parentNode = this;
      this.children.unshift(item);
    });
  }
  remove() {
    if (!this.parentNode) return;
    this.parentNode.children = this.parentNode.children.filter((child) => child !== this);
    this.parentNode = null;
  }
  addEventListener(type, handler) {
    if (!this.listeners.has(type)) this.listeners.set(type, []);
    this.listeners.get(type).push(handler);
  }
  dispatch(type, event = {}) {
    (this.listeners.get(type) || []).forEach((handler) => handler({ target: this, preventDefault() {}, ...event }));
  }
  focus() {}
  querySelectorAll(selector) { return collect(this, selector); }
  querySelector(selector) { return collect(this, selector)[0] || null; }
}
class FakeFileReader {
  readAsDataURL(file) {
    this.result = file && file.__dataUrl ? file.__dataUrl : 'data:image/png;base64,AAAA';
    if (typeof this.onload === 'function') this.onload();
  }
}
function matches(node, selector) {
  if (selector.startsWith('.')) return node.classList.contains(selector.slice(1));
  if (selector.startsWith('#')) return node.id === selector.slice(1);
  const attr = /^\[([a-z0-9-]+)\]$/i.exec(selector);
  if (attr) return node.attributes.has(attr[1]);
  if (/^[a-z][a-z0-9]*$/i.test(selector)) return node.tagName === selector.toUpperCase();
  throw new Error('unsupported selector: ' + selector);
}
function collect(root, selector) {
  const found = [];
  for (const child of root.children) {
    if (matches(child, selector)) found.push(child);
    found.push(...collect(child, selector));
  }
  return found;
}
function makeEnv(opts = {}) {
  const storage = opts.storage instanceof Map ? new Map(opts.storage) : new Map(Object.entries(opts.storage || {}));
  const localStorage = {
    getItem: (key) => (storage.has(key) ? storage.get(key) : null),
    setItem: (key, value) => { storage.set(key, String(value)); },
    removeItem: (key) => { storage.delete(key); },
  };
  const documentElement = new FakeNode('html');
  documentElement.lang = opts.lang || 'de';
  documentElement.dataset = { v7Logo: opts.logo || '' };
  const body = new FakeNode('body');
  documentElement.appendChild(body);
  const documentListeners = new Map();
  const document = {
    readyState: 'complete',
    documentElement,
    body,
    createElement: (tag) => new FakeNode(tag),
    getElementById: (id) => collect(body, '#' + id)[0] || null,
    querySelectorAll: (selector) => collect(body, selector),
    querySelector: (selector) => collect(body, selector)[0] || null,
    addEventListener: (type, handler) => {
      if (!documentListeners.has(type)) documentListeners.set(type, []);
      documentListeners.get(type).push(handler);
    },
    dispatch: (type, event = {}) => {
      (documentListeners.get(type) || []).forEach((handler) => handler({ target: document, ...event }));
    },
  };
  const historyCalls = [];
  const events = [];
  const testModeCalls = [];
  const windowObj = {
    localStorage,
    location: { pathname: opts.pathname || '/', search: opts.search || '', hash: '' },
    history: { replaceState: (...args) => { historyCalls.push(args); } },
    dispatchEvent: (event) => { events.push(event.type); return true; },
    addEventListener: () => {},
  };
  windowObj.window = windowObj;
  windowObj.document = document;
  if (opts.testMode) {
    windowObj.__v7GetTestMode = () => !!opts.testMode.current;
    windowObj.__v7SetTestMode = (value) => { testModeCalls.push(value); opts.testMode.current = !!value; };
  }
  const sandbox = {
    window: windowObj,
    document,
    localStorage,
    URLSearchParams,
    Event: class { constructor(type) { this.type = type; } },
    CustomEvent: class { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    requestAnimationFrame: (fn) => { fn(0); },
    FileReader: FakeFileReader,
    console,
  };
  const context = vm.createContext(sandbox);
  vm.runInContext(i18nSource, context, { filename: 'v7-i18n.js' });
  vm.runInContext(switcherSource, context, { filename: 'v7-switcher.js' });
  return { document, window: windowObj, sandbox, storage, historyCalls, events, testModeCalls, localStorage };
}
const byId = (env, id) => env.document.getElementById(id);
const all = (env, selector) => env.document.querySelectorAll(selector);
const modelButton = (env, id) => all(env, '.v7-sw-btn').find((btn) => btn.dataset.model === id);
const onboardCard = (env, id) => all(env, '.v7-onboard-card').find((btn) => btn.dataset.model === id);
// 1. Fresh first run: default Obsidian Champagne, gallery open, studio closed.
{
  const env = makeEnv();
  const html = env.document.documentElement;
  assert.equal(html.getAttribute('data-v7-theme'), 'obsidian-champagne');
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#E2C38E');
  assert.equal(html.style.getPropertyValue('--v7-accent-2'), '#9E8FD8');
  assert.equal(html.style.getPropertyValue('--v7-wm-opacity'), '0.06');
  assert.equal(html.classList.contains('v7-switching'), false);
  assert.ok(byId(env, 'v7SwRoot'));
  assert.equal(byId(env, 'v7SwPanel').hidden, true);
  assert.equal(byId(env, 'v7SwToggle').getAttribute('aria-expanded'), 'false');
  assert.equal(byId(env, 'v7SwLabel').textContent, 'Obsidian Champagne');
  assert.equal(byId(env, 'v7ColorA1').value, '#E2C38E');
  assert.equal(byId(env, 'v7ColorA1').disabled, false);
  assert.equal(byId(env, 'v7ColorA2').value, '#9E8FD8');
  assert.equal(byId(env, 'v7WmOpVal').textContent, '6%');
  assert.equal(byId(env, 'v7WmOpRange').value, '6');
  assert.equal(byId(env, 'v7WmPos').value, 'corner');
  const wm = byId(env, 'v7Watermark');
  assert.equal(wm.hidden, false);
  assert.equal(wm.getAttribute('src'), '/assets/gedefense-logo.png');
  assert.ok(wm.className.includes('pos-corner'));
  assert.equal(all(env, '.v7-sw-btn').length, 4);
  assert.equal(all(env, '.v7-sw-btn').filter((btn) => btn.getAttribute('aria-pressed') === 'true').length, 1);
  assert.equal(modelButton(env, 'obsidian-champagne').getAttribute('aria-pressed'), 'true');
  assert.equal(all(env, '.v7-sw-preset-dot').length, 6);
  assert.equal(all(env, '.v7-onboard-card').length, 4);
  assert.equal(all(env, '.v7-onboard-feat').length, 6);
  assert.equal(byId(env, 'v7OnboardBackdrop').getAttribute('role'), 'dialog');
  assert.equal(byId(env, 'v7OnboardBackdrop').getAttribute('aria-modal'), 'true');
  assert.equal(byId(env, 'v7OnboardTitle').textContent, 'Wähle dein Admin-Design');
  assert.ok(all(env, '.v7-onboard-feat')[0].children[0].textContent.includes('VGT Glass Amethyst'));
  assert.ok(all(env, '.v7-onboard-feat')[0].children[1].textContent.includes('Obsidian-Rauchglas'));
  assert.equal(env.events.includes('resize'), true);
  // Toggle opens/closes the studio panel and keeps aria-expanded in sync.
  const toggle = byId(env, 'v7SwToggle');
  toggle.dispatch('click');
  assert.equal(byId(env, 'v7SwPanel').hidden, false);
  assert.equal(toggle.getAttribute('aria-expanded'), 'true');
  toggle.dispatch('click');
  assert.equal(byId(env, 'v7SwPanel').hidden, true);
  assert.equal(toggle.getAttribute('aria-expanded'), 'false');
  // 2. Classic card: removes data-v7-theme, forces legacy accents, hides watermark.
  onboardCard(env, 'original').dispatch('click');
  assert.equal(html.hasAttribute('data-v7-theme'), false);
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#4CC9FF');
  assert.equal(html.style.getPropertyValue('--v7-accent-2'), '#E7BD57');
  assert.equal(wm.hidden, true);
  assert.equal(byId(env, 'v7ColorA1').disabled, true);
  assert.equal(byId(env, 'v7ColorA2').disabled, true);
  assert.ok(all(env, '.v7-sw-preset-dot').every((dot) => dot.disabled));
  assert.equal(byId(env, 'v7SwLabel').textContent, 'Classic 6.4.5');
  assert.equal(onboardCard(env, 'original').getAttribute('aria-pressed'), 'true');
  assert.equal(onboardCard(env, 'original').classList.contains('selected'), true);
  assert.equal(onboardCard(env, 'obsidian-champagne').getAttribute('aria-pressed'), 'false');
  assert.equal(modelButton(env, 'original').getAttribute('aria-pressed'), 'true');
  assert.equal(env.storage.get('v7_ui_design_model'), 'original');
  assert.equal(env.storage.get('v7_ui_accent1'), '#4CC9FF');
  assert.equal(env.storage.get('v7_ui_accent2'), '#E7BD57');
  // Closing via the CTA persists "seen" and removes the backdrop.
  env.document.querySelector('.v7-onboard-cta').dispatch('click');
  assert.equal(byId(env, 'v7OnboardBackdrop'), null);
  assert.equal(env.storage.get('v7_ui_onboarding_seen'), '1');
  // 3. Reload with the same storage plus invalid old accent keys: Classic must
  //    still force its legacy accents and the gallery must stay closed.
  const env2 = makeEnv({ storage: new Map(env.storage) });
  env2.storage.set('v7_ui_accent1', '#123456');
  env2.storage.set('v7_ui_accent2', '#654321');
  const env2b = makeEnv({ storage: env2.storage });
  const html2 = env2b.document.documentElement;
  assert.equal(html2.hasAttribute('data-v7-theme'), false);
  assert.equal(html2.style.getPropertyValue('--v7-accent'), '#4CC9FF');
  assert.equal(html2.style.getPropertyValue('--v7-accent-2'), '#E7BD57');
  assert.equal(byId(env2b, 'v7Watermark').hidden, true);
  assert.equal(byId(env2b, 'v7OnboardBackdrop'), null);
  assert.equal(byId(env2b, 'v7ColorA1').disabled, true);
  assert.equal(byId(env2b, 'v7SwLabel').textContent, 'Classic 6.4.5');
}
// 4. One-time gallery: seen state suppresses it; ?v7-welcome=1 reopens it.
{
  const seen = makeEnv({ storage: { v7_ui_onboarding_seen: '1' } });
  assert.equal(byId(seen, 'v7OnboardBackdrop'), null);
  const welcome = makeEnv({ search: '?v7-welcome=1', storage: { v7_ui_onboarding_seen: '1' } });
  assert.ok(byId(welcome, 'v7OnboardBackdrop'));
  const loginWelcome = makeEnv({ pathname: '/login', search: '?v7-welcome=1', logo: '/gateway/logo.png', storage: {} });
  assert.equal(byId(loginWelcome, 'v7OnboardBackdrop'), null);
  assert.equal(byId(loginWelcome, 'v7Watermark').getAttribute('src'), '/gateway/logo.png');
  assert.equal(all(loginWelcome, '.v7-sw-link')[0].href, '/#home');
}
// 5. Query consumption: ?v7 switches theme once, mode is dropped, v7-welcome stays.
{
  const env = makeEnv({ search: '?v7=amethyst-velvet&mode=legacy&v7-welcome=1', storage: {} });
  assert.equal(env.document.documentElement.getAttribute('data-v7-theme'), 'amethyst-velvet');
  assert.equal(env.storage.get('v7_ui_design_model'), 'amethyst-velvet');
  assert.equal(env.historyCalls.length, 1);
  assert.equal(env.historyCalls[0][2], '/?v7-welcome=1');
  assert.ok(byId(env, 'v7OnboardBackdrop'));
}
// 6. V7 theme + persisted custom accents/presets + opacity 0 + data-v7-logo.
{
  const env = makeEnv({
    logo: '/gateway/logo.png',
    storage: {
      v7_ui_onboarding_seen: '1',
      v7_ui_design_model: 'obsidian-champagne',
      v7_ui_accent1: '#112233',
      v7_ui_accent2: '#445566',
      v7_ui_wm_src: 'data:image/png;base64,AAAA',
      v7_ui_wm_pos: 'center',
      v7_ui_wm_opacity: '0',
    },
  });
  const html = env.document.documentElement;
  assert.equal(html.getAttribute('data-v7-theme'), 'obsidian-champagne');
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#112233');
  assert.equal(html.style.getPropertyValue('--v7-accent-2'), '#445566');
  assert.equal(html.style.getPropertyValue('--v7-wm-opacity'), '0');
  const wm = byId(env, 'v7Watermark');
  assert.equal(wm.hidden, false);
  assert.equal(wm.getAttribute('src'), 'data:image/png;base64,AAAA');
  assert.ok(wm.className.includes('pos-center'));
  assert.equal(byId(env, 'v7WmOpVal').textContent, '0%');
  assert.equal(byId(env, 'v7WmOpRange').value, '0');
  assert.equal(byId(env, 'v7WmPos').value, 'center');
  // Opacity 0 must survive a reload (the old parseFloat(...) || 0.06 bug lost it).
  const saved = new Map(env.storage);
  const env2 = makeEnv({ storage: saved });
  assert.equal(byId(env2, 'v7WmOpVal').textContent, '0%');
  assert.equal(byId(env2, 'v7WmOpRange').value, '0');
  assert.equal(env2.document.documentElement.style.getPropertyValue('--v7-wm-opacity'), '0');
  // Six presets; choosing Smaragd & Quarz updates both accents live.
  const dots = all(env, '.v7-sw-preset-dot');
  assert.equal(dots[4].getAttribute('aria-label'), 'Smaragd & Quarz');
  dots[4].dispatch('click');
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#34D399');
  assert.equal(html.style.getPropertyValue('--v7-accent-2'), '#C4B5FD');
  assert.equal(env.storage.get('v7_ui_accent1'), '#34D399');
  assert.equal(env.storage.get('v7_ui_accent2'), '#C4B5FD');
  // Custom colour input is live and persisted.
  const a1 = byId(env, 'v7ColorA1');
  a1.value = '#ABCDEF';
  a1.dispatch('input');
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#ABCDEF');
  assert.equal(env.storage.get('v7_ui_accent1'), '#ABCDEF');
  // Switching back to a V7 edition resets accents to that edition's palette.
  modelButton(env, 'amethyst-velvet').dispatch('click');
  assert.equal(html.getAttribute('data-v7-theme'), 'amethyst-velvet');
  assert.equal(html.style.getPropertyValue('--v7-accent'), '#C084FC');
  assert.equal(html.style.getPropertyValue('--v7-accent-2'), '#D6D3E0');
  assert.equal(byId(env, 'v7ColorA1').disabled, false);
  assert.ok(all(env, '.v7-sw-preset-dot').every((dot) => !dot.disabled));
}
// 7. Local watermark: FileReader data:, size/type validation, reset to data-v7-logo.
{
  const env = makeEnv({
    pathname: '/login',
    logo: '/gateway/logo.png',
    storage: {
      v7_ui_wm_src: 'data:image/png;base64,AAAA',
      v7_ui_wm_pos: 'center',
      v7_ui_wm_opacity: '0.12',
      'gedefense.language': 'en',
    },
  });
  const wm = byId(env, 'v7Watermark');
  assert.equal(wm.getAttribute('src'), 'data:image/png;base64,AAAA');
  assert.equal(byId(env, 'v7OnboardBackdrop'), null);
  const fileInput = all(env, 'input').find((input) => input.type === 'file');
  assert.ok(fileInput);
  assert.equal(fileInput.accept, 'image/png,image/svg+xml,image/webp');
  // Too large (>2 MB) is rejected with a localised inline error, nothing stored.
  fileInput.files = [{ name: 'big.png', type: 'image/png', size: 2 * 1024 * 1024 + 1, __dataUrl: 'data:image/png;base64,BIG' }];
  fileInput.dispatch('change');
  assert.equal(byId(env, 'v7WmStatus').hidden, false);
  assert.equal(byId(env, 'v7WmStatus').textContent, 'Please choose a logo under 2 MB.');
  assert.equal(env.storage.get('v7_ui_wm_src'), 'data:image/png;base64,AAAA');
  // JPEG is outside the V7 allow-list (PNG/SVG/WebP only).
  fileInput.files = [{ name: 'photo.jpg', type: 'image/jpeg', size: 100, __dataUrl: 'data:image/jpeg;base64,JPEG' }];
  fileInput.dispatch('change');
  assert.equal(byId(env, 'v7WmStatus').textContent, 'Please choose PNG, SVG or WebP only.');
  assert.equal(env.storage.get('v7_ui_wm_src'), 'data:image/png;base64,AAAA');
  // A valid SVG becomes a data: URL, moves to corner when position was off.
  env.storage.set('v7_ui_wm_pos', 'off');
  byId(env, 'v7WmPos').value = 'off';
  byId(env, 'v7WmPos').dispatch('change');
  assert.equal(wm.hidden, true);
  fileInput.files = [{ name: 'logo.svg', type: 'image/svg+xml', size: 100, __dataUrl: 'data:image/svg+xml;base64,PHN2Zz4=' }];
  fileInput.dispatch('change');
  assert.equal(byId(env, 'v7WmStatus').hidden, true);
  assert.equal(env.storage.get('v7_ui_wm_src'), 'data:image/svg+xml;base64,PHN2Zz4=');
  assert.equal(wm.getAttribute('src'), 'data:image/svg+xml;base64,PHN2Zz4=');
  assert.equal(wm.hidden, false);
  assert.ok(wm.className.includes('pos-corner'));
  assert.equal(env.storage.get('v7_ui_wm_pos'), 'corner');
  // "Default" resets to the template-provided data-v7-logo source, corner, 6%.
  const reset = all(env, '.v7-sw-upload').find((node) => node.tagName === 'BUTTON');
  assert.ok(reset);
  reset.dispatch('click');
  assert.equal(env.storage.get('v7_ui_wm_src'), '/gateway/logo.png');
  assert.equal(wm.getAttribute('src'), '/gateway/logo.png');
  assert.equal(env.storage.get('v7_ui_wm_pos'), 'corner');
  assert.equal(env.storage.get('v7_ui_wm_opacity'), '0.06');
  assert.equal(byId(env, 'v7WmOpVal').textContent, '6%');
  assert.equal(wm.hidden, false);
  // FIND-001: forged localStorage values & mismatched FileReader data: URIs fall back / reject.
  for (const bad of ['data:text/html;base64,PHNjcmlwdD4=', 'data:image/jpeg;base64,AAAA', 'data:image/svg+xml,<svg/>', 'javascript:alert(1)']) {
    const forged = makeEnv({ logo: '/gateway/logo.png', storage: { v7_ui_onboarding_seen: '1', v7_ui_wm_src: bad } });
    assert.equal(byId(forged, 'v7Watermark').getAttribute('src'), '/gateway/logo.png');
  }
  fileInput.files = [{ name: 'fake.png', type: 'image/png', size: 64, __dataUrl: 'data:text/html;base64,PHNjcmlwdD4=' }];
  fileInput.dispatch('change');
  assert.equal(byId(env, 'v7WmStatus').hidden, false);
  assert.equal(env.storage.get('v7_ui_wm_src'), '/gateway/logo.png');
}
// 8. Language: localStorage wins, zh normalises to zh-CN, event refresh rebuilds.
{
  const env = makeEnv({ storage: { v7_ui_onboarding_seen: '1', 'gedefense.language': 'en' } });
  assert.equal(env.window.GeDefenseV7I18n.language(), 'en');
  assert.ok(all(env, '.v7-sw-head').map((node) => node.textContent).includes('Custom accent colours'));
  assert.equal(all(env, '.v7-sw-link').length, 1);
  assert.equal(all(env, '.v7-sw-link')[0].textContent, '★ V7 Gallery');
  assert.equal(all(env, '.v7-sw-preset-dot')[0].getAttribute('aria-label'), 'Iris & Champagne');
  env.window.GeDefenseV7I18n.setLanguage('zh-CN');
  env.document.dispatch('gedefense:language', { detail: 'zh-CN' });
  assert.equal(env.window.GeDefenseV7I18n.language(), 'zh-CN');
  assert.ok(all(env, '.v7-sw-head').map((node) => node.textContent).includes('自定义强调色'));
  assert.equal(all(env, '.v7-sw-link').length, 1);
  assert.equal(all(env, '.v7-sw-link')[0].textContent, '★ V7 画廊');
  assert.equal(all(env, '.v7-sw-preset-dot')[0].getAttribute('aria-label'), '鸢尾紫与香槟金');
  const zh = makeEnv({ storage: { v7_ui_onboarding_seen: '1', 'gedefense.language': 'zh' } });
  assert.equal(zh.window.GeDefenseV7I18n.language(), 'zh-CN');
  assert.ok(all(zh, '.v7-sw-head').map((node) => node.textContent).includes('自定义强调色'));
  // Language change while the gallery is open rebuilds it translated and keeps
  // the current selection.
  const open = makeEnv({ storage: { 'gedefense.language': 'de' } });
  assert.equal(byId(open, 'v7OnboardTitle').textContent, 'Wähle dein Admin-Design');
  open.window.GeDefenseV7I18n.setLanguage('en');
  open.document.dispatch('gedefense:language', { detail: 'en' });
  assert.equal(byId(open, 'v7OnboardTitle').textContent, 'Choose your admin design');
  assert.equal(all(open, '.v7-onboard-card').length, 4);
  assert.equal(all(open, '.v7-onboard-card').filter((card) => card.getAttribute('aria-pressed') === 'true').length, 1);
  assert.ok(all(open, '.v7-onboard-feat')[0].children[0].textContent.includes('VGT Glass Amethyst'));
}
// 9. Test-mode checkbox only exists when __v7SetTestMode is present and not on /login.
{
  const state = { current: false };
  const env = makeEnv({ storage: { v7_ui_onboarding_seen: '1' }, testMode: state });
  const check = env.document.querySelector('.v7-sw-check');
  assert.ok(check);
  const cb = check.children[0];
  assert.equal(cb.checked, false);
  cb.checked = true;
  cb.dispatch('change');
  assert.deepEqual(env.testModeCalls, [true]);
  assert.equal(state.current, true);
  const login = makeEnv({ pathname: '/login', logo: '/gateway/logo.png', testMode: { current: false } });
  assert.equal(login.document.querySelector('.v7-sw-check'), null);
  const absent = makeEnv({ storage: { v7_ui_onboarding_seen: '1' } });
  assert.equal(absent.document.querySelector('.v7-sw-check'), null);
}
// 10. The floating "V7 Galerie" button reopens the gallery after it was dismissed.
{
  const env = makeEnv({ storage: { v7_ui_onboarding_seen: '1' } });
  assert.equal(byId(env, 'v7OnboardBackdrop'), null);
  const gallery = all(env, '.v7-sw-link').find((node) => node.tagName === 'BUTTON');
  assert.ok(gallery);
  gallery.dispatch('click');
  assert.ok(byId(env, 'v7OnboardBackdrop'));
  // Close via Escape keydown event.
  byId(env, 'v7OnboardBackdrop').dispatch('keydown', { key: 'Escape' });
  assert.equal(byId(env, 'v7OnboardBackdrop'), null);
  assert.equal(env.storage.get('v7_ui_onboarding_seen'), '1');
}
console.log('v7 switcher behaviour: ok (default, classic, gallery, i18n, watermark, test-mode)');
`

func TestV7SwitcherBehaviour(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not available; static V7 contract still runs")
	}
	i18nPath, err := filepath.Abs("web/v7-i18n.js")
	if err != nil {
		t.Fatalf("resolve web/v7-i18n.js: %v", err)
	}
	switcherPath, err := filepath.Abs("web/v7-switcher.js")
	if err != nil {
		t.Fatalf("resolve web/v7-switcher.js: %v", err)
	}
	harnessPath := filepath.Join(t.TempDir(), "v7_switcher_behaviour.mjs")
	if err := os.WriteFile(harnessPath, []byte(v7SwitcherBehaviourHarness), 0o600); err != nil {
		t.Fatalf("write V7 behaviour harness: %v", err)
	}
	command := exec.Command(node, harnessPath)
	command.Env = append(os.Environ(),
		"GEDEFENSE_V7_I18N_JS="+i18nPath,
		"GEDEFENSE_V7_SWITCHER_JS="+switcherPath,
	)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("V7 switcher behaviour failed: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "v7 switcher behaviour: ok") {
		t.Fatalf("V7 behaviour harness did not confirm success: %s", output)
	}
}
