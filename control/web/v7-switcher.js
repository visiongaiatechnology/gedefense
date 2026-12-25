'use strict';

// GeDefense V7 design studio, one-time first-run gallery and local watermark.
// Classic script loaded after v7-i18n.js. CSP / Trusted Types friendly: only
// createElement, textContent, setAttribute and addEventListener; no HTML sinks,
// no inline handlers, no external resources and no upload for logo watermarks.
(() => {
  const I18N = window.GeDefenseV7I18n || null;
  const tr = (key) => (I18N ? I18N.text(key) : key);
  const el = (tag, cls) => { const node = document.createElement(tag); if (cls) node.className = cls; return node; };
  const mark = (node, key) => { node.setAttribute('data-v7-i18n', key); node.textContent = tr(key); return node; };

  const K_THEME = 'v7_ui_design_model';
  const K_A1 = 'v7_ui_accent1';
  const K_A2 = 'v7_ui_accent2';
  const K_WM_SRC = 'v7_ui_wm_src';
  const K_WM_POS = 'v7_ui_wm_pos';
  const K_WM_OP = 'v7_ui_wm_opacity';
  const K_ONBOARD = 'v7_ui_onboarding_seen';
  const CLASSIC_A1 = '#4CC9FF';
  const CLASSIC_A2 = '#E7BD57';
  const DEFAULT_LOGO = '/assets/gedefense-logo.png';
  const MAX_LOGO_BYTES = 2 * 1024 * 1024;
  const HEX_COLOR = /^#[0-9a-f]{6}$/i;
  const ALLOWED_LOGO_TYPES = ['image/png', 'image/svg+xml', 'image/webp'];
  const ALLOWED_LOGO_DATA_URI = /^data:image\/(?:png|svg\+xml|webp);base64,[A-Za-z0-9+/=]+$/i;

  const MODELS = [
    { id: 'amethyst-sovereign', nameKey: 'model.sovereign.name', tagKey: 'model.sovereign.tag', subKey: 'model.sovereign.sub', a1: '#A78BFA', a2: '#DFC498', preview: 'radial-gradient(circle at 80% 10%,rgba(167,139,250,0.44),transparent 65%),#06050B', swatch: 'linear-gradient(135deg,#06050B 30%,#A78BFA 74%,#DFC498 100%)' },
    { id: 'amethyst-velvet', nameKey: 'model.velvet.name', tagKey: 'model.velvet.tag', subKey: 'model.velvet.sub', a1: '#C084FC', a2: '#D6D3E0', preview: 'radial-gradient(circle at 80% 10%,rgba(192,132,252,0.42),transparent 65%),#09050E', swatch: 'linear-gradient(135deg,#09050E 30%,#C084FC 74%,#D6D3E0 100%)' },
    { id: 'obsidian-champagne', nameKey: 'model.champagne.name', tagKey: 'model.champagne.tag', subKey: 'model.champagne.sub', a1: '#E2C38E', a2: '#9E8FD8', preview: 'radial-gradient(circle at 80% 10%,rgba(226,195,142,0.34),transparent 65%),#060608', swatch: 'linear-gradient(135deg,#060608 32%,#E2C38E 72%,#9E8FD8 100%)' },
    { id: 'original', nameKey: 'model.original.name', tagKey: 'model.original.tag', subKey: 'model.original.sub', a1: CLASSIC_A1, a2: CLASSIC_A2, preview: 'radial-gradient(circle at 80% 10%,rgba(76,201,255,0.38),transparent 65%),#030915', swatch: 'linear-gradient(135deg,#030915 50%,#4CC9FF 100%)' },
  ];
  const WHATS_NEW = ['news.glass', 'news.colors', 'news.watermark', 'news.modular', 'news.redhard', 'news.classic'];
  const COLOR_PRESETS = [
    { key: 'preset.iris', a1: '#A78BFA', a2: '#DFC498' },
    { key: 'preset.orchid', a1: '#C084FC', a2: '#D6D3E0' },
    { key: 'preset.champagne', a1: '#E2C38E', a2: '#9E8FD8' },
    { key: 'preset.sapphire', a1: '#7AA2F7', a2: '#E0C088' },
    { key: 'preset.emerald', a1: '#34D399', a2: '#C4B5FD' },
    { key: 'preset.rose', a1: '#E8A89A', a2: '#A78BFA' },
  ];

  const store = {
    get: (key, fallback) => { try { const value = localStorage.getItem(key); return value !== null ? value : fallback; } catch (_) { return fallback; } },
    set: (key, value) => { try { localStorage.setItem(key, value); return true; } catch (_) { return false; } },
  };

  // Default watermark source: gateway templates may override it with data-v7-logo.
  function defaultLogo() {
    return document.documentElement.dataset.v7Logo || '/assets/gedefense-logo.png';
  }

  function hexOr(value, fallback) {
    return typeof value === 'string' && HEX_COLOR.test(value) ? value : fallback;
  }

  function getState() {
    const saved = store.get(K_THEME, 'obsidian-champagne');
    const model = MODELS.some((m) => m.id === saved) ? saved : 'obsidian-champagne';
    const def = MODELS.find((m) => m.id === model) || MODELS[0];
    const classic = model === 'original';
    const a1 = classic ? CLASSIC_A1 : hexOr(store.get(K_A1, def.a1), def.a1);
    const a2 = classic ? CLASSIC_A2 : hexOr(store.get(K_A2, def.a2), def.a2);
    const savedPos = store.get(K_WM_POS, 'corner');
    const wmPos = ['corner', 'center', 'off'].includes(savedPos) ? savedPos : 'corner';
    const parsedOp = parseFloat(store.get(K_WM_OP, '0.06'));
    const wmOp = Number.isFinite(parsedOp) ? Math.max(0, Math.min(0.28, parsedOp)) : 0.06;
    const storedLogo = store.get(K_WM_SRC, '');
    const wmSrc = ALLOWED_LOGO_DATA_URI.test(storedLogo) ? storedLogo : defaultLogo();
    return { model, a1, a2, wmSrc, wmPos, wmOp };
  }

  // Consume ?v7= once on initial load so subsequent clicks in the studio always win.
  (function consumeQueryParams() {
    const params = new URLSearchParams(window.location.search);
    let changed = false;
    const qTheme = params.get('v7');
    if (qTheme && MODELS.some((m) => m.id === qTheme)) {
      const def = MODELS.find((m) => m.id === qTheme);
      store.set(K_THEME, qTheme);
      store.set(K_A1, def.a1);
      store.set(K_A2, def.a2);
      params.delete('v7');
      changed = true;
    }
    if (params.has('mode')) { params.delete('mode'); changed = true; }
    if (changed && window.history && window.history.replaceState) {
      const query = params.toString();
      window.history.replaceState(null, '', window.location.pathname + (query ? '?' + query : '') + window.location.hash);
    }
  })();

  function applyAll(st) {
    const root = document.documentElement;
    const classic = st.model === 'original';
    const a1 = classic ? CLASSIC_A1 : st.a1;
    const a2 = classic ? CLASSIC_A2 : st.a2;
    root.classList.add('v7-switching');
    if (classic) root.removeAttribute('data-v7-theme');
    else root.setAttribute('data-v7-theme', st.model);
    root.removeAttribute('data-v7-mode');
    root.style.setProperty('--v7-accent', a1);
    root.style.setProperty('--v7-accent-2', a2);
    root.style.setProperty('--v7-wm-opacity', String(st.wmOp));
    requestAnimationFrame(() => requestAnimationFrame(() => root.classList.remove('v7-switching')));
    // Trigger resize so canvas charts (#trafficChart) repaint immediately in the new accent colour.
    window.dispatchEvent(new Event('resize'));

    const wm = document.getElementById('v7Watermark');
    if (wm) {
      const hidden = classic || st.wmPos === 'off' || !st.wmSrc;
      wm.hidden = hidden;
      if (!hidden) {
        if (wm.getAttribute('src') !== st.wmSrc) wm.setAttribute('src', st.wmSrc);
        wm.className = 'v7-watermark pos-' + st.wmPos;
      }
    }

    document.querySelectorAll('.v7-sw-btn').forEach((btn) => {
      const active = btn.dataset.model === st.model;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-pressed', String(active));
    });
    document.querySelectorAll('.v7-sw-preset-dot').forEach((dot) => { dot.disabled = classic; });
    const i1 = document.getElementById('v7ColorA1');
    const i2 = document.getElementById('v7ColorA2');
    if (i1) { i1.value = a1; i1.disabled = classic; }
    if (i2) { i2.value = a2; i2.disabled = classic; }
    const opVal = document.getElementById('v7WmOpVal');
    if (opVal) opVal.textContent = Math.round(st.wmOp * 100) + '%';
    const opRange = document.getElementById('v7WmOpRange');
    if (opRange) opRange.value = String(Math.round(st.wmOp * 100));
    const posSel = document.getElementById('v7WmPos');
    if (posSel) posSel.value = st.wmPos;
    const lbl = document.getElementById('v7SwLabel');
    const cur = MODELS.find((m) => m.id === st.model);
    if (lbl && cur) lbl.textContent = tr(cur.nameKey);
    return st;
  }

  function selectModel(model) {
    store.set(K_THEME, model.id);
    store.set(K_A1, model.a1);
    store.set(K_A2, model.a2);
    applyAll(getState());
  }

  function setWmStatus(key) {
    const status = document.getElementById('v7WmStatus');
    if (!status) return;
    if (key) {
      status.setAttribute('data-v7-i18n', key);
      status.textContent = tr(key);
      status.hidden = false;
    } else {
      status.removeAttribute('data-v7-i18n');
      status.textContent = '';
      status.hidden = true;
    }
  }

  function onLogoPicked(fileInput) {
    const file = fileInput.files && fileInput.files[0];
    fileInput.value = '';
    if (!file) return;
    if (file.size > MAX_LOGO_BYTES) { setWmStatus('studio.logoTooLarge'); return; }
    const typeKnown = file.type !== '';
    const typeAllowed = ALLOWED_LOGO_TYPES.includes(file.type);
    const extensionAllowed = /\.(png|svg|webp)$/i.test(file.name || '');
    if ((typeKnown && !typeAllowed) || (!typeKnown && !extensionAllowed)) { setWmStatus('studio.logoWrongType'); return; }
    setWmStatus('');
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== 'string' || !ALLOWED_LOGO_DATA_URI.test(reader.result)) { setWmStatus('studio.logoReadFailed'); return; }
      store.set(K_WM_SRC, reader.result);
      if (store.get(K_WM_POS, 'corner') === 'off') store.set(K_WM_POS, 'corner');
      applyAll(getState());
    };
    reader.onerror = () => setWmStatus('studio.logoReadFailed');
    reader.readAsDataURL(file);
  }

  function mount() {
    if (document.getElementById('v7SwRoot')) return;
    if (I18N) { I18N.setLanguage(I18N.detectLanguage()); I18N.apply(document); }

    const wm = el('img', 'v7-watermark pos-corner');
    wm.id = 'v7Watermark';
    wm.alt = '';
    wm.setAttribute('aria-hidden', 'true');
    document.body.prepend(wm);

    const isLogin = window.location.pathname.startsWith('/login');
    const root = el('div', 'v7-sw-root');
    root.id = 'v7SwRoot';
    const panel = el('div', 'v7-sw-panel');
    panel.id = 'v7SwPanel';
    panel.hidden = true;
    panel.setAttribute('role', 'region');
    panel.setAttribute('data-v7-i18n-aria', 'studio.panelAria');

    const addHead = (key) => panel.appendChild(mark(el('div', 'v7-sw-head'), key));
    const addSep = () => panel.appendChild(el('div', 'v7-sw-sep'));

    // 1. VGT Glass Amethyst editions (dark-only) plus the Classic 6.4.5 fallback.
    addHead('studio.edition');
    const list = el('div', 'v7-sw-list');
    list.setAttribute('role', 'group');
    list.setAttribute('data-v7-i18n-aria', 'studio.modelGroupAria');
    MODELS.forEach((model) => {
      const btn = el('button', 'v7-sw-btn');
      btn.type = 'button';
      btn.dataset.model = model.id;
      btn.setAttribute('aria-pressed', 'false');
      const copy = el('span');
      copy.append(mark(el('span'), model.nameKey), mark(el('small'), model.subKey));
      const swatch = el('span', 'v7-sw-swatch');
      swatch.style.background = model.swatch;
      swatch.setAttribute('aria-hidden', 'true');
      btn.append(copy, swatch);
      btn.addEventListener('click', () => selectModel(model));
      list.appendChild(btn);
    });
    panel.appendChild(list);

    // 2. Custom accent colours and six curated presets.
    addSep();
    addHead('studio.accentColors');
    const colors = el('div', 'v7-sw-colors');
    const makeColor = (labelKey, key) => {
      const box = el('label', 'v7-sw-color-box');
      box.appendChild(mark(el('span'), labelKey));
      const input = el('input');
      input.type = 'color';
      input.addEventListener('input', () => { store.set(key, input.value); applyAll(getState()); });
      box.appendChild(input);
      return { box, input };
    };
    const colorA1 = makeColor('studio.accent1', K_A1);
    colorA1.input.id = 'v7ColorA1';
    const colorA2 = makeColor('studio.accent2', K_A2);
    colorA2.input.id = 'v7ColorA2';
    colors.append(colorA1.box, colorA2.box);
    panel.appendChild(colors);

    const presets = el('div', 'v7-sw-presets');
    presets.setAttribute('role', 'group');
    presets.setAttribute('data-v7-i18n-aria', 'studio.presetsAria');
    COLOR_PRESETS.forEach((preset) => {
      const dot = el('button', 'v7-sw-preset-dot');
      dot.type = 'button';
      dot.style.background = `linear-gradient(135deg, ${preset.a1} 50%, ${preset.a2} 50%)`;
      dot.setAttribute('data-v7-i18n-title', preset.key);
      dot.setAttribute('data-v7-i18n-aria', preset.key);
      dot.addEventListener('click', () => {
        store.set(K_A1, preset.a1);
        store.set(K_A2, preset.a2);
        applyAll(getState());
      });
      presets.appendChild(dot);
    });
    panel.appendChild(presets);

    // 3. Local logo watermark: PNG/SVG/WebP up to 2 MB, FileReader only, never uploaded.
    addSep();
    addHead('studio.watermark');
    const uploadRow = el('div', 'v7-sw-row');
    const uploadLabel = el('label', 'v7-sw-upload');
    uploadLabel.tabIndex = 0;
    uploadLabel.setAttribute('role', 'button');
    uploadLabel.appendChild(mark(el('span'), 'studio.chooseLogo'));
    const fileInput = el('input');
    fileInput.type = 'file';
    fileInput.accept = 'image/png,image/svg+xml,image/webp';
    fileInput.hidden = true;
    fileInput.addEventListener('change', () => onLogoPicked(fileInput));
    uploadLabel.addEventListener('keydown', (event) => {
      if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); fileInput.click(); }
    });
    uploadLabel.appendChild(fileInput);
    const resetBtn = el('button', 'v7-sw-upload');
    resetBtn.type = 'button';
    mark(resetBtn, 'studio.standard');
    resetBtn.addEventListener('click', () => {
      store.set(K_WM_SRC, defaultLogo());
      store.set(K_WM_POS, 'corner');
      store.set(K_WM_OP, '0.06');
      setWmStatus('');
      applyAll(getState());
    });
    uploadRow.append(uploadLabel, resetBtn);
    panel.appendChild(uploadRow);
    const status = el('p', 'v7-sw-status');
    status.id = 'v7WmStatus';
    status.hidden = true;
    status.setAttribute('role', 'status');
    status.setAttribute('aria-live', 'polite');
    panel.appendChild(status);

    const posRow = el('div', 'v7-sw-row');
    const posLabel = el('label');
    posLabel.htmlFor = 'v7WmPos';
    posLabel.appendChild(mark(el('span'), 'studio.position'));
    const posSel = el('select');
    posSel.id = 'v7WmPos';
    [['corner', 'studio.posCorner'], ['center', 'studio.posCenter'], ['off', 'studio.posOff']].forEach(([value, key]) => {
      const option = el('option');
      option.value = value;
      posSel.appendChild(mark(option, key));
    });
    posSel.addEventListener('change', () => { store.set(K_WM_POS, posSel.value); applyAll(getState()); });
    posRow.append(posLabel, posSel);
    panel.appendChild(posRow);

    const opRow = el('div', 'v7-sw-row');
    const opLabel = el('label');
    opLabel.htmlFor = 'v7WmOpRange';
    opLabel.appendChild(mark(el('span'), 'studio.opacity'));
    const opVal = el('strong');
    opVal.id = 'v7WmOpVal';
    opLabel.append(' ', opVal);
    const opRange = el('input');
    opRange.id = 'v7WmOpRange';
    opRange.type = 'range';
    opRange.min = '0';
    opRange.max = '28';
    opRange.step = '1';
    opRange.addEventListener('input', () => { store.set(K_WM_OP, String(Number(opRange.value) / 100)); applyAll(getState()); });
    opRow.append(opLabel, opRange);
    panel.appendChild(opRow);

    // 4. Navigation, gallery and optional test-mode simulation.
    addSep();
    const actions = el('div', 'v7-sw-actions');
    if (isLogin) { const jump = el('a', 'v7-sw-link'); jump.href = '/#home'; mark(jump, 'studio.toDashboard'); actions.appendChild(jump); }
    const gallery = el('button', 'v7-sw-link');
    gallery.type = 'button';
    mark(gallery, 'studio.gallery');
    gallery.addEventListener('click', () => {
      panel.hidden = true;
      toggle.setAttribute('aria-expanded', 'false');
      openOnboarding();
    });
    actions.appendChild(gallery);
    panel.appendChild(actions);

    if (!isLogin && typeof window.__v7SetTestMode === 'function') {
      const check = el('label', 'v7-sw-check');
      const cb = el('input');
      cb.type = 'checkbox';
      cb.checked = typeof window.__v7GetTestMode === 'function' ? !!window.__v7GetTestMode() : false;
      cb.addEventListener('change', () => window.__v7SetTestMode(cb.checked));
      check.append(cb, mark(el('span'), 'studio.testMode'));
      panel.appendChild(check);
    }

    const toggle = el('button', 'v7-sw-toggle');
    toggle.id = 'v7SwToggle';
    toggle.type = 'button';
    toggle.setAttribute('aria-controls', 'v7SwPanel');
    toggle.setAttribute('aria-expanded', 'false');
    toggle.setAttribute('data-v7-i18n-aria', 'studio.toggleAria');
    toggle.appendChild(el('span', 'v7-sw-dot'));
    const toggleLabel = el('span');
    toggleLabel.id = 'v7SwLabel';
    toggle.appendChild(toggleLabel);
    toggle.addEventListener('click', () => {
      panel.hidden = !panel.hidden;
      toggle.setAttribute('aria-expanded', String(!panel.hidden));
    });
    root.append(panel, toggle);
    document.body.appendChild(root);
    if (I18N) I18N.apply(document);
    applyAll(getState());

    // One-time gallery after the first admin login; never on /login. ?v7-welcome=1 reopens it.
    if (!isLogin) {
      const params = new URLSearchParams(window.location.search);
      if (params.get('v7-welcome') === '1' || store.get(K_ONBOARD, '') !== '1') openOnboarding();
    }
  }

  function openOnboarding() {
    const previous = document.getElementById('v7OnboardBackdrop');
    if (previous) previous.remove();

    const backdrop = el('div', 'v7-onboard-backdrop');
    backdrop.id = 'v7OnboardBackdrop';
    backdrop.setAttribute('role', 'dialog');
    backdrop.setAttribute('aria-modal', 'true');
    backdrop.setAttribute('aria-labelledby', 'v7OnboardTitle');
    backdrop.setAttribute('aria-describedby', 'v7OnboardLead');
    const dialog = el('div', 'v7-onboard-dialog');
    dialog.tabIndex = -1;
    const closeModal = () => { store.set(K_ONBOARD, '1'); backdrop.remove(); };

    const head = el('div', 'v7-onboard-head');
    const brand = el('div', 'v7-onboard-brand');
    const logo = el('img');
    logo.src = defaultLogo();
    logo.alt = 'GeDefense';
    const titles = el('div');
    const eyebrow = mark(el('p', 'v7-onboard-eyebrow'), 'onboard.eyebrow');
    const title = mark(el('h2'), 'onboard.title');
    title.id = 'v7OnboardTitle';
    const lead = mark(el('p', 'v7-onboard-lead'), 'onboard.lead');
    lead.id = 'v7OnboardLead';
    titles.append(eyebrow, title, lead);
    brand.append(logo, titles);
    const closeBtn = el('button', 'v7-onboard-close');
    closeBtn.type = 'button';
    closeBtn.textContent = '×';
    closeBtn.setAttribute('data-v7-i18n-aria', 'onboard.close');
    closeBtn.addEventListener('click', closeModal);
    head.append(brand, closeBtn);

    const grid = el('div', 'v7-onboard-grid');
    const current = getState().model;
    const cards = [];
    MODELS.forEach((model) => {
      const selected = model.id === current;
      const card = el('button', 'v7-onboard-card' + (selected ? ' selected' : ''));
      card.type = 'button';
      card.dataset.model = model.id;
      card.setAttribute('aria-pressed', String(selected));
      const preview = el('div', 'v7-onboard-preview');
      preview.style.background = model.preview;
      preview.appendChild(mark(el('span', 'v7-onboard-tag'), model.tagKey));
      const body = el('div', 'v7-onboard-body');
      body.append(mark(el('strong'), model.nameKey), mark(el('small'), model.subKey));
      card.append(preview, body);
      card.addEventListener('click', () => {
        selectModel(model);
        cards.forEach((item) => {
          const isSelected = item === card;
          item.classList.toggle('selected', isSelected);
          item.setAttribute('aria-pressed', String(isSelected));
        });
      });
      cards.push(card);
      grid.appendChild(card);
    });

    const news = el('div', 'v7-onboard-news');
    news.appendChild(mark(el('h3'), 'onboard.newsTitle'));
    const newsGrid = el('div', 'v7-onboard-news-grid');
    WHATS_NEW.forEach((slug) => {
      const feature = el('div', 'v7-onboard-feat');
      feature.append(mark(el('strong'), slug + '.title'), mark(el('span'), slug + '.desc'));
      newsGrid.appendChild(feature);
    });
    news.appendChild(newsGrid);

    const foot = el('div', 'v7-onboard-foot');
    const hint = mark(el('span', 'v7-onboard-hint'), 'onboard.hint');
    const footActions = el('div', 'v7p-btn-row');
    const skipPre = el('button', 'button button-quiet');
    skipPre.type = 'button';
    mark(skipPre, 'preconfig.skipBtn');
    skipPre.addEventListener('click', closeModal);
    const cta = el('button', 'v7-onboard-cta');
    cta.type = 'button';
    mark(cta, typeof window.__v7OpenPreconfig === 'function' ? 'preconfig.nextBtn' : 'onboard.cta');
    cta.addEventListener('click', () => {
      closeModal();
      if (typeof window.__v7OpenPreconfig === 'function') window.__v7OpenPreconfig();
    });
    footActions.append(skipPre, cta);
    foot.append(hint, footActions);

    dialog.append(head, grid, news, foot);
    backdrop.appendChild(dialog);
    backdrop.addEventListener('click', (event) => { if (event.target === backdrop) closeModal(); });
    backdrop.addEventListener('keydown', (event) => { if (event.key === 'Escape') closeModal(); });
    document.body.appendChild(backdrop);
    if (I18N) I18N.apply(backdrop);
    dialog.focus();
  }

  function onLanguageChanged(event) {
    if (!I18N) return;
    I18N.setLanguage((event && event.detail) || '');
    I18N.apply(document);
    applyAll(getState());
    if (document.getElementById('v7OnboardBackdrop')) openOnboarding();
  }
  document.addEventListener('gedefense:language', onLanguageChanged);

  applyAll(getState());

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
  } else {
    mount();
  }
})();
