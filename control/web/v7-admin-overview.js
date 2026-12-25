// STATUS: DIAMANT VGT SUPREME
'use strict';

// V7 graphical overview (#home, the default landing view). Loads the verified
// dashboard endpoints through api() with Promise.allSettled and renders only
// what the live snapshot / detail answers actually contain. The legacy
// telemetry dashboard stays untouched as data-page="overview" (#statistic).

import { api } from './api.js';
import { locale } from './i18n.js';
import { snapshot } from './js/state.js';
import {
  HOME_ENDPOINTS,
  buildHomeModel,
  relativeTimeKey
} from './v7-admin-overview-data.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const POLL_MS = 20000;
const RING_RADIUS = 62;
const RING_CIRCUMFERENCE = 2 * Math.PI * RING_RADIUS;

const state = {
  initialized: false,
  active: false,
  loaded: false,
  inflight: null,
  details: {},
  live: null,
  lastSig: '',
  fetchedAt: 0,
  queued: false
};

function tr7(key, vars) {
  const i18n = globalThis.GeDefenseV7I18n;
  return i18n && typeof i18n.text === 'function' ? i18n.text(key, vars) : key;
}

function fmtNumber(value) {
  return Number(value).toLocaleString(locale());
}

function byId(id) {
  return document.getElementById(id);
}

function setText(id, value) {
  const node = byId(id);
  if (node) node.textContent = value === null || value === undefined ? '' : String(value);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs = {}) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, String(value));
  return node;
}

function iconPath(name) {
  const paths = {
    l7: 'M22 3H2l8 9.46V19l4 2v-8.54L22 3z',
    kinetic: 'M13 2L3 14h9l-1 8 10-12h-9l1-8z',
    xdr: 'M22 12h-4l-3 9L9 3l-3 9H2',
    spy: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zm11-3a3 3 0 1 0 0 6 3 3 0 0 0 0-6z',
    cms: 'M4 4h16v16H4zM8 8h8M8 12h8M8 16h5',
    edge: 'M3 8h13M3 8l4-4M3 8l4 4M21 16H8M21 16l-4-4M21 16l-4 4',
    titan: 'M12 2.2l8 4.2v7.2c0 4.6-3.4 8.1-8 9.4-4.6-1.3-8-4.8-8-9.4V6.4z',
    exec: 'M3 4h18v16H3zM7 10l3 2.5-3 2.5M13 15h4',
    styx: 'M3 7c3.5 0 3.5 5 7 5s3.5-5 7-5M3 17c3.5 0 3.5-5 7-5s3.5 5 7 5',
    cells: 'M3 3h8v8H3zM13 3h8v8h-8zM3 13h8v8H3zM17 17m-4 0a4 4 0 1 0 8 0a4 4 0 1 0 -8 0',
    lock: 'M12 2.2l8 4.2v7.2c0 4.6-3.4 8.1-8 9.4-4.6-1.3-8-4.8-8-9.4V6.4zM9.4 9.4l5.2 5.2M14.6 9.4l-5.2 5.2',
    lpe: 'M8 11a4 4 0 1 0 0 8 4 4 0 0 0 0-8zm3 1l9-9M17 6l3 3',
    fim: 'M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71',
    boot: 'M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5',
    policy: 'M12 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12zM8.2 13.9L7 22l5-3 5 3-1.2-8.1',
    hard: 'M3 11h18v11H3zM7 11V7a5 5 0 0 1 10 0v4',
    intel: 'M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zm0 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12zm0 4a2 2 0 1 0 0 4 2 2 0 0 0 0-4z',
    witness: 'M12 4a6 6 0 1 0 0 12 6 6 0 0 0 0-12zm-2.8 6l2 2 3.6-3.6M8 15.6L7 22l5-3 5 3-1-6.4',
    shield: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z'
  };
  const svg = svgEl('svg', { viewBox: '0 0 24 24', class: 'v7h-icon', 'aria-hidden': 'true' });
  svg.appendChild(svgEl('path', { d: paths[name] || paths.shield }));
  return svg;
}

function jumpTo(view) {
  if (!view) return;
  document.dispatchEvent(new CustomEvent('gedefense:expand-nav', { detail: { view } }));
  const target = document.querySelector(`#sidebar .nav-item[data-view="${view}"]`);
  if (target) target.click();
}

function mergedStatus() {
  const statusEntry = state.details['/api/v1/status'];
  const fromDetail = statusEntry && statusEntry.ok === true ? statusEntry.data : null;
  const live = state.live || snapshot || null;
  if (!fromDetail && !live) return null;
  const merged = { ...(fromDetail || {}), ...(live || {}) };
  const testMode = fromDetail && fromDetail.test_mode ? fromDetail.test_mode
    : (live && live.test_mode ? live.test_mode : undefined);
  if (testMode !== undefined) merged.test_mode = testMode;
  return merged;
}

function updateRefreshButton() {
  const button = byId('v7HomeRefresh');
  if (!button) return;
  button.setAttribute('aria-busy', state.inflight ? 'true' : 'false');
}

async function loadHome() {
  if (state.inflight) return state.inflight;
  updateRefreshButton();
  state.inflight = (async () => {
    try {
      const settled = await Promise.allSettled(HOME_ENDPOINTS.map((path) => api(path)));
      const next = {};
      settled.forEach((result, index) => {
        const path = HOME_ENDPOINTS[index];
        next[path] = result.status === 'fulfilled'
          ? { ok: true, data: result.value }
          : { ok: false, error: result.reason };
      });
      state.details = next;
      state.loaded = true;
      state.fetchedAt = Date.now();
    } catch (error) {
      state.loaded = true;
      state.fetchedAt = Date.now();
    } finally {
      state.inflight = null;
      updateRefreshButton();
      scheduleRender();
    }
  })();
  return state.inflight;
}

function scheduleRender() {
  if (!state.active || state.queued) return;
  state.queued = true;
  const run = () => {
    state.queued = false;
    if (state.active) renderHome();
  };
  if (typeof requestAnimationFrame === 'function') requestAnimationFrame(run);
  else globalThis.setTimeout(run, 16);
}

function renderHome() {
  if (!state.active) return;
  const model = buildHomeModel({
    status: mergedStatus(),
    details: state.details,
    tr: tr7,
    formatNumber: fmtNumber,
    now: Date.now()
  });
  const signature = JSON.stringify({
    model,
    now: Math.floor(Date.now() / 60000),
    loaded: state.loaded,
    booting: Boolean(state.inflight && !state.loaded)
  });
  if (signature === state.lastSig) return;
  state.lastSig = signature;
  renderHero(model);
  renderChain(model);
  renderModules(model);
  renderGaps(model);
  renderEvents(model);
}

function renderHero(model) {
  const booting = !state.loaded && !model.hasData;
  const hero = byId('v7HomeHero');
  if (hero) hero.className = `v7h-hero is-${model.heroState}`;
  setText('v7HomeScore', model.coverage === null ? '—' : `${model.coverage}%`);
  setText('v7HomeScoreLabel', booting ? '—' : model.ringLabel);
  const progress = byId('v7HomeRingProgress');
  if (progress) {
    const offset = model.coverage === null
      ? RING_CIRCUMFERENCE
      : RING_CIRCUMFERENCE * (1 - model.coverage / 100);
    progress.setAttribute('stroke-dashoffset', offset.toFixed(2));
  }
  const pill = byId('v7HomeVerdictPill');
  if (pill) {
    pill.className = `v7h-state-pill is-${model.heroState}`;
    pill.textContent = booting ? tr7('home.verdict.neutral') : model.verdict;
  }
  setText('v7HomeNodeMeta', model.hasData ? model.nodeMeta : '');
  setText('v7HomeVerdict', booting ? tr7('home.loading') : model.title);
  setText('v7HomeSummary', booting ? '' : model.desc);
  setText('v7HomeKpiModules', model.kpis.modules);
  setText('v7HomeKpiBlocked', model.kpis.blocked24h);
  setText('v7HomeKpiHardening', model.kpis.hardening);
  setText('v7HomeKpiEvidence', model.kpis.evidence);
}

function renderChain(model) {
  const host = byId('v7HomeChain');
  if (!host) return;
  const nodes = [];
  model.chain.forEach((stage, index) => {
    const node = el('button', `v7h-stage is-${stage.state}`);
    node.type = 'button';
    const top = el('div', 'v7h-stage-top');
    top.append(el('span', 'v7h-stage-step', stage.step), el('i', 'v7h-dot'));
    node.append(top, el('strong', '', stage.name), el('small', '', stage.metric));
    node.addEventListener('click', () => jumpTo(stage.view));
    nodes.push(node);
    if (index < model.chain.length - 1) nodes.push(el('span', 'v7h-chain-arrow', '›'));
  });
  host.replaceChildren(...nodes);
}

function renderModules(model) {
  const host = byId('v7HomeModules');
  if (!host) return;
  const columns = model.groups.map((group) => {
    const column = el('div', 'v7h-group');
    const head = el('div', 'v7h-group-head');
    const titleBox = el('div');
    titleBox.append(el('h3', '', group.title), el('p', '', group.sub));
    const okCount = group.items.filter((item) => item.state === 'ok').length;
    const ratio = el('span', `v7h-group-ratio ${okCount === group.items.length ? 'is-ok' : 'is-warn'}`, `${okCount}/${group.items.length}`);
    head.append(titleBox, ratio);
    const list = el('div', 'v7h-mod-list');
    group.items.forEach((item) => {
      const row = el('button', `v7h-mod is-${item.state}`);
      row.type = 'button';
      row.dataset.moduleId = item.id;
      row.addEventListener('click', () => jumpTo(item.view));
      const icon = el('span', 'v7h-mod-icon');
      icon.appendChild(iconPath(item.icon));
      const mid = el('span', 'v7h-mod-text');
      mid.append(el('strong', '', item.name), el('small', '', item.metric));
      const badge = el('span', `v7h-mod-badge is-${item.state}`, item.badge);
      row.append(icon, mid, badge);
      list.appendChild(row);
    });
    column.append(head, list);
    return column;
  });
  host.replaceChildren(...columns);
}

function renderGaps(model) {
  const host = byId('v7HomeGaps');
  if (!host) return;
  if (model.gaps.items.length) {
    const list = el('div', 'v7h-gap-list');
    model.gaps.items.forEach((gap) => {
      const item = el('div', `v7h-gap is-${gap.state}`);
      item.append(el('strong', '', gap.title), el('small', '', gap.text));
      list.appendChild(item);
    });
    host.replaceChildren(list);
    return;
  }
  if (model.gaps.clean) {
    const clean = el('div', 'v7h-clean');
    clean.append(el('i', 'v7h-dot is-ok'));
    const body = el('div');
    body.append(el('strong', '', model.gaps.clean.title), el('small', '', model.gaps.clean.desc));
    clean.appendChild(body);
    host.replaceChildren(clean);
    return;
  }
  const waiting = el('div', 'v7h-gap is-neutral');
  if (!state.loaded) {
    waiting.append(el('strong', '', tr7('home.loading')));
  } else {
    waiting.append(el('strong', '', tr7('home.loadFailed')), el('small', '', model.gaps.clean ? '' : tr7('home.unavailable')));
  }
  host.replaceChildren(waiting);
}

function renderEvents(model) {
  const host = byId('v7HomeEvents');
  if (!host) return;
  if (!model.events.length) {
    const empty = el('li', 'v7h-ev-empty', !model.hasSnapshot && !state.loaded
      ? tr7('home.loading')
      : tr7(model.hasSnapshot ? 'home.events.empty' : 'home.unavailable'));
    host.replaceChildren(empty);
    return;
  }
  const rows = model.events.map((event) => {
    const severity = String(event.severity || 'info').toLowerCase();
    const item = el('li', `v7h-ev is-${severity}`);
    const text = el('div', 'v7h-ev-body');
    text.append(
      el('strong', '', event.message || event.kind || '—'),
      el('small', '', `${String(event.source || 'system').toUpperCase()} · ${event.target || '—'}`)
    );
    const when = relativeTimeKey(event.time, model.now);
    const time = el('time', '', when ? tr7(when.key, { n: fmtNumber(when.value) }) : '—');
    item.append(el('i', 'v7h-dot'), text, time);
    return item;
  });
  host.replaceChildren(...rows);
}

function onViewChanged(event) {
  const nextActive = Boolean(event && event.detail && event.detail.view === 'home');
  if (nextActive === state.active) {
    if (nextActive) scheduleRender();
    return;
  }
  state.active = nextActive;
  if (!nextActive) return;
  scheduleRender();
  if (!state.loaded || Date.now() - state.fetchedAt > 10000) loadHome();
}

function onSnapshot(event) {
  state.live = event && event.detail ? event.detail : null;
  if (state.active) scheduleRender();
}

function onLanguage() {
  const i18n = globalThis.GeDefenseV7I18n;
  if (i18n && typeof i18n.setLanguage === 'function') i18n.setLanguage(i18n.detectLanguage());
  if (i18n && typeof i18n.apply === 'function') i18n.apply(document);
  state.lastSig = '';
  scheduleRender();
}

function refreshOverview() {
  state.lastSig = '';
  updateRefreshButton();
  loadHome().catch(() => undefined);
}

function initOverviewHome() {
  if (state.initialized) return;
  state.initialized = true;

  const wire = (id, handler) => {
    const node = byId(id);
    if (node) node.addEventListener('click', handler);
  };
  wire('v7HomeOpenStatistic', () => jumpTo('statistic'));
  wire('v7HomeOpenProtection', () => jumpTo('protection'));
  wire('v7HomeRefresh', refreshOverview);
  wire('v7HomeAllEvents', () => jumpTo('statistic'));

  document.addEventListener('gedefense:view-changed', onViewChanged);
  document.addEventListener('gedefense:snapshot', onSnapshot);
  document.addEventListener('gedefense:language', onLanguage);
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && state.active && Date.now() - state.fetchedAt > POLL_MS) loadHome();
  });
  globalThis.setInterval(() => {
    if (state.active && !document.hidden) loadHome();
  }, POLL_MS);

  if (state.active) loadHome();
}

export { initOverviewHome };
