// STATUS: DIAMANT VGT SUPREME
'use strict';

// GeDefense V7.0.0 — Guardian P2P Read-Only Companion Sender UI.
// CSP / Trusted-Types clean: zero HTML injection sinks, zero external CDNs,
// pure DOM createElement / textContent / SVG createElementNS QR rendering.
// Pairing file downloads strictly use authenticated, CSRF- and replay-protected
// POST requests (never GET URL tokens) with immediate object URL revocation.

import { api, getToken } from './api.js';
import { toast } from './render.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const REFRESH_MS = 10000;

const gState = {
  bound: false,
  status: null,
  offer: null,
  countdownTimer: null,
  pollTimer: null,
  busy: false,
  configDirty: false,
  root: null,
  refs: {}
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  return node;
}

function tr(key, vars) {
  const i18n = globalThis.GeDefenseV7I18n;
  return i18n && typeof i18n.text === 'function' ? i18n.text(key, vars) : key;
}

function freshRequestID() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function fmtSec(sec) {
  const n = Math.max(0, Math.floor(Number(sec) || 0));
  const m = Math.floor(n / 60);
  const s = n % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString();
}

function shortHash(hash) {
  const h = String(hash || '').trim();
  if (!h) return '—';
  return h.length > 18 ? `${h.slice(0, 10)}…${h.slice(-6)}` : h;
}

function safeDownloadFilename(headerValue, fallback) {
  const raw = String(headerValue || '');
  const match = raw.match(/filename="([^"]+)"/i);
  const candidate = (match && match[1] ? match[1] : fallback || 'guardian-pair.vgtg.json').trim();
  const clean = candidate.replace(/[^A-Za-z0-9._-]/g, '-');
  if (!clean.endsWith('.vgtg.json')) return 'guardian-pair.vgtg.json';
  return clean.slice(0, 96);
}

function buildQRSvg(qr) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('class', 'v7g-qr-svg');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', tr('guardian.qrAlt'));
  if (!qr || !Array.isArray(qr.rows) || !Number.isInteger(qr.size) || qr.size <= 0) {
    return svg;
  }
  const size = qr.size;
  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('shape-rendering', 'crispEdges');

  const bg = document.createElementNS(SVG_NS, 'rect');
  bg.setAttribute('x', '0');
  bg.setAttribute('y', '0');
  bg.setAttribute('width', String(size));
  bg.setAttribute('height', String(size));
  bg.setAttribute('fill', '#FFFFFF');
  svg.append(bg);

  // Combine consecutive dark modules horizontally per row for compact DOM.
  for (let y = 0; y < qr.rows.length; y++) {
    const row = String(qr.rows[y] || '');
    let runStart = -1;
    for (let x = 0; x <= row.length; x++) {
      const dark = x < row.length && row.charCodeAt(x) === 49; // '1'
      if (dark && runStart < 0) {
        runStart = x;
      } else if (!dark && runStart >= 0) {
        const r = document.createElementNS(SVG_NS, 'rect');
        r.setAttribute('x', String(runStart));
        r.setAttribute('y', String(y));
        r.setAttribute('width', String(x - runStart));
        r.setAttribute('height', '1');
        r.setAttribute('fill', '#0A0A0F');
        svg.append(r);
        runStart = -1;
      }
    }
  }
  return svg;
}

function stopCountdown() {
  if (gState.countdownTimer) {
    globalThis.clearInterval(gState.countdownTimer);
    gState.countdownTimer = null;
  }
}

function remainingOfferSeconds() {
  if (gState.offer && gState.offer.expires_at) {
    return Math.max(0, Math.floor((new Date(gState.offer.expires_at).getTime() - Date.now()) / 1000));
  }
  if (gState.status && gState.status.pairing && gState.status.pairing.active && gState.status.pairing.expires_at) {
    return Math.max(0, Math.floor((new Date(gState.status.pairing.expires_at).getTime() - Date.now()) / 1000));
  }
  return 0;
}

function startCountdown() {
  stopCountdown();
  const tick = () => {
    const rem = remainingOfferSeconds();
    if (gState.refs.pairTimer) {
      gState.refs.pairTimer.textContent = tr('guardian.ttlRemaining', { time: fmtSec(rem) });
    }
    if (rem <= 0) {
      stopCountdown();
      gState.offer = null;
      if (gState.status && gState.status.pairing) {
        gState.status.pairing.active = false;
      }
      renderAll();
    }
  };
  tick();
  gState.countdownTimer = globalThis.setInterval(tick, 1000);
}

function renderStatus() {
  const st = gState.status;
  const r = gState.refs;
  if (!st || !r.stateBadge) return;

  const listening = Boolean(st.listening);
  const enabled = Boolean(st.config && st.config.enabled);
  r.stateBadge.className = listening
    ? 'status-pill good'
    : (enabled && st.listen_error ? 'status-pill danger' : 'status-pill warn');
  r.stateBadge.textContent = listening
    ? tr('guardian.stateListening')
    : (enabled && st.listen_error ? tr('guardian.stateError') : tr('guardian.stateOff'));

  r.listenErr.hidden = !st.listen_error;
  r.listenErr.textContent = st.listen_error || '';

  r.metaNode.textContent = st.node_id || '—';
  r.metaProto.textContent = `${st.protocol || 'vgt-guardian-msg-v1'} · ML-KEM / ML-DSA-87`;
  r.metaServerKey.textContent = shortHash(st.server_key_sha256);
  r.metaServerKey.title = st.server_key_sha256 || '';
  r.metaTlsKey.textContent = shortHash(st.tls_cert_sha256);
  r.metaTlsKey.title = st.tls_cert_sha256 || '';
  r.metaConnected.textContent = `${Number(st.connected_count || 0)} / ${Number((st.clients || []).length)} (${tr('guardian.maxClients', { max: st.max_clients || 16 })})`;

  if (!gState.configDirty) {
    r.enabledInput.checked = enabled;
    r.listenInput.value = (st.config && st.config.listen_addr) || '0.0.0.0:9846';
    r.endpointInput.value = (st.config && st.config.advertised_endpoint) || '';
  }
}

function renderPairing() {
  const r = gState.refs;
  if (!r.pairIdle) return;

  const rem = remainingOfferSeconds();
  const hasOffer = Boolean(gState.offer && rem > 0);
  const activeRemote = Boolean(!hasOffer && gState.status && gState.status.pairing && gState.status.pairing.active && rem > 0);

  r.pairIdle.hidden = hasOffer || activeRemote;
  r.pairActive.hidden = !hasOffer && !activeRemote;
  r.downloadBtn.disabled = gState.busy || (!hasOffer && !activeRemote);
  r.cancelBtn.disabled = gState.busy || (!hasOffer && !activeRemote);
  r.startBtn.disabled = gState.busy;

  if (hasOffer) {
    r.qrWrap.hidden = false;
    r.qrWrap.replaceChildren(buildQRSvg(gState.offer.qr));
    r.compactInput.value = gState.offer.compact || '';
    r.compactWrap.hidden = false;
    r.copyCompactBtn.disabled = false;
    r.pairNote.textContent = tr('guardian.pairSingleUseNote');
    r.pairTimer.textContent = tr('guardian.ttlRemaining', { time: fmtSec(rem) });
  } else if (activeRemote) {
    r.qrWrap.hidden = true;
    r.qrWrap.replaceChildren();
    r.compactInput.value = '';
    r.compactWrap.hidden = true;
    r.copyCompactBtn.disabled = true;
    r.pairNote.textContent = tr('guardian.pairRemoteActiveNote');
    r.pairTimer.textContent = tr('guardian.ttlRemaining', { time: fmtSec(rem) });
  } else {
    r.qrWrap.replaceChildren();
    r.compactInput.value = '';
  }
}

function renderClients() {
  const r = gState.refs;
  if (!r.clientsBody) return;
  const list = (gState.status && Array.isArray(gState.status.clients)) ? gState.status.clients : [];
  r.clientsCount.textContent = `${list.length} / ${(gState.status && gState.status.max_clients) || 16}`;

  if (!list.length) {
    const trRow = el('tr');
    const td = el('td', 'empty-cell', tr('guardian.noClients'));
    td.colSpan = 5;
    trRow.append(td);
    r.clientsBody.replaceChildren(trRow);
    return;
  }

  const rows = list.map(client => {
    const row = el('tr');
    const labelCell = el('td', '', client.label || client.id);
    const keyCell = el('td', 'font-mono fs-xs', shortHash(client.client_key_sha256));
    keyCell.title = client.client_key_sha256 || '';
    const pairedCell = el('td', 'fs-xs', fmtTime(client.paired_at));
    const statusCell = el('td');
    const badge = el('span', client.connected ? 'status-pill good' : 'status-pill warn',
      client.connected ? tr('guardian.clientOnline') : tr('guardian.clientOffline'));
    statusCell.append(badge);
    if (client.last_seen) {
      const seen = el('div', 'fs-xs text-dim v7g-seen', fmtTime(client.last_seen));
      statusCell.append(seen);
    }
    const actionCell = el('td', 'v7g-actions-cell');
    const revokeBtn = el('button', 'button button-quiet v7g-revoke-btn', tr('guardian.revoke'));
    revokeBtn.type = 'button';
    revokeBtn.disabled = gState.busy;
    revokeBtn.addEventListener('click', () => handleRevoke(client.id, client.label || client.id));
    actionCell.append(revokeBtn);

    row.append(labelCell, keyCell, pairedCell, statusCell, actionCell);
    return row;
  });
  r.clientsBody.replaceChildren(...rows);
}

function renderAll() {
  renderStatus();
  renderPairing();
  renderClients();
}

function buildSkeleton(root) {
  root.replaceChildren();
  const shell = el('div', 'v7g-shell');

  // Top summary banner
  const hero = el('article', 'glass-panel panel-padded v7g-hero');
  const heroHead = el('div', 'v7g-hero-head');
  const heroTitleWrap = el('div');
  const eyebrow = el('p', 'eyebrow', tr('guardian.eyebrow'));
  const heading = el('h2', 'v7g-heading', tr('guardian.heading'));
  heading.id = 'guardianHeading';
  const lead = el('p', 'v7g-lead', tr('guardian.lead'));
  heroTitleWrap.append(eyebrow, heading, lead);

  const heroRight = el('div', 'v7g-hero-right');
  const stateBadge = el('span', 'status-pill warn', tr('guardian.stateOff'));
  const refreshBtn = el('button', 'button button-quiet', tr('guardian.refresh'));
  refreshBtn.type = 'button';
  heroRight.append(stateBadge, refreshBtn);
  heroHead.append(heroTitleWrap, heroRight);

  const listenErr = el('p', 'v7g-error');
  listenErr.hidden = true;
  listenErr.setAttribute('role', 'alert');

  const metaGrid = el('dl', 'v7g-meta-grid');
  const makeMeta = (labelKey) => {
    const item = el('div', 'v7g-meta-item');
    const dt = el('dt', '', tr(labelKey));
    const dd = el('dd', 'font-mono', '—');
    item.append(dt, dd);
    metaGrid.append(item);
    return dd;
  };
  const metaNode = makeMeta('guardian.nodeLabel');
  const metaProto = makeMeta('guardian.protocolLabel');
  const metaServerKey = makeMeta('guardian.serverKeyLabel');
  const metaTlsKey = makeMeta('guardian.tlsPinLabel');
  const metaConnected = makeMeta('guardian.connectedLabel');
  hero.append(heroHead, listenErr, metaGrid);

  // Middle two-column grid: config + pairing
  const grid = el('div', 'v7g-grid');

  // Config card
  const cfgCard = el('article', 'glass-panel panel-padded v7g-card');
  const cfgHead = el('div', 'v7g-card-head');
  cfgHead.append(el('p', 'eyebrow', tr('guardian.configEyebrow')), el('h3', 'm-0', tr('guardian.configTitle')));
  const cfgForm = el('form', 'v7g-form');
  cfgForm.setAttribute('autocomplete', 'off');

  const enableLabel = el('label', 'v7g-check');
  const enabledInput = el('input');
  enabledInput.type = 'checkbox';
  enabledInput.id = 'guardianEnabled';
  enableLabel.append(enabledInput, el('span', '', tr('guardian.enableLabel')));

  const listenField = el('label', 'v7g-field');
  listenField.append(el('span', '', tr('guardian.listenAddrLabel')));
  const listenInput = el('input', 'v7g-input font-mono');
  listenInput.type = 'text';
  listenInput.id = 'guardianListenAddr';
  listenInput.placeholder = '0.0.0.0:9846';
  listenField.append(listenInput);

  const epField = el('label', 'v7g-field');
  epField.append(el('span', '', tr('guardian.endpointLabel')));
  const endpointInput = el('input', 'v7g-input font-mono');
  endpointInput.type = 'text';
  endpointInput.id = 'guardianEndpoint';
  endpointInput.placeholder = 'vpn.example.com:9846';
  epField.append(endpointInput, el('small', 'v7g-hint', tr('guardian.endpointHint')));

  const secNote = el('p', 'v7g-security-note', tr('guardian.topologyNote'));
  const saveBtn = el('button', 'button button-primary', tr('guardian.saveConfig'));
  saveBtn.type = 'submit';
  cfgForm.append(enableLabel, listenField, epField, secNote, saveBtn);
  cfgCard.append(cfgHead, cfgForm);

  // Pairing card
  const pairCard = el('article', 'glass-panel panel-padded v7g-card');
  const pairHead = el('div', 'v7g-card-head');
  pairHead.append(el('p', 'eyebrow', tr('guardian.pairEyebrow')), el('h3', 'm-0', tr('guardian.pairTitle')));

  const pairActions = el('div', 'v7g-btn-row');
  const startBtn = el('button', 'button button-primary', tr('guardian.startPairing'));
  startBtn.type = 'button';
  const downloadBtn = el('button', 'button button-quiet', tr('guardian.downloadFile'));
  downloadBtn.type = 'button';
  downloadBtn.disabled = true;
  const cancelBtn = el('button', 'button button-quiet', tr('guardian.cancelPairing'));
  cancelBtn.type = 'button';
  cancelBtn.disabled = true;
  pairActions.append(startBtn, downloadBtn, cancelBtn);

  const pairIdle = el('div', 'v7g-pair-idle', tr('guardian.pairIdle'));
  const pairActive = el('div', 'v7g-pair-active');
  pairActive.hidden = true;
  const pairTimer = el('p', 'v7g-timer font-mono');
  const qrWrap = el('div', 'v7g-qr-wrap');
  qrWrap.hidden = true;

  const compactWrap = el('div', 'v7g-compact-wrap');
  compactWrap.hidden = true;
  const compactLabel = el('label', 'v7g-field');
  compactLabel.append(el('span', '', tr('guardian.compactLabel')));
  const compactRow = el('div', 'v7g-compact-row');
  const compactInput = el('input', 'v7g-input font-mono');
  compactInput.type = 'text';
  compactInput.readOnly = true;
  compactInput.setAttribute('aria-label', tr('guardian.compactLabel'));
  const copyCompactBtn = el('button', 'button button-quiet', tr('guardian.copyCompact'));
  copyCompactBtn.type = 'button';
  compactRow.append(compactInput, copyCompactBtn);
  compactLabel.append(compactRow);
  compactWrap.append(compactLabel);

  const pairNote = el('p', 'v7g-hint', tr('guardian.pairSingleUseNote'));
  pairActive.append(pairTimer, qrWrap, compactWrap, pairNote);
  pairCard.append(pairHead, pairActions, pairIdle, pairActive);

  grid.append(cfgCard, pairCard);

  // Paired clients card
  const clientsCard = el('article', 'glass-panel panel-padded v7g-card');
  const clientsHead = el('div', 'v7g-clients-head');
  const clientsTitleWrap = el('div');
  clientsTitleWrap.append(el('p', 'eyebrow', tr('guardian.clientsEyebrow')), el('h3', 'm-0', tr('guardian.clientsTitle')));
  const clientsCount = el('span', 'status-pill', '0 / 16');
  clientsHead.append(clientsTitleWrap, clientsCount);

  const tableWrap = el('div', 'table-wrap v7g-table-wrap');
  const table = el('table', 'data-table');
  const thead = el('thead');
  const headRow = el('tr');
  ['guardian.colLabel', 'guardian.colKey', 'guardian.colPaired', 'guardian.colStatus', 'guardian.colAction'].forEach(k => {
    headRow.append(el('th', '', tr(k)));
  });
  thead.append(headRow);
  const clientsBody = el('tbody');
  table.append(thead, clientsBody);
  tableWrap.append(table);
  clientsCard.append(clientsHead, tableWrap);

  shell.append(hero, grid, clientsCard);
  root.append(shell);

  gState.refs = {
    stateBadge, refreshBtn, listenErr,
    metaNode, metaProto, metaServerKey, metaTlsKey, metaConnected,
    cfgForm, enabledInput, listenInput, endpointInput, saveBtn,
    startBtn, downloadBtn, cancelBtn, pairIdle, pairActive, pairTimer,
    qrWrap, compactWrap, compactInput, copyCompactBtn, pairNote,
    clientsCount, clientsBody
  };

  refreshBtn.addEventListener('click', () => loadGuardianView());
  enabledInput.addEventListener('change', () => { gState.configDirty = true; });
  listenInput.addEventListener('input', () => { gState.configDirty = true; });
  endpointInput.addEventListener('input', () => { gState.configDirty = true; });
  cfgForm.addEventListener('submit', handleSaveConfig);
  startBtn.addEventListener('click', handleStartPairing);
  downloadBtn.addEventListener('click', handleDownloadPairing);
  cancelBtn.addEventListener('click', handleCancelPairing);
  copyCompactBtn.addEventListener('click', handleCopyCompact);
}

async function handleSaveConfig(event) {
  event.preventDefault();
  if (gState.busy) return;
  gState.busy = true;
  renderPairing();
  try {
    const status = await api('/api/v1/guardian/config', {
      method: 'PUT',
      json: {
        enabled: Boolean(gState.refs.enabledInput.checked),
        listen_addr: String(gState.refs.listenInput.value || '').trim(),
        advertised_endpoint: String(gState.refs.endpointInput.value || '').trim()
      }
    });
    gState.status = status;
    gState.configDirty = false;
    renderAll();
    toast(tr('guardian.savedToast'), 'good');
  } catch (err) {
    toast((err && err.message) || tr('guardian.errorToast'), 'danger');
  } finally {
    gState.busy = false;
    renderAll();
  }
}

async function handleStartPairing() {
  if (gState.busy) return;
  gState.busy = true;
  renderPairing();
  try {
    const offer = await api('/api/v1/guardian/pair', { method: 'POST', json: {} });
    gState.offer = offer;
    if (gState.status) {
      gState.status.pairing = {
        active: true,
        expires_at: offer.expires_at,
        remaining_seconds: offer.ttl_seconds || 120
      };
    }
    startCountdown();
    toast(tr('guardian.pairStartedToast'), 'good');
  } catch (err) {
    toast((err && err.message) || tr('guardian.errorToast'), 'danger');
  } finally {
    gState.busy = false;
    renderAll();
  }
}

// Strict POST attachment download: keeps the pairing token out of URLs, logs,
// Referer headers and browser history, and enforces anti-replay + CSRF headers.
async function handleDownloadPairing() {
  if (gState.busy) return;
  gState.busy = true;
  renderPairing();
  try {
    const headers = new Headers({
      'X-VGT-Request-ID': freshRequestID(),
      Accept: 'application/json'
    });
    const token = getToken();
    if (token) headers.set('Authorization', `Bearer ${token}`);
    const response = await fetch('/api/v1/guardian/pair/download', {
      method: 'POST',
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      body: '{}'
    });
    if (!response.ok) {
      let msg = tr('guardian.errorToast');
      try {
        const errPayload = await response.json();
        if (errPayload && errPayload.error) msg = errPayload.error;
      } catch (_) {}
      throw new Error(msg);
    }
    const blob = await response.blob();
    const fallbackName = (gState.offer && gState.offer.filename) || 'guardian-pair.vgtg.json';
    const filename = safeDownloadFilename(response.headers.get('content-disposition'), fallbackName);
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.rel = 'noopener noreferrer';
    document.body.append(link);
    link.click();
    link.remove();
    globalThis.setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(tr('guardian.downloadedToast'), 'good');
  } catch (err) {
    toast((err && err.message) || tr('guardian.errorToast'), 'danger');
  } finally {
    gState.busy = false;
    renderAll();
  }
}

async function handleCancelPairing() {
  if (gState.busy) return;
  gState.busy = true;
  renderPairing();
  try {
    const res = await api('/api/v1/guardian/pair/cancel', { method: 'POST', json: {} });
    gState.offer = null;
    stopCountdown();
    if (res && res.status) gState.status = res.status;
    toast(tr('guardian.cancelledToast'), 'good');
  } catch (err) {
    toast((err && err.message) || tr('guardian.errorToast'), 'danger');
  } finally {
    gState.busy = false;
    renderAll();
  }
}

async function handleCopyCompact() {
  const val = gState.refs.compactInput ? gState.refs.compactInput.value : '';
  if (!val) return;
  try {
    await navigator.clipboard.writeText(val);
    toast(tr('guardian.copiedToast'), 'good');
  } catch (_) {
    toast(tr('guardian.copyFailedToast'), 'danger');
  }
}

async function handleRevoke(id, label) {
  if (gState.busy) return;
  if (!globalThis.confirm(tr('guardian.revokeConfirm', { label }))) return;
  gState.busy = true;
  renderClients();
  try {
    const res = await api(`/api/v1/guardian/clients/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res && res.status) gState.status = res.status;
    toast(tr('guardian.revokedToast'), 'good');
  } catch (err) {
    toast((err && err.message) || tr('guardian.errorToast'), 'danger');
  } finally {
    gState.busy = false;
    renderAll();
  }
}

export async function loadGuardianView() {
  const root = document.getElementById('view-guardian');
  if (!root) return;
  if (gState.root !== root) {
    gState.root = root;
    buildSkeleton(root);
  }
  try {
    const status = await api('/api/v1/guardian/status');
    gState.status = status;
    if (status && status.pairing && status.pairing.active) {
      startCountdown();
    } else if (!gState.offer) {
      stopCountdown();
    }
    renderAll();
  } catch (err) {
    if (gState.refs.listenErr) {
      gState.refs.listenErr.hidden = false;
      gState.refs.listenErr.textContent = (err && err.message) || tr('guardian.errorToast');
    }
  }
}

export function initGuardianModule() {
  if (gState.bound) return;
  gState.bound = true;
  const root = document.getElementById('view-guardian');
  if (root) {
    gState.root = root;
    buildSkeleton(root);
  }
  document.addEventListener('gedefense:language', () => {
    if (!gState.root) return;
    buildSkeleton(gState.root);
    renderAll();
    if (remainingOfferSeconds() > 0) startCountdown();
  });
  document.addEventListener('gedefense:view-changed', event => {
    const view = event && event.detail ? event.detail.view : '';
    if (gState.pollTimer) {
      globalThis.clearInterval(gState.pollTimer);
      gState.pollTimer = null;
    }
    if (view === 'guardian') {
      gState.pollTimer = globalThis.setInterval(() => {
        if (!document.hidden && document.getElementById('view-guardian') && !document.getElementById('view-guardian').hidden) {
          void loadGuardianView();
        }
      }, REFRESH_MS);
    }
  });
}
