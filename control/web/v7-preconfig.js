// STATUS: DIAMANT VGT SUPREME
'use strict';

// GeDefense V7.0.0 — Pre-Configuration Wizard (Desktop & Server profiles),
// Dead-Man's-Switch Rollback Countdown Banner & Zero-MCP AGENTS.md prompt viewer.
// CSP / Trusted Types clean: only createElement, textContent, setAttribute and
// addEventListener. Never calls external services and never enables MCP.

import { api } from './api.js';
import { toast } from './render.js';

const POLL_MS = 5000;
const OS_LABELS = Object.freeze({
  arch: 'Arch Linux',
  ubuntu: 'Ubuntu LTS',
  mint: 'Linux Mint',
  debian: 'Debian',
  rhel: 'RHEL / Rocky / Alma',
  fedora: 'Fedora',
  server_generic: 'Server (Generic)'
});

const pState = {
  bound: false,
  profiles: [],
  osHints: ['arch', 'ubuntu', 'mint', 'debian', 'rhel', 'fedora', 'server_generic'],
  confirmMin: 2,
  confirmMax: 5,
  confirmDefault: 3,
  stageDefault: 5,
  status: null,
  selectedTarget: 'server',
  selectedProfileId: 'server_sovereign',
  selectedOS: 'ubuntu',
  selectedMode: 'staged_observe',
  confirmMinutes: 3,
  stageMinutes: 5,
  lastPrompt: null,
  bannerTimer: null,
  pollTimer: null,
  modalStep: 'select' // select | prompt
};

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null && text !== '') node.textContent = String(text);
  return node;
}

function tr7(key, vars) {
  const i18n = globalThis.GeDefenseV7I18n;
  return i18n && typeof i18n.text === 'function' ? i18n.text(key, vars) : key;
}

function curLang() {
  const i18n = globalThis.GeDefenseV7I18n;
  if (i18n && typeof i18n.language === 'function') return i18n.language() || 'de';
  return 'de';
}

function pText(profileId, field, fallback) {
  const key = `preconfig.p.${profileId}.${field}`;
  const val = tr7(key);
  return val && val !== key ? val : (fallback || '');
}

function fmtSeconds(sec) {
  const total = Math.max(0, Math.floor(Number(sec) || 0));
  const m = Math.floor(total / 60);
  const s = total % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

async function fetchPreconfig() {
  try {
    const data = await api('/api/v1/preconfig/profiles');
    if (data && Array.isArray(data.profiles)) pState.profiles = data.profiles;
    if (data && Array.isArray(data.os_hints) && data.os_hints.length) pState.osHints = data.os_hints;
    if (data && Number.isFinite(data.confirm_min)) pState.confirmMin = data.confirm_min;
    if (data && Number.isFinite(data.confirm_max)) pState.confirmMax = data.confirm_max;
    if (data && Number.isFinite(data.confirm_default)) pState.confirmDefault = data.confirm_default;
    if (data && Number.isFinite(data.stage_default)) pState.stageDefault = data.stage_default;
    if (data && data.status) pState.status = data.status;
    renderRollbackBanner();
    return data;
  } catch (_) {
    return null;
  }
}

function ensureBannerNode() {
  let banner = document.getElementById('v7PreconfigBanner');
  if (banner) return banner;
  banner = el('div', 'v7p-banner');
  banner.id = 'v7PreconfigBanner';
  banner.setAttribute('role', 'alert');
  banner.hidden = true;
  document.body.prepend(banner);
  return banner;
}

function renderRollbackBanner() {
  const banner = ensureBannerNode();
  const st = pState.status;
  if (!st || (!st.armed && !st.stage_active)) {
    banner.hidden = true;
    return;
  }
  banner.hidden = false;
  banner.className = st.armed ? 'v7p-banner is-armed' : 'v7p-banner is-staged';

  const copy = el('div', 'v7p-banner-copy');
  if (st.armed) {
    const title = el('strong', '', `${tr7('preconfig.bannerArmed')} · ${fmtSeconds(st.remaining_seconds)}`);
    const desc = el('small', '', tr7('preconfig.bannerArmedDesc', { profile: st.active_profile_id || '—' }));
    copy.append(title, desc);
  } else {
    const title = el('strong', '', tr7('preconfig.bannerStaged', {
      profile: st.active_profile_id || '—',
      step: String(st.stage_step || 'observe').toUpperCase()
    }));
    const desc = el('small', '', st.last_error || tr7('preconfig.bannerStagedDesc'));
    copy.append(title, desc);
  }

  const actions = el('div', 'v7p-banner-actions');
  if (st.armed) {
    const confirmBtn = el('button', 'button button-primary', tr7('preconfig.confirmBtn'));
    confirmBtn.type = 'button';
    confirmBtn.addEventListener('click', () => void confirmPreconfig());
    const rollbackBtn = el('button', 'button button-quiet', tr7('preconfig.rollbackNowBtn'));
    rollbackBtn.type = 'button';
    rollbackBtn.addEventListener('click', () => void cancelPreconfig());
    actions.append(confirmBtn, rollbackBtn);
  } else {
    const stopBtn = el('button', 'button button-quiet', tr7('preconfig.stopStageBtn'));
    stopBtn.type = 'button';
    stopBtn.addEventListener('click', () => void cancelPreconfig());
    actions.append(stopBtn);
  }

  banner.replaceChildren(copy, actions);
}

async function confirmPreconfig() {
  try {
    const res = await api('/api/v1/preconfig/confirm', { method: 'POST', json: {} });
    if (res && res.status) pState.status = res.status;
    renderRollbackBanner();
    toast(tr7('preconfig.confirmedToast'), 'good');
  } catch (err) {
    toast(String((err && err.message) || err), 'bad');
  }
}

async function cancelPreconfig() {
  try {
    const res = await api('/api/v1/preconfig/cancel', { method: 'POST', json: {} });
    if (res && res.status) pState.status = res.status;
    renderRollbackBanner();
    toast(tr7('preconfig.rolledBackToast'), 'warn');
  } catch (err) {
    toast(String((err && err.message) || err), 'bad');
  }
}

async function applySelectedProfile(modal) {
  const applyBtn = modal.querySelector('#v7PreconfigApplyBtn');
  if (applyBtn) applyBtn.disabled = true;
  try {
    const res = await api('/api/v1/preconfig/apply', {
      method: 'POST',
      json: {
        profile_id: pState.selectedProfileId,
        os_hint: pState.selectedOS,
        mode: pState.selectedMode,
        confirm_minutes: pState.confirmMinutes,
        stage_minutes: pState.stageMinutes,
        lang: curLang()
      }
    });
    if (res && res.status) pState.status = res.status;
    if (res && res.agent_prompt) pState.lastPrompt = res.agent_prompt;
    renderRollbackBanner();
    toast(tr7(pState.selectedMode === 'direct_enforce' ? 'preconfig.appliedDirectToast' : 'preconfig.appliedStagedToast'), 'good');
    pState.modalStep = 'prompt';
    renderModal(modal);
  } catch (err) {
    toast(String((err && err.message) || err), 'bad');
    if (applyBtn) applyBtn.disabled = false;
  }
}

async function copyPromptText(textValue) {
  try {
    await navigator.clipboard.writeText(textValue);
    toast(tr7('preconfig.copiedToast'), 'good');
  } catch (_) {
    toast(tr7('preconfig.copyFailedToast'), 'bad');
  }
}

function downloadPrompt(content, profileId) {
  const blob = new Blob([content], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = el('a');
  link.href = url;
  link.download = `AGENTS-gedefense-${profileId || 'v7'}.md`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function selectedProfile() {
  return pState.profiles.find((p) => p.id === pState.selectedProfileId) || pState.profiles[0] || null;
}

function renderSelectStep(dialog, closeModal) {
  const head = el('div', 'v7-onboard-head');
  const titles = el('div');
  titles.append(
    el('p', 'v7-onboard-eyebrow', tr7('preconfig.eyebrow')),
    el('h2', '', tr7('preconfig.title')),
    el('p', 'v7-onboard-lead', tr7('preconfig.lead'))
  );
  const closeBtn = el('button', 'v7-onboard-close', '×');
  closeBtn.type = 'button';
  closeBtn.setAttribute('aria-label', tr7('onboard.close'));
  closeBtn.addEventListener('click', closeModal);
  head.append(titles, closeBtn);

  // Target tabs: Desktop vs Server
  const tabs = el('div', 'v7p-tabs');
  [
    ['desktop', tr7('preconfig.tabDesktop')],
    ['server', tr7('preconfig.tabServer')]
  ].forEach(([target, label]) => {
    const btn = el('button', 'v7p-tab' + (pState.selectedTarget === target ? ' is-active' : ''), label);
    btn.type = 'button';
    btn.addEventListener('click', () => {
      pState.selectedTarget = target;
      const first = pState.profiles.find((p) => p.target === target);
      if (first) pState.selectedProfileId = first.id;
      renderModal(dialog.parentElement);
    });
    tabs.append(btn);
  });

  // Profile cards
  const grid = el('div', 'v7p-grid');
  pState.profiles.filter((p) => p.target === pState.selectedTarget).forEach((profile) => {
    const isSel = profile.id === pState.selectedProfileId;
    const card = el('button', 'v7p-card' + (isSel ? ' is-selected' : '') + (profile.risk_level === 'high' ? ' is-high' : ''));
    card.type = 'button';
    const top = el('div', 'v7p-card-top');
    top.append(el('strong', '', pText(profile.id, 'name', profile.name)));
    if (profile.recommended) top.append(el('span', 'v7p-badge is-rec', tr7('preconfig.recommended')));
    else if (profile.risk_level === 'high') top.append(el('span', 'v7p-badge is-high', tr7('preconfig.highRisk')));
    card.append(top, el('p', 'v7p-tagline', pText(profile.id, 'tagline', profile.tagline)));
    const ul = el('ul', 'v7p-list');
    (profile.highlights || []).slice(0, 4).forEach((line, idx) => {
      ul.append(el('li', '', pText(profile.id, `h${idx + 1}`, line)));
    });
    card.append(ul);
    card.addEventListener('click', () => {
      pState.selectedProfileId = profile.id;
      renderModal(dialog.parentElement);
    });
    grid.append(card);
  });

  const active = selectedProfile();
  const optionsBox = el('div', 'v7p-options');

  // OS hint select
  const osWrap = el('label', 'v7p-field');
  osWrap.append(el('span', '', tr7('preconfig.osLabel')));
  const osSel = el('select', 'v7p-select');
  pState.osHints.forEach((hint) => {
    const opt = el('option', '', OS_LABELS[hint] || hint);
    opt.value = hint;
    opt.selected = hint === pState.selectedOS;
    osSel.append(opt);
  });
  osSel.addEventListener('change', () => { pState.selectedOS = osSel.value; });
  osWrap.append(osSel);

  // Activation mode select
  const modeWrap = el('label', 'v7p-field');
  modeWrap.append(el('span', '', tr7('preconfig.modeLabel')));
  const modeSel = el('select', 'v7p-select');
  [
    ['staged_observe', tr7('preconfig.modeStaged')],
    ['direct_enforce', tr7('preconfig.modeDirect')]
  ].forEach(([val, lbl]) => {
    const opt = el('option', '', lbl);
    opt.value = val;
    opt.selected = val === pState.selectedMode;
    modeSel.append(opt);
  });
  modeSel.addEventListener('change', () => {
    pState.selectedMode = modeSel.value;
    renderModal(dialog.parentElement);
  });
  modeWrap.append(modeSel);

  // Timer window
  const timerWrap = el('label', 'v7p-field');
  if (pState.selectedMode === 'direct_enforce') {
    timerWrap.append(el('span', '', tr7('preconfig.confirmWindowLabel')));
    const sel = el('select', 'v7p-select');
    for (let m = pState.confirmMin; m <= pState.confirmMax; m += 1) {
      const opt = el('option', '', `${m} min`);
      opt.value = String(m);
      opt.selected = m === pState.confirmMinutes;
      sel.append(opt);
    }
    sel.addEventListener('change', () => { pState.confirmMinutes = Number(sel.value) || 3; });
    timerWrap.append(sel);
  } else {
    timerWrap.append(el('span', '', tr7('preconfig.stageWindowLabel')));
    const sel = el('select', 'v7p-select');
    [1, 5, 10, 30, 60].forEach((m) => {
      const opt = el('option', '', `${m} min`);
      opt.value = String(m);
      opt.selected = m === pState.stageMinutes;
      sel.append(opt);
    });
    sel.addEventListener('change', () => { pState.stageMinutes = Number(sel.value) || 5; });
    timerWrap.append(sel);
  }
  optionsBox.append(osWrap, modeWrap, timerWrap);

  const notices = el('div', 'v7p-notices');
  if (active && active.lockout_warning) {
    notices.append(el('div', 'v7p-warn', pText(active.id, 'lockout', active.lockout_warning)));
  }
  if (pState.selectedMode === 'direct_enforce') {
    notices.append(el('div', 'v7p-warn is-strong', tr7('preconfig.deadmanNotice', { minutes: pState.confirmMinutes })));
  }
  notices.append(el('div', 'v7p-info', tr7('preconfig.noMcpHint')));

  const foot = el('div', 'v7-onboard-foot');
  const skipBtn = el('button', 'button button-quiet', tr7('preconfig.skipBtn'));
  skipBtn.type = 'button';
  skipBtn.addEventListener('click', closeModal);

  const applyBtn = el('button', 'v7-onboard-cta', tr7('preconfig.applyBtn'));
  applyBtn.id = 'v7PreconfigApplyBtn';
  applyBtn.type = 'button';
  applyBtn.addEventListener('click', () => void applySelectedProfile(dialog.parentElement));

  foot.append(skipBtn, applyBtn);
  dialog.replaceChildren(head, tabs, grid, optionsBox, notices, foot);
}

function renderPromptStep(dialog, closeModal) {
  const promptObj = pState.lastPrompt || {
    profile_id: pState.selectedProfileId,
    no_mcp_notice: tr7('preconfig.noMcpHint'),
    prompt: ''
  };
  const head = el('div', 'v7-onboard-head');
  const titles = el('div');
  titles.append(
    el('p', 'v7-onboard-eyebrow', tr7('preconfig.promptEyebrow')),
    el('h2', '', tr7('preconfig.promptTitle')),
    el('p', 'v7-onboard-lead', promptObj.no_mcp_notice || tr7('preconfig.noMcpHint'))
  );
  const closeBtn = el('button', 'v7-onboard-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', closeModal);
  head.append(titles, closeBtn);

  const pre = el('pre', 'v7p-prompt-pre', promptObj.prompt || '');

  const foot = el('div', 'v7-onboard-foot');
  const left = el('div', 'v7p-btn-row');
  const copyBtn = el('button', 'button button-primary', tr7('preconfig.copyPromptBtn'));
  copyBtn.type = 'button';
  copyBtn.addEventListener('click', () => void copyPromptText(promptObj.prompt || ''));
  const dlBtn = el('button', 'button button-quiet', tr7('preconfig.downloadPromptBtn'));
  dlBtn.type = 'button';
  dlBtn.addEventListener('click', () => downloadPrompt(promptObj.prompt || '', promptObj.profile_id));
  left.append(copyBtn, dlBtn);

  const doneBtn = el('button', 'v7-onboard-cta', tr7('preconfig.doneBtn'));
  doneBtn.type = 'button';
  doneBtn.addEventListener('click', closeModal);
  foot.append(left, doneBtn);
  dialog.replaceChildren(head, pre, foot);
}

function renderModal(backdrop) {
  if (!backdrop) return;
  const dialog = backdrop.querySelector('.v7-onboard-dialog');
  if (!dialog) return;
  const closeModal = () => backdrop.remove();
  if (pState.modalStep === 'prompt') renderPromptStep(dialog, closeModal);
  else renderSelectStep(dialog, closeModal);
}

export async function openPreconfigModal() {
  const prev = document.getElementById('v7PreconfigBackdrop');
  if (prev) prev.remove();
  await fetchPreconfig();
  pState.modalStep = 'select';
  const backdrop = el('div', 'v7-onboard-backdrop');
  backdrop.id = 'v7PreconfigBackdrop';
  backdrop.setAttribute('role', 'dialog');
  backdrop.setAttribute('aria-modal', 'true');
  const dialog = el('div', 'v7-onboard-dialog v7p-dialog');
  dialog.tabIndex = -1;
  backdrop.append(dialog);
  backdrop.addEventListener('click', (event) => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.addEventListener('keydown', (event) => { if (event.key === 'Escape') backdrop.remove(); });
  document.body.append(backdrop);
  renderModal(backdrop);
  dialog.focus();
}

export function initPreconfig() {
  if (pState.bound) return;
  pState.bound = true;
  globalThis.__v7OpenPreconfig = () => void openPreconfigModal();
  void fetchPreconfig();
  pState.pollTimer = globalThis.setInterval(() => {
    if (!document.hidden) void fetchPreconfig();
  }, POLL_MS);
  pState.bannerTimer = globalThis.setInterval(() => {
    if (pState.status && pState.status.armed && pState.status.remaining_seconds > 0) {
      pState.status.remaining_seconds -= 1;
      renderRollbackBanner();
    }
  }, 1000);
  document.addEventListener('gedefense:language', () => {
    renderRollbackBanner();
    const bd = document.getElementById('v7PreconfigBackdrop');
    if (bd) renderModal(bd);
  });
}
