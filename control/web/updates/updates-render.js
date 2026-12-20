// STATUS: DIAMANT VGT SUPREME
'use strict';

// AP 6c-UI: small DOM renderers for the update state rail. They translate the
// bounded server projection into text only; unknown values stay visibly unknown
// instead of being guessed.

import { t } from '../i18n.js';
import { byID, formatTime } from '../render.js';

export function setText(id, value) {
  const node = byID(id);
  if (node) node.textContent = value === null || value === undefined ? '—' : String(value);
}

export function renderWindow(window) {
  const active = window.active === true;
  setText('updatesWindowState', t(active ? 'updates.windowActive' : 'updates.windowInactive'));
  setText('updatesWindowExpires', active && window.expires_at ? formatTime(window.expires_at) : '—');
  setText('updatesWindowVersion', active && window.version ? window.version : '—');
  setText('updatesWindowOpenedBy', active && window.opened_by ? window.opened_by : '—');
  setText('updatesWindowReason', active && window.reason ? window.reason : (active ? '—' : t('updates.windowNone')));
  const stateNode = byID('updatesWindowState');
  if (stateNode) {
    stateNode.classList.remove('muted', 'good', 'warn', 'danger', 'active');
    stateNode.classList.add(active ? 'warn' : 'muted');
  }
}

export function renderSlots(slots) {
  const current = String(slots.current || '');
  const previous = String(slots.previous || '');
  const source = String(slots.source || '');
  setText('updatesSlotsCurrent', current || t('updates.slotsUnknown'));
  setText('updatesSlotsPrevious', previous || t('updates.slotsUnknown'));
  let sourceLabel = t('updates.slotsUnknown');
  if (source === 'updater-slot') sourceLabel = t('updates.slotsSourceSlot');
  else if (source === 'unavailable') sourceLabel = t('updates.slotsSourceUnavailable');
  setText('updatesSlotsSource', sourceLabel);
}

function asObject(value) {
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function statusLabel(status) {
  switch (String(status || '').toLowerCase()) {
    case 'staged': return t('updates.statusStaged');
    case 'rejected': return t('updates.statusRejected');
    case 'verified': return t('updates.statusVerified');
    case 'applied':
    case 'finalized': return t('updates.statusApplied');
    case 'rolled_back': return t('updates.statusRolledBack');
    case 'failed': return t('updates.statusFailed');
    default: return t('updates.statusUnknown');
  }
}

export function renderLastResult(result) {
  const data = asObject(result);
  if (!Object.keys(data).length) {
    setText('updatesLastResultState', t('updates.lastResultNone'));
    setText('updatesLastResultVersion', '—');
    setText('updatesLastResultAt', '—');
    return;
  }
  const status = String(data.status || '');
  setText('updatesLastResultState', status ? statusLabel(status) : t('updates.lastResultUnknown'));
  setText('updatesLastResultVersion', data.version || '—');
  const stamp = data.finalized_at || data.finished_at || data.at || '';
  setText('updatesLastResultAt', stamp ? formatTime(stamp) : '—');
}
