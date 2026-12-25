'use strict';

import { locale, t } from './i18n.js';

export const byID = id => document.getElementById(id);
export const text = (id, value) => {
  const node = byID(id);
  if (node) node.textContent = String(value ?? '');
};

export function badge(id, label, kind = '') {
  const node = byID(id);
  if (!node) return;
  node.textContent = label;
  node.className = `badge${kind ? ` badge-${kind}` : ''}`;
}

// Mirrors control/xdr_sec_crit_flood.go::isXDROperationallyDegraded: S12 bulk
// token-bucket throttling with high-priority ring drops=0 must not alarm-fatigue
// protection posture or UI health badges when no compound fault is present.
export function isXDROperationallyDegraded(xdr) {
  if (!xdr || !xdr.degraded) return false;
  const reason = String(xdr.degraded_reason || '').trim();
  const nonFatalThrottle =
    reason.startsWith('S12 telemetry backpressure active:') &&
    !reason.includes('; ') &&
    reason.includes('high-priority ring drops=0,');
  return !nonFatalThrottle;
}

export function formatBytes(value) {
  let number = Number(value);
  if (!Number.isFinite(number) || number < 0) number = 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let unit = 0;
  while (number >= 1024 && unit < units.length - 1) {
    number /= 1024;
    unit++;
  }
  return `${number.toFixed(unit ? 1 : 0)} ${units[unit]}`;
}

export const formatRate = value => `${formatBytes(value)}/s`;

export function formatUptime(seconds) {
  let remaining = Math.max(0, Math.floor(Number(seconds) || 0));
  const days = Math.floor(remaining / 86400);
  remaining %= 86400;
  const parts = [Math.floor(remaining / 3600), Math.floor((remaining % 3600) / 60), remaining % 60]
    .map(value => String(value).padStart(2, '0'));
  return `${days ? `${days}d ` : ''}${parts.join(':')}`;
}

export function formatTime(value) {
  if (!value) return '---';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '---' : date.toLocaleString(locale());
}

function emptyRow(columns, message) {
  const row = document.createElement('tr');
  const cell = document.createElement('td');
  cell.colSpan = columns;
  cell.className = 'empty-cell';
  cell.textContent = message;
  row.append(cell);
  return row;
}

function cell(value, className = '') {
  const node = document.createElement('td');
  node.textContent = String(value ?? '');
  if (className) node.className = className;
  return node;
}

export function renderEvents(events = []) {
  const root = byID('events');
  if (!root) return;
  if (!events.length) {
    const item = document.createElement('li');
    item.className = 'empty-state';
    item.textContent = t('dynamic.noEvents');
    root.replaceChildren(item);
    return;
  }
  const nodes = events.slice(0, 30).map(event => {
    const item = document.createElement('li');
    item.className = `severity-${String(event.severity || 'info').toLowerCase()}`;
    const dot = document.createElement('span');
    dot.className = 'event-dot';
    const body = document.createElement('div');
    const title = document.createElement('b');
    title.textContent = event.kind || 'event';
    const description = document.createElement('p');
    description.textContent = `${event.message || ''}${event.target ? ` · ${event.target}` : ''}`;
    body.append(title, description);
    const when = document.createElement('time');
    when.textContent = formatTime(event.time);
    item.append(dot, body, when);
    return item;
  });
  root.replaceChildren(...nodes);
}

export function renderRules(blocks = [], onDelete) {
  const root = byID('rules');
  if (!root) return;
  if (!blocks.length) {
    root.replaceChildren(emptyRow(6, t('dynamic.noRules')));
    return;
  }
  const rows = blocks.map(block => {
    const row = document.createElement('tr');
    row.append(
      cell(block.target, 'mono accent'),
      cell(block.source || 'manual'),
      cell(block.reason || ''),
      cell(formatTime(block.expires_at)),
      cell(block.enforced ? t('dynamic.kernel') : t('dynamic.observe'), block.enforced ? 'state-good' : 'state-warn')
    );
    const action = document.createElement('td');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'icon-button danger';
    button.textContent = t('dynamic.remove');
    // F-22 needs the target (not only the id) to derive the typed confirmation
    // phrase, so the callback receives the whole entry.
    button.addEventListener('click', () => onDelete(block));
    action.append(button);
    row.append(action);
    return row;
  });
  root.replaceChildren(...rows);
}

export function renderIncidents(items = [], onAck, confineAction, options = {}) {
  const roots = [byID('incidents'), byID('forensicIncidents')];
  const main = roots[0];
  const forensic = roots[1];
  // The XDR view renders its incident timeline itself. When it is the active page this generic
  // renderer leaves that table alone; otherwise it marks the table as its own so the XDR renderer
  // knows it has to take it back when the operator returns.
  if (main && !options.skipMain) {
    main.dataset.owner = 'classic';
    if (!items.length) main.replaceChildren(emptyRow(7, t('dynamic.noIncidents')));
    else {
      const rows = items.slice(0, 80).map(incident => {
        const row = document.createElement('tr');
        row.className = `severity-${String(incident.severity || 'info').toLowerCase()}`;
        row.append(
          cell(formatTime(incident.time)),
          cell(incident.score || 0, 'score-cell'),
          cell(`${incident.process || 'unknown'} (${incident.pid || '?'})`),
          cell((incident.rule_ids || []).join(', '), 'signal-cell'),
          cell(incident.decision || 'alert'),
          cell(incident.outcome || 'observed')
        );
        const action = document.createElement('td');
        if (typeof confineAction === 'function') {
          const isolate = document.createElement('button');
          isolate.type = 'button';
          isolate.className = 'icon-button';
          isolate.textContent = t('cells.confine');
          isolate.title = t('cells.confine');
          isolate.addEventListener('click', () => confineAction(incident));
          action.append(isolate, document.createTextNode(' '));
        }
        if (!incident.acknowledged) {
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'icon-button';
          button.textContent = t('dynamic.acknowledge');
          button.addEventListener('click', () => onAck(incident.id));
          action.append(button);
        } else {
          action.textContent = 'ACK';
          action.className = 'state-good';
        }
        row.append(action);
        return row;
      });
      main.replaceChildren(...rows);
    }
  }
  if (forensic) {
    if (!items.length) forensic.replaceChildren(emptyRow(7, t('dynamic.noForensics')));
    else {
      const rows = items.slice(0, 120).map(incident => {
        const row = document.createElement('tr');
        row.append(
          cell(formatTime(incident.time)),
          cell(incident.id || '', 'mono'),
          cell(incident.severity || 'info'),
          cell(incident.score || 0, 'score-cell'),
          cell(incident.summary || ''),
          cell(incident.action || 'none'),
          cell(incident.acknowledged ? 'ACK' : 'OPEN', incident.acknowledged ? 'state-good' : 'state-warn')
        );
        return row;
      });
      forensic.replaceChildren(...rows);
    }
  }
}

export function renderProfiles(profiles = []) {
  const root = byID('profiles');
  if (!root) return;
  if (!profiles.length) {
    root.replaceChildren(emptyRow(6, t('dynamic.noProfiles')));
    return;
  }
  const rows = profiles.map(profile => {
    const ports = profile.remote_ports ? Object.keys(profile.remote_ports).length : 0;
    const samples = profile.connection_count?.samples || 0;
    const meanConnections = Number(profile.connection_count?.mean || 0).toFixed(2);
    const meanRemotes = Number(profile.unique_remotes?.mean || 0).toFixed(2);
    const row = document.createElement('tr');
    row.append(
      cell(profile.executable || 'unknown', 'mono'),
      cell(samples),
      cell(meanConnections),
      cell(meanRemotes),
      cell(ports),
      cell(formatTime(profile.last_seen))
    );
    return row;
  });
  root.replaceChildren(...rows);
}

export function el(tag, className = '', textContent = '') {
  const elem = document.createElement(tag);
  if (className) elem.className = className;
  if (textContent) elem.textContent = String(textContent);
  return elem;
}

export function toast(message, kind = 'info', errorID = '') {
  const region = byID('toastRegion');
  if (!region) return;
  const node = document.createElement('div');
  node.className = `toast toast-${kind}`;
  const msg = document.createElement('div');
  msg.className = 'toast-body';
  msg.textContent = String(message || '');
  node.append(msg);
  if (errorID) {
    const errSpan = document.createElement('div');
    errSpan.className = 'toast-error-id mono';
    errSpan.textContent = `Error ID: ${errorID}`;
    node.append(errSpan);
  }
  region.append(node);
  setTimeout(() => {
    node.style.opacity = '0';
    node.style.transform = 'translateY(8px)';
    setTimeout(() => node.remove(), 300);
  }, 5000);
}

export function renderReleaseBlockers(blockers = [], release = {}) {
  const root = byID('releaseBlockers');
  if (!root) return;
  // An empty blocker list means "nothing is stopping a promotion right now", not "the platform is
  // nominal". In a fail-safe whose cause has already been cleared the list is empty while the
  // phase is still degraded - and this line then announced that every gate was satisfied, on a
  // page whose own badge said DEGRADED.
  const phase = String(release.phase || '').toLowerCase();
  if (phase === 'degraded') {
    const retained = String(release.kernel_policy_state || '') === 'verified-enforce';
    const item = document.createElement('li');
    item.className = retained ? 'state-warn' : 'state-bad';
    // The key is written out rather than composed: the catalogue contract test verifies every
    // translation call against the German catalogue, and a composed key cannot be verified at all.
    item.textContent = t(retained ? 'protection.preflight.retained' : 'protection.preflight.unconfirmed', {
      reason: String(release.fail_safe_reason || '').trim() || t('protection.preflight.unknownCause'),
    });
    root.replaceChildren(item);
    return;
  }
  if (!blockers.length) {
    const item = document.createElement('li');
    item.className = 'state-good';
    item.textContent = t('dynamic.allGates');
    root.replaceChildren(item);
    return;
  }
  const items = blockers.map(value => {
    const item = document.createElement('li');
    item.className = 'state-warn';
    item.textContent = String(value);
    return item;
  });
  root.replaceChildren(...items);
}

// ---------------------------------------------------------------------------
// Test-mode warning banner (Welle 7)
//
// The backend exposes the authoritative state as `test_mode` on
// /api/v1/status. The model below is pure (no DOM) so the wording and the
// active/inactive decision are testable without a browser; the state layer owns
// freshness (last authoritative view, polling/expiry refresh). Everything is
// written as text only: no inline handlers and no HTML sinks.
// ---------------------------------------------------------------------------

export function testModeBannerModel(testMode) {
  if (!testMode || typeof testMode !== 'object' || testMode.active !== true) {
    return { active: false, detail: '' };
  }
  const scopes = [];
  if (testMode.suppress_kinetic_bans === true) scopes.push(t('testMode.scope.kinetic'));
  if (testMode.suppress_xdr_ip_bans === true) scopes.push(t('testMode.scope.xdr'));
  const scope = scopes.length ? scopes.join(' + ') : t('testMode.scope.none');
  const cidrs = Array.isArray(testMode.allowed_cidrs)
    ? testMode.allowed_cidrs.map(value => String(value ?? '').trim()).filter(Boolean)
    : [];
  const cidrText = cidrs.length ? cidrs.join(', ') : t('testMode.cidrsUnknown');
  const rawExpiry = String(testMode.expires_at ?? '').trim();
  const formattedExpiry = formatTime(rawExpiry);
  const expiryText = formattedExpiry === '---' ? t('testMode.expiryUnknown') : formattedExpiry;
  return {
    active: true,
    detail: t('testMode.detail', { scope, cidrs: cidrText, expires: expiryText })
  };
}

// resolveTestModeView keeps the freshness rule pure and testable: only a payload
// that actually carries `test_mode` is authoritative. The SSE snapshot stream
// sends the Snapshot without that top-level field, so it must preserve the last
// /api/v1/status view instead of hiding an active warning. An explicit
// test_mode object (active true or false) replaces the view; a null/malformed
// value clears it and therefore hides the banner.
export function resolveTestModeView(previous, payload) {
  if (!payload || typeof payload !== 'object' || !Object.prototype.hasOwnProperty.call(payload, 'test_mode')) {
    return previous ?? null;
  }
  const view = payload.test_mode;
  return view && typeof view === 'object' ? view : null;
}

// testModeExpiryDelay returns the one-shot delay after which the authoritative
// /status should be re-read: one second after `expires_at`, clamped for
// setTimeout. Zero means no expiry timer is needed (inactive, missing/invalid
// expiry, or already due — the periodic poll then remains the fallback).
export function testModeExpiryDelay(testMode, now = Date.now()) {
  if (!testMode || typeof testMode !== 'object' || testMode.active !== true) return 0;
  const expiresAt = Date.parse(String(testMode.expires_at ?? ''));
  if (!Number.isFinite(expiresAt)) return 0;
  const untilExpiry = expiresAt - now;
  if (untilExpiry <= 0) return 0;
  return Math.min(untilExpiry + 1000, 2147483000);
}

// renderTestModeBanner reflects one authoritative view into the served DOM and
// reports whether the banner is visible. It deliberately has no fallback text of
// its own: when no active view is known the banner stays hidden rather than
// claiming a test mode that was never reported.
export function renderTestModeBanner(testMode) {
  const banner = byID('testModeBanner');
  if (!banner) return false;
  const model = testModeBannerModel(testMode);
  if (!model.active) {
    banner.hidden = true;
    text('testModeDetail', '');
    return false;
  }
  // Fill the live region before exposing it so assistive technology receives
  // the complete CIDR/expiry sentence, not an empty status element.
  text('testModeDetail', model.detail);
  banner.hidden = false;
  return true;
}
