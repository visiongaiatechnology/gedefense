// STATUS: DIAMANT VGT SUPREME
'use strict';

import { locale, t } from './i18n.js';

const $ = id => document.getElementById(id);
const text = (id, value) => {
  const node = $(id);
  if (node) node.textContent = String(value);
};

let lastTelemetry = null;
let domainFilter = 'all';
let boundPanel = false;
let lastSignature = '';

const ATTACK_TYPE_KEYS = new Set([
  'ransomware',
  'sqli',
  'rce_injection',
  'xss',
  'traversal_lfi',
  'ssrf_protocol',
  'scanner',
  'web_abuse',
  'flood_ddos',
  'port_scan',
  'threat_intel',
  'kernel_spyware',
  'credential_theft',
  'shell_c2',
  'host_execution'
]);

const DOMAIN_LABEL_KEYS = {
  web: 'overview.intel.domain.web',
  network: 'overview.intel.domain.network',
  host: 'overview.intel.domain.host'
};

function attackLabel(id) {
  if (ATTACK_TYPE_KEYS.has(id)) return t(`overview.intel.type.${id}`);
  return String(id || 'unknown').toUpperCase();
}

function domainLabel(domain) {
  const key = DOMAIN_LABEL_KEYS[domain];
  return key ? t(key) : String(domain || '').toUpperCase();
}

function defenseBadgeMeta(entry, loc) {
  const blocked = entry.blocked || 0;
  const observe = entry.observeOnly || 0;
  const events = entry.events || 0;
  const unblockedActive = Math.max(0, events - blocked - observe);
  if (events > 0 && blocked >= events) {
    return {
      tone: 'good',
      label: t('overview.intel.blockedOf', { blocked: blocked.toLocaleString(loc), total: events.toLocaleString(loc) })
    };
  }
  if (blocked > 0 && observe > 0 && unblockedActive === 0) {
    return {
      tone: 'good',
      label: t('overview.intel.blockedAndWatchlist', {
        blocked: blocked.toLocaleString(loc),
        watch: observe.toLocaleString(loc)
      })
    };
  }
  if (blocked === 0 && observe >= events && events > 0) {
    return {
      tone: 'info',
      label: t('overview.intel.auditOnly', { count: events.toLocaleString(loc) })
    };
  }
  return {
    tone: blocked > 0 ? 'warn' : 'muted',
    label: t('overview.intel.blockedOf', { blocked: blocked.toLocaleString(loc), total: events.toLocaleString(loc) })
  };
}

function buildTopCountryCell(entry) {
  const wrap = document.createElement('div');
  wrap.className = 'overview-intel-country';

  if (entry.topCountry) {
    const code = document.createElement('span');
    code.className = 'overview-country-code';
    code.textContent = entry.topCountry.countryCode || '—';

    const copy = document.createElement('div');
    copy.className = 'overview-intel-country-copy';
    const name = document.createElement('strong');
    name.textContent = entry.topCountry.country || entry.topCountry.countryCode;
    const stats = document.createElement('small');
    const loc = locale();
    stats.textContent = t('overview.intel.countryMeta', {
      events: entry.topCountry.events.toLocaleString(loc),
      sources: entry.topCountry.sources.toLocaleString(loc)
    });
    copy.append(name, stats);
    wrap.append(code, copy);

    if (Array.isArray(entry.countries) && entry.countries.length > 1) {
      wrap.title = entry.countries
        .map(c => `${c.country} (${c.countryCode}): ${c.events} / ${c.sources} IP`)
        .join(' · ');
    }
    return wrap;
  }

  const localBadge = document.createElement('span');
  localBadge.className = entry.domain === 'host'
    ? 'overview-intel-local-badge'
    : 'overview-intel-unplaced-badge';
  localBadge.textContent = t(entry.domain === 'host'
    ? 'overview.intel.localHost'
    : 'overview.intel.unplacedCountry');
  wrap.append(localBadge);
  return wrap;
}

function buildAttackRow(entry, index) {
  const loc = locale();
  const row = document.createElement('div');
  row.className = `overview-intel-row sev-${entry.severity || 'medium'}`;
  row.setAttribute('role', 'listitem');

  const rank = document.createElement('span');
  rank.className = 'overview-intel-rank';
  rank.textContent = `#${index + 1}`;

  const identity = document.createElement('div');
  identity.className = 'overview-intel-identity';

  const titleRow = document.createElement('div');
  titleRow.className = 'overview-intel-type-line';
  const title = document.createElement('strong');
  title.className = 'overview-intel-type-name';
  title.textContent = attackLabel(entry.id);

  const domPill = document.createElement('span');
  domPill.className = `overview-intel-domain is-${entry.domain || 'host'}`;
  domPill.textContent = domainLabel(entry.domain);

  titleRow.append(title, domPill);
  identity.append(titleRow);

  if (entry.sampleRules.length > 0) {
    const ruleLine = document.createElement('small');
    ruleLine.className = 'overview-intel-rules';
    ruleLine.textContent = entry.sampleRules.slice(0, 2).join(' · ');
    ruleLine.title = entry.sampleRules.join(', ');
    identity.append(ruleLine);
  }

  const volume = document.createElement('div');
  volume.className = 'overview-intel-volume';

  const volumeMeta = document.createElement('div');
  volumeMeta.className = 'overview-intel-volume-meta';
  const eventsText = document.createElement('strong');
  eventsText.textContent = t('overview.intel.eventsCount', { count: entry.events.toLocaleString(loc) });
  const srcText = document.createElement('small');
  srcText.textContent = entry.sources > 0
    ? t('overview.intel.sourcesCount', { count: entry.sources.toLocaleString(loc) })
    : t('overview.intel.localCount', { count: (entry.localOnly || entry.events).toLocaleString(loc) });
  volumeMeta.append(eventsText, srcText);

  const barTrack = document.createElement('div');
  barTrack.className = 'overview-intel-bar';
  const barFill = document.createElement('span');
  const widthPct = Math.max(6, Math.min(100, entry.sharePct || 0));
  barFill.style.width = `${widthPct}%`;
  barTrack.append(barFill);

  volume.append(volumeMeta, barTrack);

  const defense = document.createElement('div');
  defense.className = 'overview-intel-defense';
  const defMeta = defenseBadgeMeta(entry, loc);
  const defPill = document.createElement('span');
  defPill.className = `overview-intel-def-pill is-${defMeta.tone}`;
  defPill.textContent = defMeta.label;
  defense.append(defPill);

  row.append(rank, identity, volume, defense, buildTopCountryCell(entry));
  return row;
}

export function initOverviewAttackIntel() {
  if (boundPanel) return;
  const panel = $('overviewAttackIntelPanel');
  if (!panel) return;
  boundPanel = true;

  panel.addEventListener('click', event => {
    const btn = event.target.closest('button[data-intel-domain]');
    if (!btn) return;
    domainFilter = btn.dataset.intelDomain || 'all';
    for (const pill of panel.querySelectorAll('button[data-intel-domain]')) {
      pill.setAttribute('aria-pressed', String(pill === btn));
    }
    renderAttackIntel(true);
  });

  document.addEventListener('gedefense:language', () => {
    renderAttackIntel(true);
  });
}

export function updateOverviewAttackIntel(telemetry) {
  if (!boundPanel) initOverviewAttackIntel();
  lastTelemetry = telemetry || null;
  renderAttackIntel(false);
}

function renderAttackIntel(force = false) {
  const panel = $('overviewAttackIntelPanel');
  if (!panel) return;
  const loc = locale();

  const data = lastTelemetry || {
    windowHours: 24,
    windowMode: '24h',
    counters: {
      totalEvents: 0,
      blockedEvents: 0,
      watchlistEvents: 0,
      blockedRatePct: 0,
      distinctTypes: 0,
      distinctCountries: 0,
      criticalEvents: 0,
      highEvents: 0,
      ransomwareEvents: 0,
      webEvents: 0,
      networkEvents: 0,
      hostEvents: 0,
      packetHits: 0,
      topCountryOverall: null
    },
    topAttackTypes: []
  };

  const signature = JSON.stringify([data, domainFilter, loc]);
  if (!force && signature === lastSignature) return;
  lastSignature = signature;

  const c = data.counters;
  text('overviewIntelTotal', c.totalEvents.toLocaleString(loc));
  text('overviewIntelTotalSub', t('overview.intel.totalSub', {
    types: c.distinctTypes.toLocaleString(loc),
    countries: c.distinctCountries.toLocaleString(loc)
  }));

  text('overviewIntelBlocked', c.blockedEvents.toLocaleString(loc));
  text('overviewIntelBlockedSub', c.watchlistEvents > 0
    ? t('overview.intel.blockedWatchSub', { rate: c.blockedRatePct, watch: c.watchlistEvents.toLocaleString(loc) })
    : t('overview.intel.blockedSub', { rate: c.blockedRatePct }));

  text('overviewIntelWeb', c.webEvents.toLocaleString(loc));
  text('overviewIntelNetwork', c.networkEvents.toLocaleString(loc));
  text('overviewIntelHost', c.hostEvents.toLocaleString(loc));
  text('overviewIntelHostSub', c.ransomwareEvents > 0
    ? t('overview.intel.ransomwareAlert', { count: c.ransomwareEvents.toLocaleString(loc) })
    : t('overview.intel.hostSub', { critical: c.criticalEvents.toLocaleString(loc) }));

  const hostCounterCard = $('overviewIntelHostCard');
  if (hostCounterCard) {
    hostCounterCard.classList.toggle('is-danger', c.ransomwareEvents > 0 || c.criticalEvents > 0);
  }

  if (c.topCountryOverall) {
    text('overviewIntelTopCountry', `${c.topCountryOverall.countryCode} · ${c.topCountryOverall.country}`);
    text('overviewIntelTopCountrySub', t('overview.intel.countryMeta', {
      events: c.topCountryOverall.events.toLocaleString(loc),
      sources: c.topCountryOverall.sources.toLocaleString(loc)
    }));
  } else {
    text('overviewIntelTopCountry', '—');
    text('overviewIntelTopCountrySub', t('overview.intel.noRemoteCountry'));
  }

  text('overviewIntelWindowBadge', data.windowMode === 'history'
    ? t('overview.intel.windowHistory')
    : t('overview.intel.window24h'));

  const listNode = $('overviewIntelList');
  const emptyNode = $('overviewIntelEmpty');
  if (!listNode || !emptyNode) return;

  const filtered = data.topAttackTypes
    .filter(item => domainFilter === 'all' || item.domain === domainFilter)
    .slice(0, 8);

  if (filtered.length === 0) {
    listNode.replaceChildren();
    emptyNode.hidden = false;
    text('overviewIntelEmpty', data.topAttackTypes.length > 0
      ? t('overview.intel.emptyFiltered')
      : t('overview.intel.empty'));
    return;
  }

  emptyNode.hidden = true;
  listNode.replaceChildren(...filtered.map((entry, idx) => buildAttackRow(entry, idx)));
}
